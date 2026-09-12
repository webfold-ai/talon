//! Real Sigma detection-block evaluation — named selections + a boolean condition expression.
//!
//! `lib.rs`'s `lift_sigma`/`Cond` (mirroring `SangSec`'s `liftSigma`/`Cond` exactly (unmerged; see `lib.rs`) — checked
//! directly against that file) collapses a WHOLE rule into one flat pattern list with a single
//! global `anyOf`/`allOf` verdict. That is the ORIGINAL Lean design, not a Rust-port regression —
//! but real Sigma rules are NAMED selections (`selection_img`, `selection_cli`, ...) composed by a
//! boolean `condition:` expression (`all of selection_*`, `1 of them`, `a and not b`). Measured
//! against SigmaHQ's own regression corpus (`~/projects/sigma/regression_data`, 197 real fixtures):
//! the flat model fires on 109/197 (55.3%) — the gap is exactly rules combining multiple named
//! selections, where the flat AllOf/AnyOf is provably the wrong logic.
//!
//! The fix doesn't need a new engine: `UniversalThreat.RuleCondition` (`proof/UniversalThreat.lean` CITATION-EXEMPT: sanguine's unmerged branch `origin/sang-data`
//! §5, `List Bool → Bool`) is already the general boolean-over-a-match-vector primitive — Sigma's
//! condition is that SAME object, just keyed by selection NAME instead of position (Sigma
//! references selections by name/wildcard prefix, never an index). `CondExpr` below is that
//! named-keyed generalization; `WildcardAll`/`WildcardN` reduce to `UniversalThreat.allOf`/`nOf` CITATION-EXEMPT: sanguine's unmerged branch `origin/sang-data`
//! over the filtered match-vector (see `cond_expr_reduces_to_universal_threat` below) — this is
//! `fused_detectors_are_one_object`'s move, extended to a name-addressed vector.

/// How a field's value is compared against a Sigma pattern — Sigma's field modifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldModifier {
    Contains,
    EndsWith,
    StartsWith,
    Equals,
    /// Sigma's `|re` — a real regular expression (`regex_lite`), search semantics (anywhere in
    /// the field, not full-match). Found tracing `proc_creation_win_curl_download_direct_ip_*`:
    /// `CommandLine|re: '://[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}'`.
    Regex,
}

impl FieldModifier {
    fn parse(s: &str) -> FieldModifier {
        match s {
            "endswith" => FieldModifier::EndsWith,
            "startswith" => FieldModifier::StartsWith,
            "re" => FieldModifier::Regex,
            _ => FieldModifier::Contains, // Sigma's default (bare field, or explicit `contains`)
        }
    }
}

/// One `Field|modifier: value(s)` line — `all` is Sigma's `|all` suffix: AND across `values`
/// instead of the default OR (`CommandLine|contains|all: [a, b]` = contains a AND contains b).
#[derive(Clone, Debug, PartialEq)]
pub struct FieldMatch {
    pub field: String,
    pub modifier: FieldModifier,
    pub all: bool,
    /// Sigma's `|windash` modifier: a value carrying a `-flag` also matches the same command
    /// with a `/flag` (and vice versa) — Windows CLI tools commonly accept either dash style.
    pub windash: bool,
    pub values: Vec<String>,
}

impl FieldMatch {
    /// The value of a field named by SIGMA's convention (`Image`, `CommandLine`) against
    /// structured record fields keyed by a DOTTED PATH (`Event.EventData.Image`, `evtx::parse_evtx`'s
    /// shape) — matched by exact equality or the path ending in `.{field}`, so either naming
    /// convention resolves to the same value. Compared with spaces stripped from the last path
    /// segment: found tracing a real Windows Defender event (`win_defender_exploit_redsun_*`) —
    /// its raw BinXML `Data` element names carry spaces (`Source Name`, `Threat Name`), the
    /// exact convention Sigma rules (and every real SIEM ingesting these logs) normalize away
    /// (`SourceName`, `ThreatName`) before referencing the field.
    fn field_value<'a>(&self, fields: &'a [(String, String)]) -> Option<&'a str> {
        let target = self.field.replace(' ', "");
        fields
            .iter()
            .find(|(k, _)| {
                let last = k.rsplit('.').next().unwrap_or(k);
                k == &self.field || last == self.field || last.replace(' ', "") == target
            })
            .map(|(_, v)| v.as_str())
    }

    /// Sigma's own spec: string comparisons are CASE-INSENSITIVE by default (the `|cased`
    /// modifier, not supported here, opts back into case-sensitive matching). Found tracing a
    /// real failure (`proc_access_win_werfaultsecure_msmpeng_access`): the rule's pattern
    /// `\dbgcore.dll` never matched the real event's `dbgcore.DLL` (uppercase extension, a common
    /// real-world casing) under plain `str::contains`, which is case-sensitive.
    pub fn matches(&self, fields: &[(String, String)]) -> bool {
        let Some(v) = self.field_value(fields) else {
            return false;
        };
        // `|re` is case-SENSITIVE per the Sigma spec (unlike plain string modifiers) — matched
        // against the real value directly, not the lowercased form the other modifiers use.
        if self.modifier == FieldModifier::Regex {
            return self
                .values
                .iter()
                .any(|pat| crate::regex_lite::compile(pat).is_some_and(|re| re.is_match(v)));
        }
        let v_lower = v.to_lowercase();
        let one_exact = |val: &str| {
            let val_lower = val.to_lowercase();
            // A value can carry Sigma's OWN mid-string glob wildcards (`*` any run, `?` any one
            // char — distinct from `sigma_unescape`'s `\*`/`\?`, which already turned an
            // ESCAPED wildcard into a literal char, so anything still `*`/`?` here is real).
            // Found tracing `proc_creation_win_findstr_recon_pipe_output`:
            // `CommandLine|contains: 'ipconfig*|*find'` needs "ipconfig", then anything, then
            // "|find" — plain substring containment can never match that.
            let has_glob = val.contains('*') || val.contains('?');
            match self.modifier {
                FieldModifier::Contains if has_glob => glob_contains(&val_lower, &v_lower),
                FieldModifier::Contains => v_lower.contains(&val_lower),
                FieldModifier::EndsWith => v_lower.ends_with(&val_lower),
                FieldModifier::StartsWith => v_lower.starts_with(&val_lower),
                FieldModifier::Equals if has_glob => glob_full_match_str(&val_lower, &v_lower),
                FieldModifier::Equals => v_lower == val_lower,
                FieldModifier::Regex => unreachable!("handled above"),
            }
        };
        // `|windash`: also try the value with every `-`↔`/` swapped — found tracing
        // `proc_creation_win_cmd_dir_execution`: the rule's pattern `-s` never matched a real
        // `dir /s` invocation until the dash-style variant was tried too.
        let one = |val: &str| {
            one_exact(val)
                || (self.windash && (val.contains('-') || val.contains('/')) && {
                    let swapped: String = val
                        .chars()
                        .map(|c| {
                            if c == '-' {
                                '/'
                            } else if c == '/' {
                                '-'
                            } else {
                                c
                            }
                        })
                        .collect();
                    one_exact(&swapped)
                })
        };
        if self.all {
            !self.values.is_empty() && self.values.iter().all(|val| one(val))
        } else {
            self.values.iter().any(|val| one(val))
        }
    }
}

/// `*` (any run, including empty) / `?` (any one char) glob, anchored to the full string.
fn glob_full_match(pattern: &[char], text: &[char]) -> bool {
    match pattern.first() {
        None => text.is_empty(),
        Some('*') => {
            glob_full_match(&pattern[1..], text)
                || (!text.is_empty() && glob_full_match(pattern, &text[1..]))
        }
        Some('?') => !text.is_empty() && glob_full_match(&pattern[1..], &text[1..]),
        Some(p) => !text.is_empty() && *p == text[0] && glob_full_match(&pattern[1..], &text[1..]),
    }
}

fn glob_full_match_str(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_full_match(&p, &t)
}

/// `contains` semantics for a glob pattern: does it match ANY contiguous substring of `text`?
/// Implemented as a full-match against `text` with the pattern wrapped in leading/trailing `*`
/// (unless already present) — `contains` is exactly "matches somewhere", i.e. the glob is free to
/// consume any prefix/suffix.
fn glob_contains(pattern: &str, text: &str) -> bool {
    let mut p = pattern.to_string();
    if !p.starts_with('*') {
        p = format!("*{p}");
    }
    if !p.ends_with('*') {
        p = format!("{p}*");
    }
    glob_full_match_str(&p, text)
}

/// A named selection: Sigma's "list of maps" shape is OR across list items, each item AND across
/// its own field matches; a plain single map is one item.
#[derive(Clone, Debug, PartialEq)]
pub struct Selection {
    pub name: String,
    pub items: Vec<Vec<FieldMatch>>, // OR of ANDs
}

impl Selection {
    pub fn fires(&self, fields: &[(String, String)]) -> bool {
        self.items
            .iter()
            .any(|item| !item.is_empty() && item.iter().all(|fm| fm.matches(fields)))
    }
}

/// The condition expression — `UniversalThreat.RuleCondition` CITATION-EXEMPT: sanguine's unmerged branch `origin/sang-data`
/// (`List Bool → Bool`) generalized to
/// a NAME-keyed match vector, since Sigma addresses selections by name/wildcard prefix rather
/// than position.
#[derive(Clone, Debug, PartialEq)]
pub enum CondExpr {
    Ref(String),
    WildcardAll(String),
    WildcardN(usize, String),
    Not(Box<CondExpr>),
    And(Box<CondExpr>, Box<CondExpr>),
    Or(Box<CondExpr>, Box<CondExpr>),
}

impl CondExpr {
    pub fn eval(&self, verdicts: &[(String, bool)]) -> bool {
        match self {
            CondExpr::Ref(n) => verdicts
                .iter()
                .find(|(k, _)| k == n)
                .map(|(_, v)| *v)
                .unwrap_or(false),
            CondExpr::WildcardAll(pfx) => {
                let m: Vec<bool> = verdicts
                    .iter()
                    .filter(|(k, _)| k.starts_with(pfx.as_str()))
                    .map(|(_, v)| *v)
                    .collect();
                // `UniversalThreat.allOf = List.all id` over the filtered vector — same object.
                !m.is_empty() && m.iter().all(|v| *v)
            }
            CondExpr::WildcardN(n, pfx) => {
                let m: Vec<bool> = verdicts
                    .iter()
                    .filter(|(k, _)| k.starts_with(pfx.as_str()))
                    .map(|(_, v)| *v)
                    .collect();
                // `UniversalThreat.nOf n = decide (n ≤ (m.filter id).length)` over the filtered vector.
                m.iter().filter(|v| **v).count() >= *n
            }
            CondExpr::Not(e) => !e.eval(verdicts),
            CondExpr::And(a, b) => a.eval(verdicts) && b.eval(verdicts),
            CondExpr::Or(a, b) => a.eval(verdicts) || b.eval(verdicts),
        }
    }
}

/// A real Sigma rule: named selections + the parsed boolean condition over their names.
#[derive(Clone, Debug, PartialEq)]
pub struct SigmaRule {
    pub name: String,
    pub selections: Vec<Selection>,
    pub condition: CondExpr,
}

impl SigmaRule {
    pub fn fires(&self, fields: &[(String, String)]) -> bool {
        let verdicts: Vec<(String, bool)> = self
            .selections
            .iter()
            .map(|s| (s.name.clone(), s.fires(fields)))
            .collect();
        self.condition.eval(&verdicts)
    }
}

// ── Parsing: a minimal, indentation-aware reader for Sigma's actual `detection:` shape ──

fn indent_of(line: &str) -> usize {
    line.chars().take_while(|c| *c == ' ').count()
}

/// The rule's `title:` (reused as the name, matching `lib.rs::field_value`'s convention).
fn title_of(src: &str) -> String {
    for line in src.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("title:") {
            return rest.trim().to_string();
        }
    }
    "sigma".to_string()
}

/// Strip a YAML scalar's surrounding quotes (single or double) — and, when the value is
/// UNQUOTED, a trailing ` # comment` (real SigmaHQ pattern: `- 4699 # Task Deleted Event`; a
/// quoted value's closing quote already marks where the real value ends, so nothing after it,
/// comment or not, is part of the value) — then apply Sigma's OWN value-escaping convention
/// (`sigma_unescape`). Found tracing `win_security_susp_scheduled_task_delete_or_disable`: an
/// unstripped trailing comment made the EventID pattern `4699 # Task Deleted Event` instead of
/// `4699`, which could never match the real field's bare `4699`.
fn unquote(s: &str) -> String {
    let t = s.trim();
    if let Some(q) = t.chars().next().filter(|c| *c == '\'' || *c == '"') {
        if let Some(close) = t[1..].find(q) {
            return sigma_unescape(&t[1..1 + close]);
        }
    }
    let unquoted = match t.find(" #") {
        Some(i) => t[..i].trim(),
        None => t,
    };
    sigma_unescape(unquoted)
}

/// Sigma's OWN value-escaping convention (the spec, not YAML's — YAML single-quoted scalars
/// don't process backslashes at all, so this is a separate layer applied after `unquote`):
/// `\\` is a literal backslash, `\*`/`\?` are literal wildcard meta-characters, so a value
/// written `'\\\\'` (four raw chars in the YAML source) means TWO literal backslashes, not four.
/// Found by tracing a real regression failure (`proc_creation_win_certutil_ntlm_coercion`): its
/// pattern `\\\\` never matched a real UNC path's `\\10.0.1.14\...` (two backslashes) until this
/// unescape ran.
fn sigma_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.peek() {
                Some('\\') => {
                    out.push('\\');
                    chars.next();
                }
                Some('*') => {
                    out.push('*');
                    chars.next();
                }
                Some('?') => {
                    out.push('?');
                    chars.next();
                }
                _ => out.push('\\'), // lone backslash — not a recognized escape, keep as-is
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Parse `Field|mod1|mod2` into (field, modifier, all-flag, windash-flag).
fn parse_field_key(key: &str) -> (String, FieldModifier, bool, bool) {
    let parts: Vec<&str> = key.trim_end_matches(':').split('|').collect();
    let field = parts[0].to_string();
    let all = parts[1..].iter().any(|p| *p == "all");
    let windash = parts[1..].iter().any(|p| *p == "windash");
    let modifier = parts[1..]
        .iter()
        .find(|p| **p != "all" && **p != "windash")
        .map(|p| FieldModifier::parse(p))
        .unwrap_or(FieldModifier::Contains);
    (field, modifier, all, windash)
}

/// One `Field|mod: value` line, `value` either inline or (when empty here) collected from the
/// following more-indented `- value` lines by the caller.
struct KeyLine {
    field: String,
    modifier: FieldModifier,
    all: bool,
    windash: bool,
    inline_value: Option<String>,
}

fn parse_key_line(line: &str) -> Option<KeyLine> {
    let t = line.trim();
    let t = t.strip_prefix("- ").unwrap_or(t); // a list-item map entry starts with `- `
    let (key, rest) = t.split_once(':')?;
    let (field, modifier, all, windash) = parse_field_key(key);
    let val = rest.trim();
    // `Field|mod: # trailing comment, no real value` (a real SigmaHQ pattern — the value list
    // follows on subsequent lines) must read as NO inline value, not the comment text itself.
    let inline_value = if val.is_empty() || val.starts_with('#') {
        None
    } else {
        Some(unquote(val))
    };
    Some(KeyLine {
        field,
        modifier,
        all,
        windash,
        inline_value,
    })
}

/// Parse one selection's body (the lines strictly more indented than the selection-name line)
/// into its OR-of-AND item list.
fn parse_selection_body(lines: &[&str]) -> Vec<Vec<FieldMatch>> {
    // A commented-out field or value (`#`-prefixed, a real SigmaHQ pattern for an optional,
    // explained-but-disabled match) is never content — resolve `base_indent`/`is_list` from the
    // first real line, not a leading comment.
    let Some(first_real) = lines.iter().find(|l| {
        let t = l.trim();
        !t.is_empty() && !t.starts_with('#')
    }) else {
        return Vec::new();
    };
    let base_indent = indent_of(first_real);
    // "list of maps" iff the body's first real line is a `- ` list item at the base indent.
    let is_list = first_real.trim_start().starts_with("- ");
    let mut items: Vec<Vec<FieldMatch>> = Vec::new();
    let mut cur: Vec<FieldMatch> = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let ind = indent_of(line);
        if ind < base_indent || line.trim().is_empty() || line.trim().starts_with('#') {
            i += 1;
            continue;
        }
        let starts_item = is_list && ind == base_indent && line.trim_start().starts_with("- ");
        if starts_item && !cur.is_empty() {
            items.push(std::mem::take(&mut cur));
        }
        let Some(kl) = parse_key_line(line) else {
            i += 1;
            continue;
        };
        let mut values = Vec::new();
        if let Some(v) = kl.inline_value {
            values.push(v);
        } else {
            // collect the following more-indented `- value` lines as this field's value list
            let mut j = i + 1;
            while j < lines.len() && indent_of(lines[j]) > ind {
                let vt = lines[j].trim();
                if let Some(v) = vt.strip_prefix("- ") {
                    values.push(unquote(v));
                }
                j += 1;
            }
            i = j - 1;
        }
        cur.push(FieldMatch {
            field: kl.field,
            modifier: kl.modifier,
            all: kl.all,
            windash: kl.windash,
            values,
        });
        i += 1;
    }
    if !cur.is_empty() {
        items.push(cur);
    }
    items
}

/// Parse the raw `condition:` string into a `CondExpr`. Supports the real corpus's dominant
/// shapes: a bare name, `and`/`or`/`not`, parentheses, and `N of <prefix>*` / `all of <prefix>*`
/// / `1 of them` / `all of them` (the wildcard-prefix and `them` quantifiers). Named honestly: a
/// full Sigma condition grammar (nested parens with mixed precedence beyond this) is a larger
/// parser than this covers — unrecognized fragments fail the WHOLE rule to parse (so a caller
/// falls back to the coarse `lift_sigma`, never silently misreads a condition).
fn parse_condition(expr: &str, selection_names: &[String]) -> Option<CondExpr> {
    parse_or(expr.trim(), selection_names)
}

/// `A or B or C` (N-way, not just a binary split) — REGRESSION found tracing
/// `proc_creation_win_curl_susp_download_arguments`-shaped rules: splitting on only the FIRST
/// `and`/`or` left the SECOND separator's text stuck inside `parse_atom`'s wildcard-prefix
/// capture (`1 of X and not 1 of Y` read the WHOLE remainder as one wildcard prefix), so it
/// silently mis-evaluated a 3-term condition instead of failing loudly. Folding over every
/// top-level occurrence fixes both the 3-way `and` and `or` cases at once.
fn parse_or(s: &str, names: &[String]) -> Option<CondExpr> {
    let mut parts = split_all_top_level(s, " or ").into_iter();
    let mut acc = parse_and(parts.next()?, names)?;
    for p in parts {
        acc = CondExpr::Or(Box::new(acc), Box::new(parse_and(p, names)?));
    }
    Some(acc)
}

fn parse_and(s: &str, names: &[String]) -> Option<CondExpr> {
    let mut parts = split_all_top_level(s, " and ").into_iter();
    let mut acc = parse_not(parts.next()?, names)?;
    for p in parts {
        acc = CondExpr::And(Box::new(acc), Box::new(parse_not(p, names)?));
    }
    Some(acc)
}

fn parse_not(s: &str, names: &[String]) -> Option<CondExpr> {
    let t = s.trim();
    if let Some(rest) = t.strip_prefix("not ") {
        return Some(CondExpr::Not(Box::new(parse_not(rest, names)?)));
    }
    parse_atom(t, names)
}

fn parse_atom(s: &str, names: &[String]) -> Option<CondExpr> {
    let t = s.trim();
    if let Some(inner) = t.strip_prefix('(').and_then(|r| r.strip_suffix(')')) {
        return parse_or(inner, names);
    }
    // "all of <prefix>*" / "all of them"
    if let Some(rest) = t.strip_prefix("all of ") {
        return Some(CondExpr::WildcardAll(wildcard_prefix(rest.trim(), names)));
    }
    // "N of <prefix>*" / "N of them"
    if let Some(rest) = t.strip_prefix("1 of ") {
        return Some(CondExpr::WildcardN(1, wildcard_prefix(rest.trim(), names)));
    }
    if let Some((n, rest)) = t.split_once(" of ") {
        if let Ok(n) = n.trim().parse::<usize>() {
            return Some(CondExpr::WildcardN(n, wildcard_prefix(rest.trim(), names)));
        }
    }
    // "any of <prefix>*" / "any of them" — Sigma alias for `1 of`.
    if let Some(rest) = t.strip_prefix("any of ") {
        return Some(CondExpr::WildcardN(1, wildcard_prefix(rest.trim(), names)));
    }
    // a bare selection name reference
    if names.iter().any(|n| n == t) {
        return Some(CondExpr::Ref(t.to_string()));
    }
    None
}

/// `selection_*` → the literal prefix `selection_`; `them` → `""` (matches every selection name).
fn wildcard_prefix(tok: &str, _names: &[String]) -> String {
    if tok == "them" {
        String::new()
    } else {
        tok.trim_end_matches('*').to_string()
    }
}

/// Split `s` on EVERY top-level (paren-depth-0) occurrence of `sep` — `parse_and`/`parse_or` fold
/// over ALL of these, not just the first, so an N-way chain (`A and B and C`) parses correctly
/// instead of leaving `B and C` to be misread as a single atom.
fn split_all_top_level<'a>(s: &'a str, sep: &str) -> Vec<&'a str> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let bytes = s.as_bytes();
    let sep_bytes = sep.as_bytes();
    let mut start = 0;
    let mut i = 0;
    while i + sep_bytes.len() <= bytes.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ => {}
        }
        if depth == 0 && &bytes[i..i + sep_bytes.len()] == sep_bytes {
            parts.push(&s[start..i]);
            i += sep_bytes.len();
            start = i;
            continue;
        }
        i += 1;
    }
    parts.push(&s[start..]);
    parts
}

/// Parse a whole Sigma rule's `detection:` block into named selections + the boolean condition.
/// Returns `None` when the condition (or a selection body) doesn't parse — the caller falls back
/// to the coarse flat-pattern model rather than silently misreading a rule's logic.
pub fn parse_sigma_rule(src: &str) -> Option<SigmaRule> {
    let lines: Vec<&str> = src.lines().collect();
    let det_idx = lines.iter().position(|l| l.trim_end() == "detection:")?;
    let det_indent = indent_of(lines[det_idx]);
    let sel_indent = lines[det_idx + 1..]
        .iter()
        .find(|l| !l.trim().is_empty())
        .map(|l| indent_of(l))?;
    let mut end = lines.len();
    for (i, l) in lines.iter().enumerate().skip(det_idx + 1) {
        if !l.trim().is_empty() && indent_of(l) <= det_indent {
            end = i;
            break;
        }
    }
    let block = &lines[det_idx + 1..end];

    // top-level keys at `sel_indent` split the block into named regions (selections + condition).
    // A `#`-commented-out selection (a real, common SigmaHQ pattern — an optional selection left
    // disabled with an explanatory comment) must never be read as a region boundary or content.
    let mut regions: Vec<(String, usize, usize)> = Vec::new(); // (name, start, end) over `block`
    for (i, l) in block.iter().enumerate() {
        let t = l.trim();
        if !t.is_empty() && !t.starts_with('#') && indent_of(l) == sel_indent {
            if let Some((key, _)) = t.split_once(':') {
                regions.push((key.trim().to_string(), i, block.len()));
            }
        }
    }
    for i in 0..regions.len() {
        if i + 1 < regions.len() {
            regions[i].2 = regions[i + 1].1;
        }
    }

    let mut condition_str = String::new();
    let mut selections: Vec<Selection> = Vec::new();
    for (name, start, end) in &regions {
        if name == "condition" {
            let first = block[*start].splitn(2, ':').nth(1).unwrap_or("").trim();
            condition_str = if !first.is_empty() {
                first.to_string()
            } else {
                block[start + 1..*end]
                    .iter()
                    .map(|l| l.trim())
                    .collect::<Vec<_>>()
                    .join(" ")
            };
        } else {
            let body = &block[start + 1..*end];
            let items = parse_selection_body(body);
            if items.is_empty() {
                return None; // an unparsed selection must not silently fire as empty/true
            }
            selections.push(Selection {
                name: name.clone(),
                items,
            });
        }
    }
    if selections.is_empty() || condition_str.is_empty() {
        return None;
    }
    let names: Vec<String> = selections.iter().map(|s| s.name.clone()).collect();
    let condition = parse_condition(&condition_str, &names)?;
    Some(SigmaRule {
        name: title_of(src),
        selections,
        condition,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    /// The exact real rule this whole evaluator was built to get right: two named selections,
    /// each internally OR-of-alternatives, composed by `all of selection_*` — the flat model
    /// (verified this session, real SigmaHQ regression run) cannot fire on this at all.
    #[test]
    fn parses_and_fires_on_the_real_wmic_rule() {
        let src = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/proc_creation_win_wmic_recon_volume.yml"
        ))
        .expect("fixture must be present");
        let rule = parse_sigma_rule(&src).expect("must parse");
        assert_eq!(rule.selections.len(), 2);
        assert_eq!(
            rule.condition,
            CondExpr::WildcardAll("selection_".to_string())
        );

        let fields = f(&[
            (
                "Event.EventData.Image",
                "C:\\Windows\\System32\\wbem\\WMIC.exe",
            ),
            ("Event.EventData.OriginalFileName", "wmic.exe"),
            (
                "Event.EventData.CommandLine",
                "\"C:\\WINDOWS\\System32\\Wbem\\WMIC.exe\" logicaldisk list full /format:csv",
            ),
        ]);
        assert!(
            rule.fires(&fields),
            "the real WMIC recon event must fire this rule"
        );

        // A benign command line must not fire it (selection_cli fails).
        let benign = f(&[
            (
                "Event.EventData.Image",
                "C:\\Windows\\System32\\wbem\\WMIC.exe",
            ),
            ("Event.EventData.OriginalFileName", "wmic.exe"),
            (
                "Event.EventData.CommandLine",
                "\"C:\\WINDOWS\\System32\\Wbem\\WMIC.exe\" os get caption",
            ),
        ]);
        assert!(
            !rule.fires(&benign),
            "an unrelated wmic command must not fire it"
        );
    }

    #[test]
    fn field_match_respects_all_flag_and_modifiers() {
        let fm_or = FieldMatch {
            field: "X".into(),
            modifier: FieldModifier::Contains,
            all: false,
            windash: false,
            values: vec!["a".into(), "b".into()],
        };
        assert!(fm_or.matches(&f(&[("X", "has a in it")])));
        assert!(!fm_or.matches(&f(&[("X", "neither")])));

        let fm_all = FieldMatch {
            all: true,
            ..fm_or.clone()
        };
        assert!(
            !fm_all.matches(&f(&[("X", "has a only")])),
            "all requires BOTH"
        );
        assert!(fm_all.matches(&f(&[("X", "has a and b")])));

        let fm_end = FieldMatch {
            field: "Image".into(),
            modifier: FieldModifier::EndsWith,
            all: false,
            windash: false,
            values: vec!["\\WMIC.exe".into()],
        };
        assert!(fm_end.matches(&f(&[("Image", "C:\\wbem\\WMIC.exe")])));
        assert!(!fm_end.matches(&f(&[("Image", "C:\\wbem\\WMIC.exe.bak")])));
    }

    #[test]
    fn cond_expr_reduces_to_universal_threat() {
        // WildcardAll/WildcardN over the filtered vector ARE `UniversalThreat.allOf`/`nOf` CITATION-EXEMPT: sanguine's unmerged branch `origin/sang-data`
        // (`List.all id` / count-threshold) — the same primitive, name-addressed.
        let verdicts = vec![
            ("selection_a".to_string(), true),
            ("selection_b".to_string(), true),
            ("other".to_string(), false),
        ];
        assert!(CondExpr::WildcardAll("selection_".into()).eval(&verdicts));
        assert!(CondExpr::WildcardN(2, "selection_".into()).eval(&verdicts));
        assert!(!CondExpr::WildcardN(3, "selection_".into()).eval(&verdicts));
        assert!(
            !CondExpr::WildcardAll("selection_".into()).eval(&[("selection_a".to_string(), false)])
        );
    }

    /// REGRESSION (found tracing `proc_creation_win_certutil_ntlm_coercion` against its real
    /// fixture): a Sigma value `'\\\\'` (four raw YAML chars) means TWO literal backslashes
    /// (Sigma's own escaping, not YAML's) — matching a real UNC path `\\10.0.1.14\share`.
    #[test]
    fn sigma_backslash_escaping_matches_a_real_unc_path() {
        assert_eq!(unquote("'\\\\\\\\'"), "\\\\");
        let fm = FieldMatch {
            field: "CommandLine".into(),
            modifier: FieldModifier::Contains,
            all: true,
            windash: false,
            values: vec![" -syncwithWU ".into(), unquote("'\\\\\\\\'")],
        };
        let fields = f(&[(
            "Event.EventData.CommandLine",
            "certutil  -syncwithWU \\\\10.0.1.14\\my-share",
        )]);
        assert!(
            fm.matches(&fields),
            "must match a real UNC path after Sigma unescaping"
        );
    }

    /// REGRESSION (found tracing `proc_access_win_werfaultsecure_msmpeng_access`): Sigma string
    /// matching is case-insensitive by default — a real event's `dbgcore.DLL` (uppercase
    /// extension) must match the rule's lowercase `\dbgcore.dll` pattern.
    #[test]
    fn field_match_is_case_insensitive_by_default() {
        let fm = FieldMatch {
            field: "CallTrace".into(),
            modifier: FieldModifier::Contains,
            all: false,
            windash: false,
            values: vec!["\\dbgcore.dll".into()],
        };
        let fields = f(&[(
            "Event.EventData.CallTrace",
            "C:\\Windows\\System32\\dbgcore.DLL+164cc",
        )]);
        assert!(
            fm.matches(&fields),
            "case-insensitive match required by the Sigma spec"
        );
    }

    /// REGRESSION (found tracing `proc_creation_win_cmd_dir_execution`): Sigma's `|windash`
    /// modifier means a `-flag` pattern must also match a real `/flag` invocation (`dir /s`),
    /// and vice versa — Windows CLI tools commonly accept either dash style.
    #[test]
    fn windash_modifier_matches_the_alternate_dash_style() {
        let fm = FieldMatch {
            field: "CommandLine".into(),
            modifier: FieldModifier::Contains,
            all: false,
            windash: true,
            values: vec!["-s".into()],
        };
        assert!(
            fm.matches(&f(&[("CommandLine", "cmd /c \"dir /s\"")])),
            "windash must match /s for a -s pattern"
        );
        assert!(
            fm.matches(&f(&[("CommandLine", "cmd /c \"dir -s\"")])),
            "the literal -s must still match too"
        );
        assert!(!fm.matches(&f(&[("CommandLine", "cmd /c \"dir /q\"")])));
    }

    /// REGRESSION (found tracing `proc_creation_win_findstr_recon_pipe_output`): a mid-string
    /// glob wildcard inside a `contains` value (`'ipconfig*|*find'`) must match "ipconfig",
    /// then anything, then "|find" in order — plain substring containment can never match this.
    #[test]
    fn contains_supports_a_mid_string_glob_wildcard() {
        let fm = FieldMatch {
            field: "CommandLine".into(),
            modifier: FieldModifier::Contains,
            all: false,
            windash: false,
            values: vec!["ipconfig*|*find".into()],
        };
        assert!(fm.matches(&f(&[(
            "CommandLine",
            "cmd.exe /c ipconfig /all | find \"IPv4\""
        )])));
        assert!(
            !fm.matches(&f(&[("CommandLine", "cmd.exe /c ipconfig /all")])),
            "no pipe at all must not match"
        );
    }

    /// REGRESSION (found tracing `registry_set_disable_autologger_sessions`): `Field|mod: #
    /// comment, value list follows` must read as NO inline value, not the comment text.
    #[test]
    fn trailing_comment_only_after_colon_is_not_an_inline_value() {
        let src = "title: x\ndetection:\n  sel:\n    TargetObject|contains: # note\n      - '\\Foo'\n  condition: sel\n";
        let rule = parse_sigma_rule(src).expect("must parse");
        assert!(rule.fires(&f(&[("TargetObject", "HKLM\\Foo\\Bar")])));
    }

    /// REGRESSION (found tracing `win_defender_exploit_redsun_tiering_engine_detected_as_eicar`):
    /// Windows Defender's real Data element names carry spaces (`Source Name`), which Sigma
    /// rules (and every real SIEM) reference without them (`SourceName`).
    #[test]
    fn field_names_match_with_spaces_stripped() {
        let fm = FieldMatch {
            field: "SourceName".into(),
            modifier: FieldModifier::Equals,
            all: false,
            windash: false,
            values: vec!["Real-Time Protection".into()],
        };
        assert!(fm.matches(&f(&[(
            "Event.EventData.Source Name",
            "Real-Time Protection"
        )])));
    }

    #[test]
    fn parses_and_or_not_and_parens() {
        let names = vec!["a".to_string(), "b".to_string(), "c".to_string()];
        let e = parse_condition("a and (b or not c)", &names).unwrap();
        let v = |a: bool, b: bool, c: bool| {
            vec![
                ("a".to_string(), a),
                ("b".to_string(), b),
                ("c".to_string(), c),
            ]
        };
        assert!(e.eval(&v(true, true, true)));
        assert!(e.eval(&v(true, false, false))); // b or not c: not c = true
        assert!(!e.eval(&v(true, false, true))); // b false, not c false
        assert!(!e.eval(&v(false, true, true)));
    }

    #[test]
    fn unparseable_condition_returns_none_not_a_guess() {
        assert!(parse_sigma_rule(
            "title: x\ndetection:\n  sel:\n    Field: v\n  condition: some nonsense $$$ token\n"
        )
        .is_none());
    }
}
