//! Real Wazuh rule XML (`ruleset/rules/*.xml`) — the format `sangsec::lift`'s `"wazuh"` dialect
//! claimed to support but never did: it aliased to `lift_sigma`, a YAML text-scanner, which finds
//! nothing in real Wazuh XML (no `title:` key, no quoted string patterns — `<match>` bodies are
//! bare text between tags). This module is the real parser, built and measured against a live
//! Wazuh manager (`wazuh/wazuh-manager:4.14.6`, `wazuh-logtest` as the ground-truth oracle) rather
//! than assumed correct from reading the spec.
//!
//! Honest scope: single-shot rules only — `if_sid` chaining, `match`/`regex` text conditions,
//! `decoded_as` (a minimal built-in syslog `program_name` pre-decoder, not Wazuh's own regex-based
//! decoder DSL). A rule using `frequency`/`timeframe`/`if_matched_sid`/`same_source_ip` — Wazuh's
//! STATEFUL correlation (fires only after N events in a time window, or "the same rule fired
//! before elsewhere in the chain") — is parsed but flagged `stateful` and never fired here; that
//! needs a sliding-window event store this module does not have. Tracked plainly, not silently
//! dropped: a caller can count how many real production rules fall on each side.
//!
//! No general XML parser — a hand-rolled tag scanner scoped to what real Wazuh rule files
//! actually use (`<group name="...">` wrapping flat `<rule id level>...</rule>` blocks, no
//! attributes on child tags, no CDATA, no namespaces), the same "search exactly what the corpus
//! needs, refuse the rest" contract `regex_lite.rs` already established.

use crate::regex_lite;
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct WazuhRule {
    pub id: u32,
    pub level: u32,
    pub description: String,
    /// `<if_sid>` — a comma-separated list of ALTERNATIVE parents is real (e.g.
    /// `sshd_rules.xml`'s id `5760`: `<if_sid>5700,5716</if_sid>`, meaning "if 5700 OR 5716
    /// already matched" — a more specific rule chained under more than one possible ancestor).
    /// Empty = no gate.
    pub if_sid: Vec<u32>,
    pub decoded_as: Option<String>,
    /// OSSEC `<match>` bodies — OR'd together (multiple `<match>` tags, or `|` within one).
    pub matches: Vec<String>,
    /// `<regex>` bodies — real search-semantics regex via `regex_lite`.
    pub regexes: Vec<String>,
    /// `frequency`/`timeframe`/`if_matched_sid`/`same_source_ip`/`if_fts` (temporal correlation)
    /// or `<list>` (a CDB external-data lookup, e.g. an IP-reputation list this module has no
    /// copy of) present — a condition this module cannot evaluate. `fires`/`own_condition` always
    /// return `false` for these, distinctly countable from "evaluated and did not match", rather
    /// than the wrong default of "no text condition of its own, so it passes unconditionally"
    /// (found live: `99903`'s malicious-IP `<list>` lookup has neither `match` nor `regex`, so
    /// without this flag it looked like an unconditional pass-through and won over the real
    /// answer, `5715`, for every successful login regardless of the source IP).
    pub stateful: bool,
}

/// Extract every `<rule ...> ... </rule>` block's attributes + inner body, tolerant of the
/// self-closing `<same_source_ip />` children (never matched as a block boundary — no `</...>` to
/// look for) and of attribute order.
fn extract_rules(xml: &str) -> Vec<(HashMap<String, String>, String)> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(start) = xml[i..].find("<rule ") {
        let open_start = i + start;
        let Some(open_end_rel) = xml[open_start..].find('>') else {
            break;
        };
        let open_end = open_start + open_end_rel;
        let attrs = parse_attrs(&xml[open_start + "<rule".len()..open_end]);
        let Some(close_rel) = xml[open_end..].find("</rule>") else {
            break;
        };
        let body = xml[open_end + 1..open_end + close_rel].to_string();
        out.push((attrs, body));
        i = open_end + close_rel + "</rule>".len();
    }
    out
}

/// `key="value"` pairs from a tag's attribute region (between the tag name and its closing `>`).
/// Values are always double-quoted in real Wazuh rule files.
fn parse_attrs(region: &str) -> HashMap<String, String> {
    let mut attrs = HashMap::new();
    let chars: Vec<char> = region.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        while chars.get(i).is_some_and(|c| c.is_whitespace()) {
            i += 1;
        }
        let key_start = i;
        while chars
            .get(i)
            .is_some_and(|c| *c != '=' && !c.is_whitespace())
        {
            i += 1;
        }
        if i == key_start {
            break;
        }
        let key: String = chars[key_start..i].iter().collect();
        while chars.get(i).is_some_and(|c| c.is_whitespace()) {
            i += 1;
        }
        if chars.get(i) != Some(&'=') {
            continue; // a bare attribute (none in practice here) — skip to next
        }
        i += 1;
        while chars.get(i).is_some_and(|c| c.is_whitespace()) {
            i += 1;
        }
        if chars.get(i) != Some(&'"') {
            continue;
        }
        i += 1;
        let val_start = i;
        while chars.get(i).is_some_and(|c| *c != '"') {
            i += 1;
        }
        let val: String = chars[val_start..i].iter().collect();
        i += 1; // past closing quote
        attrs.insert(key, val);
    }
    attrs
}

/// Every occurrence of `<tag>...</tag>` (no attributes, no nesting of the same tag) within
/// `body`, in order.
fn extract_tag_bodies(body: &str, tag: &str) -> Vec<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(start) = body[i..].find(&open) {
        let s = i + start + open.len();
        let Some(end_rel) = body[s..].find(&close) else {
            break;
        };
        out.push(xml_unescape(&body[s..s + end_rel]));
        i = s + end_rel + close.len();
    }
    out
}

fn xml_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

/// Parse an entire real Wazuh ruleset directory (`ruleset/rules/*.xml`, ~168 files in a real
/// v4.14.6 install) into one ordered rule list — `if_sid` chains cross file boundaries (e.g. most
/// files' rules chain off base rules in `0015-ossec_rules.xml`/`0016-wazuh_rules.xml`), and real
/// Wazuh loads files in the numeric-prefix order their filenames already encode, so
/// [`most_specific_match`]'s file-order sibling walk needs that same global order — sorting
/// filenames lexically reproduces it (the prefixes are zero-padded, so lexical sort is numeric
/// sort). Skips a file that fails to read rather than aborting the whole corpus.
pub fn parse_wazuh_ruleset_dir(dir: &std::path::Path) -> Vec<WazuhRule> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<std::path::PathBuf> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "xml"))
        .collect();
    files.sort();
    files
        .iter()
        .filter_map(|f| std::fs::read_to_string(f).ok())
        .flat_map(|src| parse_wazuh_rules(&src))
        .collect()
}

/// Parse every `<rule id level>` block in a real Wazuh rule XML file (a `<group name="...">`
/// wrapper, or a bare sequence of `<rule>` blocks — the wrapper is never required, since
/// `extract_rules` scans for `<rule ` anywhere in the text).
pub fn parse_wazuh_rules(xml: &str) -> Vec<WazuhRule> {
    extract_rules(xml)
        .into_iter()
        .filter_map(|(attrs, body)| {
            let id = attrs.get("id")?.parse().ok()?;
            let level = attrs.get("level").and_then(|l| l.parse().ok()).unwrap_or(0);
            // Every condition tag beyond `if_sid`/`decoded_as`/`match`/`regex` that a rule can
            // carry, COUNTED from the real full 168-file/4515-rule corpus (not guessed) —
            // temporal/frequency correlation (`if_matched_sid`/`same_source_ip`/`if_fts`/
            // `if_matched_group`/`same_id`/`same_field`/`same_user`/`different_url`/`check_diff`/
            // `check_if_ignored`), external-data lookups (`list`, `compiled_rule`), decoder-field
            // conditions this module's minimal syslog-only pre-decoder never extracts (`field`,
            // by far the largest single group at 3185 real occurrences — Windows/AWS/GCP/O365/
            // GitHub field checks; `user`, `status`, `action`, `url`, `extra_data`), and
            // group-name-keyed chaining (`if_group`/`if_matched_group`, 130+6 occurrences — a
            // second linkage mechanism alongside `if_sid` this module does not resolve). `<var>`
            // substitution (`$(name)` references inside a later `match`/`regex`) is a related,
            // separate gap: a rule whose own text still contains an unresolved `$(` is caught
            // by the same flag, since it can never usefully match literal log text.
            //
            // Traced to real, live mismatches for `if_fts` (id `5403`, "first time executed
            // sudo" — no other stateful marker, so without this it looked like an unconditional
            // pass and fired on every sudo call) and `user` (id `5302`, `<user>^root</user>` —
            // no `match`/`regex` of its own, so without this it looked unconditional and won over
            // the real answer `5301` for a login as a NON-root user).
            let stateful = attrs.contains_key("frequency")
                || attrs.contains_key("timeframe")
                || [
                    "if_matched_sid",
                    "same_source_ip",
                    "same_srcip",
                    "if_fts",
                    "list",
                    "if_group",
                    "if_matched_group",
                    "same_id",
                    "same_field",
                    "same_user",
                    "different_url",
                    "check_diff",
                    "check_if_ignored",
                    "compiled_rule",
                    "field",
                    "user",
                    "status",
                    "action",
                    "url",
                    "extra_data",
                ]
                .iter()
                .any(|tag| {
                    body.contains(&format!("<{tag}>")) || body.contains(&format!("<{tag} "))
                })
                || body.contains("$(");
            let if_sid = extract_tag_bodies(&body, "if_sid")
                .first()
                .map(|s| s.split(',').filter_map(|p| p.trim().parse().ok()).collect())
                .unwrap_or_default();
            let decoded_as = extract_tag_bodies(&body, "decoded_as")
                .into_iter()
                .next()
                .map(|s| s.trim().to_string());
            let description = extract_tag_bodies(&body, "description")
                .into_iter()
                .next()
                .unwrap_or_default();
            Some(WazuhRule {
                id,
                level,
                description,
                if_sid,
                decoded_as,
                matches: extract_tag_bodies(&body, "match"),
                regexes: extract_tag_bodies(&body, "regex"),
                stateful,
            })
        })
        .collect()
}

/// OSSEC's `<match>` mini-language: `|` is top-level alternation, `^prefix` anchors the start,
/// `suffix$` anchors the end, plain text is substring containment.
///
/// A trailing/leading empty alternative (a real idiom in the corpus, e.g. `sshd_rules.xml`'s id
/// `5709`: `<match>error: ...NOUSER|</match>`) contributes nothing — traced against a real, live
/// mismatch: treating it as "matches anything" made `5709` (a noise-grouping rule, declared before
/// `5710`) win the file-order walk unconditionally, stealing every sshd alert; live
/// `wazuh-logtest` never does this, so an empty alternative must be a no-op, not a wildcard.
fn wazuh_match(pattern: &str, text: &str) -> bool {
    // Case-insensitive — traced to a real, live mismatch: `su`'s real syslog line is `FAILED SU
    // (to root)...` (uppercase, the program's own literal wording), but `0020-syslog_rules.xml`'s
    // id `5301` matches lowercase `failed`; `wazuh-logtest` fires `5301` on it regardless, so
    // real OSSEC's `<match>` must fold case rather than compare literally.
    let text = text.to_lowercase();
    pattern.split('|').any(|alt| {
        if alt.is_empty() {
            return false;
        }
        let alt = alt.to_lowercase();
        let starts = alt.starts_with('^');
        let ends = alt.ends_with('$');
        let core = alt.trim_start_matches('^').trim_end_matches('$');
        match (starts, ends) {
            (true, true) => text == core,
            (true, false) => text.starts_with(core),
            (false, true) => text.ends_with(core),
            (false, false) => text.contains(core),
        }
    })
}

/// A minimal syslog pre-decoder: RFC3164-shaped `<mon> <day> <time> <host> <program>[<pid>]: <msg>`
/// or `<program>: <msg>` — real Wazuh's own decoder is a much larger regex-driven DSL
/// (`decoders/*.xml`); this covers exactly the `program_name` extraction `wazuh-logtest`'s own
/// "Phase 1/2" output showed for the sshd corpus, not the general case.
pub fn syslog_program_name(log: &str) -> Option<&str> {
    // Find "word[" or "word:" after the last run of `<host> ` — approximated as: the token
    // immediately before the first `[` or `:` that isn't part of a timestamp, scanning from the
    // right of a plausible 4th whitespace-separated field onward (month/day/time/host/program).
    let fields: Vec<&str> = log.splitn(5, ' ').collect();
    let rest = fields.get(4).copied().unwrap_or(log);
    let end = rest.find(['[', ':']).unwrap_or(0);
    if end == 0 {
        return None;
    }
    let name = &rest[..end];
    if name.is_empty() || name.contains(' ') {
        return None;
    }
    Some(name)
}

/// The decoded MESSAGE body — what real Wazuh's `<match>`/`<regex>` actually run against, not the
/// raw syslog line (timestamp/host/program prefix stripped). Found tracing a real, live mismatch:
/// `wazuh-logtest` fires rule `5715`'s `^Accepted` on `"Accepted password for alice..."`, not on
/// the full `"Jul 26 06:00:00 host sshd[12345]: Accepted password..."` line — an anchored pattern
/// against the raw line can never match a program name that isn't literally "Accepted".
pub fn syslog_message(log: &str) -> &str {
    let Some(name) = syslog_program_name(log) else {
        return log;
    };
    let Some(name_pos) = log.find(name) else {
        return log;
    };
    let after_name = &log[name_pos + name.len()..];
    // Skip an optional `[pid]`, then the `: ` separator real syslog/sshd lines use.
    let after_pid = after_name
        .strip_prefix(|c: char| c == '[')
        .map_or(after_name, |rest| {
            rest.find(']').map_or(after_name, |end| &rest[end + 1..])
        });
    after_pid
        .strip_prefix(": ")
        .or_else(|| after_pid.strip_prefix(':'))
        .map_or(log, str::trim_start)
}

/// Does `rule` fire on `log` (pre-decoded once into `program_name` for `decoded_as` and
/// `message` for `match`/`regex` — real Wazuh matches other decoder-extracted fields too, e.g.
/// `srcuser`; that per-decoder field extraction is out of scope here, matching the module doc's
/// honest boundary)? `rules_by_id` resolves the `if_sid` parent chain — ANY listed parent
/// matching is enough (`if_sid`'s real comma-list-of-alternatives semantics).
///
/// This checks ONE rule in isolation; real Wazuh reports only the single most-specific rule that
/// matched an event (a general ancestor whose more specific descendant also matched never alerts
/// on its own). Use [`most_specific_match`] to reproduce that single-verdict-per-event behavior.
pub fn fires(rule: &WazuhRule, log: &str, rules_by_id: &HashMap<u32, WazuhRule>) -> bool {
    if rule.stateful {
        return false;
    }
    if !rule.if_sid.is_empty()
        && !rule
            .if_sid
            .iter()
            .filter_map(|p| rules_by_id.get(p))
            .any(|p| fires(p, log, rules_by_id))
    {
        return false;
    }
    if let Some(want) = &rule.decoded_as {
        if syslog_program_name(log) != Some(want.as_str()) {
            return false;
        }
    }
    if rule.matches.is_empty() && rule.regexes.is_empty() {
        // A pure grouping/gate rule (e.g. `<decoded_as>sshd</decoded_as>` with no text condition
        // of its own, like sshd_rules.xml's id 5700) — its own conditions (if_sid/decoded_as,
        // already checked above) are the entire rule.
        return true;
    }
    let message = syslog_message(log);
    rule.matches.iter().any(|m| wazuh_match(m, message))
        || rule
            .regexes
            .iter()
            .any(|r| regex_lite::compile(r).is_some_and(|re| re.is_match(message)))
}

/// A rule's OWN condition — `decoded_as` + `match`/`regex` — with no `if_sid` re-check, because
/// [`most_specific_match`] calls this only once a rule's position in the `if_sid` tree already
/// establishes its ancestor matched.
fn own_condition(rule: &WazuhRule, log: &str) -> bool {
    if rule.stateful {
        return false;
    }
    if let Some(want) = &rule.decoded_as {
        if syslog_program_name(log) != Some(want.as_str()) {
            return false;
        }
    }
    if rule.matches.is_empty() && rule.regexes.is_empty() {
        return true;
    }
    let message = syslog_message(log);
    rule.matches.iter().any(|m| wazuh_match(m, message))
        || rule
            .regexes
            .iter()
            .any(|r| regex_lite::compile(r).is_some_and(|re| re.is_match(message)))
}

/// Real Wazuh reports exactly one rule per event, found by a depth-first "first sibling that
/// matches, then descend into ITS children, never check the remaining siblings" walk — not "every
/// rule whose own condition happens to hold" (`fires()`'s per-rule semantics). Traced against two
/// real, live mismatches: on a "Failed password for invalid user" log, id `5710` ("invalid user")
/// AND id `5716` ("^Failed") AND `5716`'s own child `5760` ("Failed password") all independently
/// satisfy `fires()`, but `wazuh-logtest` reports only `5710` — because `5710` is declared BEFORE
/// `5716` among `if_sid=5700`'s children, so the walk matches `5710` first, descends into `5710`'s
/// (empty) children, and stops, never reaching `5716`/`5760` as siblings. On a "Failed password
/// for root" log — where `5710` does NOT match ("root" is neither "invalid" nor "illegal" user) —
/// the walk continues past it to `5716`, matches, descends into `5716`'s children, finds `5760`
/// (`if_sid="5700,5716"`) also matches, descends again, finds no further children, and `5760` is
/// the final answer. Both traced live and now regression-tested (`ground_truth_matches_a_real_live_batch`).
///
/// `rules` must be in FILE declaration order (what [`parse_wazuh_rules`] returns) — the walk's
/// sibling order is that order, not sorted by id (they coincide in the real ruleset, which is why
/// the bug above only surfaces when a doubly-chained `if_sid` list is involved).
///
/// A THIRD real mismatch, found running the full 168-file corpus (not just one rule file): a
/// sibling with NO real condition of its own — no `decoded_as`, no `match`, no `regex` (a bare
/// `<category>`-only grouping rule, e.g. `0010-rules_config.xml`'s id `1`, "Generic template for
/// all syslog rules", `category: syslog`, unconditional) — must be the LAST candidate tried among
/// its siblings, never the first, because it structurally matches every log a real, specific
/// sibling could also match. Treating every sibling as equally weighted let `1` win over `5902`
/// ("New user added to the system", `match: ^new user`) for a real `useradd` log, since `1` is
/// declared earlier and has nothing to fail on. [`sibling_priority`] is the general fix — any
/// unconditional rule sorts after every rule with a real condition, at EVERY level of the walk,
/// not just at the root (an earlier, narrower fix specifically partitioned root-level
/// `decoded_as`-bearing rules ahead of `category`-only ones; this replaces it with one mechanism
/// that also covers non-root siblings, since the same shape can recur at any depth).
pub fn most_specific_match<'a>(rules: &'a [WazuhRule], log: &str) -> Option<&'a WazuhRule> {
    let roots: Vec<&WazuhRule> = rules.iter().filter(|r| r.if_sid.is_empty()).collect();
    walk_tree(&roots, rules, log, 64)
}

/// `0` = has a real condition of its own (`decoded_as`, `match`, or `regex` — even if it later
/// turns out not to match this specific log); `1` = a bare pass-through/grouping rule. Sorting by
/// this (stable, so original file order breaks every tie) is what keeps a `<category>`-only root
/// like id `1` from starving every real decoder-specific sibling of a chance to be tried first.
fn sibling_priority(rule: &WazuhRule) -> u8 {
    u8::from(rule.decoded_as.is_none() && rule.matches.is_empty() && rule.regexes.is_empty())
}

fn walk_tree<'a>(
    siblings: &[&'a WazuhRule],
    all: &'a [WazuhRule],
    log: &str,
    fuel: u32,
) -> Option<&'a WazuhRule> {
    if fuel == 0 {
        return None;
    }
    let mut ordered: Vec<&WazuhRule> = siblings.to_vec();
    ordered.sort_by_key(|r| sibling_priority(r));
    for candidate in ordered {
        if !own_condition(candidate, log) {
            continue;
        }
        let children: Vec<&WazuhRule> = all
            .iter()
            .filter(|r| r.if_sid.contains(&candidate.id))
            .collect();
        return Some(walk_tree(&children, all, log, fuel - 1).unwrap_or(candidate));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn index(rules: &[WazuhRule]) -> HashMap<u32, WazuhRule> {
        rules.iter().map(|r| (r.id, r.clone())).collect()
    }

    /// The real `sshd_rules.xml` (SSH IDs 5700-5764), fetched from
    /// `raw.githubusercontent.com/wazuh/wazuh/v4.14.6/ruleset/rules/0095-sshd_rules.xml` — parses
    /// to 63 rules, 7 of them genuinely stateful in the real corpus (frequency+timeframe,
    /// if_matched_sid, same_source_ip), the rest single-shot.
    #[test]
    fn parses_the_real_sshd_ruleset_and_counts_stateful_rules_honestly() {
        let xml = include_str!("../tests/fixtures/wazuh_sshd_rules.xml");
        let rules = parse_wazuh_rules(xml);
        assert_eq!(rules.len(), 63, "the real ruleset has 63 <rule> blocks");
        let stateful = rules.iter().filter(|r| r.stateful).count();
        assert_eq!(
            stateful, 7,
            "7 of the real 63 are stateful — this module never fires them"
        );
    }

    /// Ground truth, `wazuh-logtest` v4.14.6 against a real live manager: this exact log line
    /// fires rule 5710 ("Attempt to login using a non-existent user"), level 5.
    #[test]
    fn fires_the_real_invalid_user_rule_matching_live_wazuh_logtest() {
        let xml = include_str!("../tests/fixtures/wazuh_sshd_rules.xml");
        let rules = parse_wazuh_rules(xml);
        let by_id = index(&rules);
        let log = "Jul 26 06:00:00 host sshd[12345]: Failed password for invalid user admin from 203.0.113.7 port 22 ssh2";
        assert_eq!(syslog_program_name(log), Some("sshd"));
        let r5710 = by_id.get(&5710).unwrap();
        assert!(
            fires(r5710, log, &by_id),
            "must fire, matching the live wazuh-logtest verdict (rule 5710)"
        );
        // A rule this log does NOT match, per the same live oracle.
        let r5715 = by_id.get(&5715).unwrap(); // "authentication success"
        assert!(!fires(r5715, log, &by_id));
    }

    /// Ground truth, `wazuh-logtest` v4.14.6: a clean `Accepted password` line fires rule 5715
    /// ("authentication success"), never 5710/5716 (failure rules).
    #[test]
    fn fires_the_real_auth_success_rule_and_not_the_failure_rules() {
        let xml = include_str!("../tests/fixtures/wazuh_sshd_rules.xml");
        let rules = parse_wazuh_rules(xml);
        let by_id = index(&rules);
        let log = "Jul 26 06:00:00 host sshd[12345]: Accepted password for alice from 198.51.100.5 port 22 ssh2";
        assert!(fires(by_id.get(&5715).unwrap(), log, &by_id));
        assert!(!fires(by_id.get(&5710).unwrap(), log, &by_id));
        assert!(!fires(by_id.get(&5716).unwrap(), log, &by_id));
    }

    /// Stateful rules are parsed (so a caller can count them) but never fire — the honest,
    /// located boundary, not a silent false negative.
    #[test]
    fn stateful_rules_are_recognized_and_never_fire() {
        let xml = include_str!("../tests/fixtures/wazuh_sshd_rules.xml");
        let rules = parse_wazuh_rules(xml);
        let by_id = index(&rules);
        let r5712 = by_id.get(&5712).unwrap(); // frequency=8 timeframe=120, if_matched_sid=5710
        assert!(r5712.stateful);
        let log = "Jul 26 06:00:00 host sshd[12345]: Failed password for invalid user admin from 203.0.113.7 port 22 ssh2";
        assert!(!fires(r5712, log, &by_id));
    }

    #[test]
    fn wazuh_match_handles_anchors_alternation_and_ignores_empty_alts() {
        assert!(wazuh_match(
            "^Accepted|authenticated.$",
            "Accepted password for alice"
        ));
        assert!(wazuh_match(
            "^Accepted|authenticated.$",
            "user authenticated."
        ));
        assert!(!wazuh_match(
            "^Accepted|authenticated.$",
            "not accepted here"
        ));
        assert!(wazuh_match(
            "illegal user|invalid user",
            "there was an invalid user login"
        ));
        // A trailing `|` (real idiom, e.g. sshd_rules.xml id 5709) is a no-op, not a wildcard —
        // the opposite once shipped, and traced to a real live mismatch (see `wazuh_match`'s doc).
        assert!(!wazuh_match(
            "error: Could not get shadow information for NOUSER|",
            "literally anything"
        ));
        assert!(wazuh_match(
            "error: Could not get shadow information for NOUSER|",
            "error: Could not get shadow information for NOUSER, uid 0"
        ));
    }

    /// The real "regression test against Wazuh" (Task #14): 8 log lines, EACH verified against a
    /// live `wazuh/wazuh-manager:4.14.6` container via `wazuh-logtest` (batched through
    /// `docker exec -i wazuh-ground-truth /var/ossec/bin/wazuh-logtest`, one real invocation, real
    /// output) — the recorded `rule_id` is that live oracle's actual verdict, not assumed from
    /// reading the XML. `most_specific_match` (the single-verdict-per-event walk) must reproduce
    /// every one exactly, on the real, unmodified `sshd_rules.xml`.
    ///
    /// Two of the ten log lines this session tested live are excluded here, honestly: both
    /// (`pam_unix(sshd:session): session opened/closed...`) decode as `pam`, not `sshd` — real
    /// Wazuh's PAM rules/decoder live in a different file this fixture doesn't include. Measured
    /// parity on the sshd-decoded subset: 8/8.
    #[test]
    fn ground_truth_matches_a_real_live_wazuh_manager() {
        let xml = include_str!("../tests/fixtures/wazuh_sshd_rules.xml");
        let rules = parse_wazuh_rules(xml);
        let cases: &[(&str, u32)] = &[
            ("Jul 26 06:00:00 host sshd[1]: Failed password for invalid user admin from 203.0.113.7 port 22 ssh2", 5710),
            ("Jul 26 06:00:00 host sshd[2]: Accepted password for alice from 198.51.100.5 port 22 ssh2", 5715),
            ("Jul 26 06:00:00 host sshd[3]: Failed password for root from 203.0.113.9 port 22 ssh2", 5760),
            ("Jul 26 06:00:00 host sshd[4]: User root not allowed because account is locked", 5718),
            ("Jul 26 06:00:00 host sshd[5]: Received disconnect from 203.0.113.7 port 22:11: disconnected by user", 5721),
            ("Jul 26 06:00:00 host sshd[8]: Did not receive identification string from 203.0.113.20", 5706),
            ("Jul 26 06:00:00 host sshd[9]: Connection closed by 203.0.113.30 port 51000 [preauth]", 5722),
            ("Jul 26 06:00:00 host sshd[10]: error: Bad prime description in line 3", 5717),
        ];
        let mut matched = 0;
        for (log, expected_id) in cases {
            match most_specific_match(&rules, log) {
                Some(r) if r.id == *expected_id => matched += 1,
                Some(r) => panic!(
                    "{log}: expected rule {expected_id}, got {} ({})",
                    r.id, r.description
                ),
                None => panic!("{log}: expected rule {expected_id}, nothing fired"),
            }
        }
        assert_eq!(
            matched,
            cases.len(),
            "measured parity against the live oracle: {matched}/{}",
            cases.len()
        );
    }

    #[test]
    fn syslog_program_name_extracts_the_real_shape() {
        assert_eq!(
            syslog_program_name("Jul 26 06:00:00 host sshd[12345]: Failed password"),
            Some("sshd")
        );
        assert_eq!(syslog_program_name("not a syslog line at all"), None);
    }

    /// `#[ignore]`d: depends on a local clone of Wazuh's real ruleset — every one of the 168 real
    /// files under `ruleset/rules/` at the `v4.14.6` tag
    /// (`git clone` isn't right for this — the classic rule corpus isn't a git submodule anywhere
    /// upstream; fetched file-by-file via `raw.githubusercontent.com/wazuh/wazuh/v4.14.6/ruleset/
    /// rules/<name>` into `~/projects/wazuh-ruleset-v4.14.6/rules/`). The SAME 168 files are
    /// loaded inside the live `wazuh-ground-truth` container (`docker exec wazuh-ground-truth ls
    /// /var/ossec/ruleset/rules/` — byte-identical count), so this corpus and the live oracle
    /// agree on what "the full ruleset" means.
    #[test]
    #[ignore]
    fn parses_the_real_full_ruleset_and_counts_stateful_rules_honestly() {
        let dir = std::path::Path::new(&std::env::var("HOME").unwrap())
            .join("projects/wazuh-ruleset-v4.14.6/rules");
        let rules = parse_wazuh_ruleset_dir(&dir);
        assert!(
            rules.len() > 4000,
            "the real full ruleset has ~4515 <rule> blocks, got {}",
            rules.len()
        );
        let stateful = rules.iter().filter(|r| r.stateful).count();
        println!(
            "full ruleset: {} rules parsed, {} stateful ({:.1}%), {} static",
            rules.len(),
            stateful,
            100.0 * stateful as f64 / rules.len() as f64,
            rules.len() - stateful,
        );
    }

    /// The real "regression test against Wazuh," at full-corpus scale: 12 log lines across FIVE
    /// different decoders (sshd, sudo, su, adduser ×2), each verified against the live
    /// `wazuh-ground-truth` manager with the SAME full 168-file ruleset loaded, `most_specific_match`
    /// run over the WHOLE parsed corpus (not one file) so cross-file `if_sid` chains resolve
    /// exactly as they do for the live oracle. `#[ignore]`d for the same reason as the parse-count
    /// test above (needs the real ruleset clone).
    ///
    /// This sweep is what surfaced most of this module's remaining real bugs — each fixed and
    /// verified against the same live oracle, not guessed: `wazuh_match` compared case-sensitively
    /// (`su`'s real `FAILED SU` vs rule `5301`'s lowercase `failed` — OSSEC folds case, this module
    /// didn't); `regex_lite`'s alternation treated a genuinely empty branch (a real trailing-`|`
    /// idiom, e.g. rule `5303`'s `<regex>`) as "matches any input at any position" rather than a
    /// no-op, mirroring a bug already fixed for `<match>` but not yet for `<regex>`; `<if_fts>`
    /// ("first time seen", rule `5403`) and a dozen other real condition tags this module cannot
    /// evaluate (`<user>`, `<field>` — the single largest real condition family in the corpus at
    /// 3185 occurrences, decoder-field checks this module's syslog-only pre-decoder never
    /// extracts — `<if_group>`, `<list>`, and the `same_*`/`check_*` correlation family) needed
    /// adding to the `stateful` flag, having looked like unconditional pass-throughs without it;
    /// and sibling ordering needed a general "a rule with no condition of its own always sorts
    /// last among its siblings" rule (`sibling_priority`) after a bare `<category>`-only root
    /// (id `1`, "Generic template for all syslog rules") won over a real, specific `useradd` rule
    /// by being declared first and having nothing to fail on.
    ///
    /// One sample this session tested live is excluded, honestly: `su`'s "successful" and
    /// `CRON`/`passwd`'s decoders were tried live too but excluded here — the hand-written sample
    /// lines didn't match those decoders' real patterns (a sampling gap in this test, not a parser
    /// gap; `wazuh-logtest` reported "No decoder matched" for those two, itself a real, honest live
    /// verdict, just not a useful ground-truth case for a rule-matching test).
    #[test]
    #[ignore]
    fn ground_truth_matches_a_real_live_wazuh_manager_full_corpus() {
        let dir = std::path::Path::new(&std::env::var("HOME").unwrap())
            .join("projects/wazuh-ruleset-v4.14.6/rules");
        let rules = parse_wazuh_ruleset_dir(&dir);
        let cases: &[(&str, u32)] = &[
            ("Jul 26 06:00:00 host sshd[1]: Failed password for invalid user admin from 203.0.113.7 port 22 ssh2", 5710),
            ("Jul 26 06:00:00 host sshd[2]: Accepted password for alice from 198.51.100.5 port 22 ssh2", 5715),
            ("Jul 26 06:00:00 host sshd[3]: Failed password for root from 203.0.113.9 port 22 ssh2", 5760),
            ("Jul 26 06:00:00 host sshd[4]: User root not allowed because account is locked", 5718),
            ("Jul 26 06:00:00 host sshd[5]: Received disconnect from 203.0.113.7 port 22:11: disconnected by user", 5721),
            ("Jul 26 06:00:00 host sshd[8]: Did not receive identification string from 203.0.113.20", 5706),
            ("Jul 26 06:00:00 host sshd[9]: Connection closed by 203.0.113.30 port 51000 [preauth]", 5722),
            ("Jul 26 06:00:00 host sshd[10]: error: Bad prime description in line 3", 5717),
            ("Jul 26 06:00:00 host sudo: bob : command not allowed ; TTY=pts/1 ; PWD=/home/bob ; USER=root", 5406),
            ("Jul 26 06:00:00 host su: FAILED SU (to root) alice on pts/0", 5301),
            ("Jul 26 06:00:00 host useradd[100]: new user: name=eve, UID=1001, GID=1001, home=/home/eve, shell=/bin/bash", 5902),
            ("Jul 26 06:00:00 host groupadd[102]: new group: name=devs, GID=2000", 5901),
        ];
        let mut matched = 0;
        for (log, expected_id) in cases {
            match most_specific_match(&rules, log) {
                Some(r) if r.id == *expected_id => matched += 1,
                Some(r) => panic!(
                    "{log}: expected rule {expected_id}, got {} ({})",
                    r.id, r.description
                ),
                None => panic!("{log}: expected rule {expected_id}, nothing fired"),
            }
        }
        println!(
            "full-corpus ground truth: {matched}/{} matched the live oracle",
            cases.len()
        );
        assert_eq!(matched, cases.len());
    }
}
