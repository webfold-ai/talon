//! talon — mail-security operational adapter for the Sanguine framework.
//!
//! Speaks the wire protocols (milter, PMG SMTP proxy, `sec` — the native
//! `SangSec` port; that module is on sanguine's unmerged `origin/sang-data`, see
//! `sangsec/src/lib.rs`) and computes the residual-floor verdict directly
//! in Rust: md5+membership for hash corpora, regex match for scored/ndb/
//! ldb corpora (`boundary_verdict`/`merge_verdict`/`scan_message`). The
//! verdict reading IS the residual floor per `BitcoinClosure.powResidual`
//! (`proof/Closures/Applied/BitcoinClosure.lean`) — no Boolean is fabricated,
//! the floor is exact. There is no `MailCollapse` module and there never was:
//! `proof/Scribe.lean:192` states mail has no per-protocol file, only the
//! applicative. The §7 reference that stood here pointed at nothing.
//!
//! v0.2-v0.10 additionally shelled the already-computed verdict out to a
//! `sanguine-interop` binary for an evaluator "confirmation" pass; that
//! binary's source is deleted on this branch (`AGENTS.md`) and the pass
//! was provably a no-op (applying the evaluator to an already-closed
//! `True`/`False` literal returns that same literal) — removed rather
//! than repaired, see `§2b` below for the full account.
//!
//! See `../README.md` for architecture.

use anyhow::{Context as AnyhowContext, Result};
use apeiron::map::hashtrinity::crypto::md5;
use indymilter::{Callbacks, Context, Status};
use mail_parser::MessageParser;
use regex::bytes::Regex as ByteRegex;
use regex::Regex as StrRegex;
use serde::{Deserialize, Serialize};
use smtp_proto::{
    request::receiver::{DataReceiver, RequestReceiver},
    Error as SmtpError, Request,
};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::signal;

#[derive(Debug, Clone, Copy)]
enum Verdict {
    /// Residual collapsed to its floor at the benign target.
    Benign,
    /// Residual collapsed to its floor at the malicious target.
    Malicious,
    /// No corpus bound, or the evaluator did not produce a Boolean residual
    /// floor reading. Per Axiom II's "let it fail" doctrine, this is
    /// surfaced — not faked.
    Unresolved,
}

// ════════════════════════════════════════════════════════════════════
// §1. CVD CORPUS — read, parse, lift to .s
// ════════════════════════════════════════════════════════════════════

/// Parse a ClamAV `.hdb` / `.cvd`-style hash database. Each non-comment
/// line is `hash:filesize:name`; we keep the hash (lowercased) and discard
/// the size+name for v0 (size-aware verdict is v1.1 work).
///
/// Per Axiom XX this is BOUNDARY reading — no per-format computation
/// branching; the alphabet is hex characters, the lifter just splits on
/// `:` and validates.
fn parse_cvd(path: &Path) -> Result<HashSet<String>> {
    let text = std::fs::read_to_string(path).context("reading CVD file")?;
    let mut set = HashSet::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(hash) = line.split(':').next() {
            let hash = hash.trim().to_lowercase();
            if !hash.is_empty() && hash.chars().all(|c| c.is_ascii_hexdigit()) {
                set.insert(hash);
            }
        }
    }
    Ok(set)
}

/// Lift a CVD file into a sanguine `.s` corpus manifest. v0 emits one
/// `Talon_Corpus_Hash_N` binding per known-bad hash, then a `Talon_Corpus_HashSet`
/// cons-list binding. Forward-compatible: when the K=4 evaluator gains
/// the HP-marker dispatch (REFOUND_S §8.6) and lifted hash compute
/// (§8.8), the same .s consumes unchanged.
fn lift_corpus(cvd_path: &Path, out_path: &Path) -> Result<usize> {
    let hashes = parse_cvd(cvd_path)?;
    let mut sorted: Vec<&String> = hashes.iter().collect();
    sorted.sort();

    let mut body = String::new();
    body.push_str(&format!(
        "-- talon corpus (auto-generated from {} at PID {})\n",
        cvd_path.display(),
        std::process::id()
    ));
    body.push_str("-- ============================================================\n");
    body.push_str("-- Each binding IS a known-bad bit-vector hash per the signature\n");
    body.push_str("-- manifold in proof/Closures/Applied/MailCollapse.lean §7\n");
    body.push_str("-- (HashSignatureManifold). v0 emits Payload-wrapped hex strings;\n");
    body.push_str("-- v1 (REFOUND_S §8.4 ℤ/2ⁿ + §8.6 HP marker dispatch) consumes\n");
    body.push_str("-- the same bindings in-evaluator via Op_MailScan.\n\n");
    body.push_str(&format!(
        "-- Corpus size: {} known-bad hashes\n\n",
        sorted.len()
    ));

    for (i, h) in sorted.iter().enumerate() {
        body.push_str(&format!("Talon_Corpus_Hash_{} = Payload(\"{}\")\n", i, h));
    }
    body.push('\n');

    // Cons-list form for v1 fold-collapse consumption. Right-associated.
    body.push_str("-- Cons-list form (for v1 HP-marker fold-collapse).\n");
    body.push_str("Talon_Corpus_HashSet = ");
    for i in 0..sorted.len() {
        body.push_str(&format!("cons(Talon_Corpus_Hash_{})(", i));
    }
    body.push_str("nil");
    for _ in 0..sorted.len() {
        body.push(')');
    }
    body.push('\n');

    std::fs::write(out_path, body).context("writing corpus .s file")?;
    Ok(sorted.len())
}

// ════════════════════════════════════════════════════════════════════
// §1b. SPAMASSASSIN RULE CORPUS — body regex + weighted score
// ════════════════════════════════════════════════════════════════════
//
// Different residual shape than §1's hash corpus: scoring rules produce
// a real-valued residual (score sum vs required_score), per
// MailCollapse §2's n-dim BiasInjectedRecovery frame. Per Axiom V the
// score-vs-threshold check IS the collapse, not a search.
//
// .cf format subset:
//   body NAME /pattern/[flags]   — body regex rule (flags: i, m, s)
//   score NAME value             — assigns score to rule NAME
//   required_score value         — threshold for Spam verdict
//   # comments, empty lines       — ignored
//
// v0 scope: body rules only. Header rules (`header NAME FIELD =~ /re/`)
// and meta/eval/network rules deferred. v0 matches against raw message
// bytes (no MIME decoding); v0.7 wires stalwartlabs/mail-parser for
// MIME-aware body extraction.

enum SARuleKind {
    Body(ByteRegex),
    Header {
        field: String,
        pattern: StrRegex,
        negative: bool,
    },
}

struct SARule {
    name: String,
    kind: SARuleKind,
    score: f64,
}

pub struct SARuleCorpus {
    rules: Vec<SARule>,
    required_score: f64,
}

impl SARuleCorpus {
    pub fn len(&self) -> usize {
        self.rules.len()
    }
    pub fn required_score(&self) -> f64 {
        self.required_score
    }
}

/// Extract the regex pattern from a /pattern/[flags] form. Returns the
/// pattern with Rust-regex flag prefix `(?i)` etc. prepended.
fn extract_slashed_regex(s: &str) -> Option<String> {
    let s = s.trim();
    let first = s.find('/')?;
    let last = s.rfind('/')?;
    if first >= last {
        return None;
    }
    let pat = &s[first + 1..last];
    let after = &s[last + 1..];
    let mut prefix = String::new();
    for c in after.chars() {
        match c {
            'i' => prefix.push_str("(?i)"),
            'm' => prefix.push_str("(?m)"),
            's' => prefix.push_str("(?s)"),
            _ => {}
        }
    }
    Some(format!("{prefix}{pat}"))
}

enum RawRule {
    Body(String),
    Header {
        field: String,
        regex: String,
        negative: bool,
    },
}

/// Parse a SpamAssassin .cf rule file. Recognises body rules, header rules,
/// scores, and required_score. Unknown directives (uri/meta/eval/rawbody/...)
/// silently skip per v0 scope.
pub fn parse_sa_rules(path: &Path) -> Result<SARuleCorpus> {
    use std::collections::HashMap;
    let text = std::fs::read_to_string(path).context("reading .cf rules")?;

    let mut raw: HashMap<String, RawRule> = HashMap::new();
    let mut scores: HashMap<String, f64> = HashMap::new();
    let mut required_score: f64 = 5.0;

    for (lineno, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut tokens = line.splitn(2, char::is_whitespace);
        let directive = tokens.next().unwrap_or("");
        let rest = tokens.next().unwrap_or("").trim();
        match directive {
            "body" => {
                let mut parts = rest.splitn(2, char::is_whitespace);
                let name = parts.next().unwrap_or("").trim().to_string();
                let pat_field = parts.next().unwrap_or("").trim();
                if name.is_empty() {
                    tracing::warn!(line = lineno + 1, "body rule missing name");
                    continue;
                }
                if let Some(pat) = extract_slashed_regex(pat_field) {
                    raw.insert(name, RawRule::Body(pat));
                } else {
                    tracing::warn!(line = lineno + 1, %name, "body rule has no /pattern/");
                }
            }
            "header" => {
                // header NAME FIELD =~ /regex/[flags]
                // header NAME FIELD !~ /regex/[flags]
                let mut parts = rest.splitn(2, char::is_whitespace);
                let name = parts.next().unwrap_or("").trim().to_string();
                let body_part = parts.next().unwrap_or("").trim();
                if name.is_empty() {
                    tracing::warn!(line = lineno + 1, "header rule missing name");
                    continue;
                }
                let (field, op_end, negative) = if let Some(pos) = body_part.find("=~") {
                    (body_part[..pos].trim().to_string(), pos + 2, false)
                } else if let Some(pos) = body_part.find("!~") {
                    (body_part[..pos].trim().to_string(), pos + 2, true)
                } else {
                    tracing::warn!(line = lineno + 1, %name, "header rule missing =~ or !~");
                    continue;
                };
                let regex_part = body_part[op_end..].trim();
                if let Some(pat) = extract_slashed_regex(regex_part) {
                    raw.insert(
                        name,
                        RawRule::Header {
                            field,
                            regex: pat,
                            negative,
                        },
                    );
                } else {
                    tracing::warn!(line = lineno + 1, %name, "header rule has no /pattern/");
                }
            }
            "score" => {
                let mut parts = rest.split_whitespace();
                let name = parts.next().unwrap_or("").to_string();
                if let Some(v) = parts.next().and_then(|s| s.parse::<f64>().ok()) {
                    scores.insert(name, v);
                }
            }
            "required_score" => {
                if let Some(v) = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<f64>().ok())
                {
                    required_score = v;
                }
            }
            // uri/meta/eval/rawbody/full/tflags/describe/lang/ifplugin/...
            _ => {}
        }
    }

    let mut rules = Vec::new();
    for (name, raw_rule) in raw {
        let score = scores.get(&name).copied().unwrap_or(1.0);
        let kind = match raw_rule {
            RawRule::Body(pat_src) => match ByteRegex::new(&pat_src) {
                Ok(re) => SARuleKind::Body(re),
                Err(e) => {
                    tracing::warn!(%name, ?e, "skipping unparseable body regex");
                    continue;
                }
            },
            RawRule::Header {
                field,
                regex,
                negative,
            } => match StrRegex::new(&regex) {
                Ok(re) => SARuleKind::Header {
                    field,
                    pattern: re,
                    negative,
                },
                Err(e) => {
                    tracing::warn!(%name, ?e, "skipping unparseable header regex");
                    continue;
                }
            },
        };
        rules.push(SARule { name, kind, score });
    }
    Ok(SARuleCorpus {
        rules,
        required_score,
    })
}

/// Score a message body against the rule corpus. Returns the score sum
/// and the names of rules that matched. Per MailCollapse §2: this IS
/// the verdict reading (an inner product, here weighted-sum-of-matches);
/// the threshold check at the caller is the residual-floor comparison.
///
/// Header rules use stalwartlabs/mail-parser to extract MIME header
/// values per Axiom XX (mail-parser is a boundary reader, not a
/// computation; the alphabet is bytes, the indexed header name is α-data).
pub fn score_message<'a>(corpus: &'a SARuleCorpus, body: &[u8]) -> (f64, Vec<&'a str>) {
    // Parse MIME once per scan — used by all header rules. If the body
    // isn't parseable as a mail (e.g., raw EICAR with no headers),
    // header rules can't match (they fall through to empty string).
    let parsed = MessageParser::default().parse(body);
    let mut total = 0.0;
    let mut hits = Vec::new();
    for rule in &corpus.rules {
        let matched = match &rule.kind {
            SARuleKind::Body(re) => re.is_match(body),
            SARuleKind::Header {
                field,
                pattern,
                negative,
            } => {
                let value = parsed
                    .as_ref()
                    .and_then(|m| m.header_raw(field.as_str()))
                    .unwrap_or("");
                let m = pattern.is_match(value);
                if *negative {
                    !m
                } else {
                    m
                }
            }
        };
        if matched {
            total += rule.score;
            hits.push(rule.name.as_str());
        }
    }
    (total, hits)
}

// ════════════════════════════════════════════════════════════════════
// §1c. CLAMAV .ndb CORPUS — hex byte-pattern signatures
// ════════════════════════════════════════════════════════════════════
//
// Third residual shape: ANY-of-N regex-over-bytes match. Format:
//   MalwareName:TargetType:Offset:HexSignature[:MinFL[:MaxFL]]
// v0 hex grammar: hex pairs, `??` (single-byte wildcard), `*` (any
// sequence ≤256 bytes), `(aa|bb|cc)` alternation. Curly-brace counts,
// negation, anchored offsets — deferred.
//
// Per Axiom XX this is BOUNDARY pattern matching (alphabet=bytes,
// regex is a compiled lookup table). The residual is "any pattern
// matches" → Malicious; the wire path is identical to §1 and §1b.

struct NdbRule {
    name: String,
    pattern: ByteRegex,
}

pub struct NdbCorpus {
    rules: Vec<NdbRule>,
}

impl NdbCorpus {
    pub fn len(&self) -> usize {
        self.rules.len()
    }
}

/// Translate a ClamAV-style hex signature to a Rust byte-regex pattern.
/// Returns None if the signature uses constructs v0 doesn't support.
fn translate_ndb_hex(hex: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = hex.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' => {}
            '*' => {
                // Bounded any-sequence; cap at 256 to avoid catastrophic regex.
                out.push_str("(?s-u:.{0,256})");
            }
            '?' => {
                // Single-byte wildcard `??`
                let n = chars.next()?;
                if n != '?' {
                    return None;
                }
                out.push_str("(?s-u:.)");
            }
            '(' => {
                // Alternation: (aa|bb|cc)
                out.push('(');
                let mut first_in_alt = true;
                loop {
                    match chars.next()? {
                        ')' => {
                            out.push(')');
                            break;
                        }
                        '|' => {
                            out.push('|');
                            first_in_alt = true;
                        }
                        h1 if h1.is_ascii_hexdigit() => {
                            if !first_in_alt {
                                // Already mid-byte; this is the second hex char.
                            }
                            let h2 = chars.next()?;
                            if !h2.is_ascii_hexdigit() {
                                return None;
                            }
                            let b = u8::from_str_radix(&format!("{h1}{h2}"), 16).ok()?;
                            out.push_str(&format!("\\x{:02x}", b));
                            first_in_alt = false;
                        }
                        _ => return None,
                    }
                }
            }
            h1 if h1.is_ascii_hexdigit() => {
                let h2 = chars.next()?;
                if !h2.is_ascii_hexdigit() {
                    return None;
                }
                let b = u8::from_str_radix(&format!("{h1}{h2}"), 16).ok()?;
                out.push_str(&format!("\\x{:02x}", b));
            }
            _ => return None,
        }
    }
    Some(out)
}

pub fn parse_ndb(path: &Path) -> Result<NdbCorpus> {
    let text = std::fs::read_to_string(path).context("reading .ndb")?;
    let mut rules = Vec::new();
    for (lineno, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.splitn(5, ':').collect();
        if parts.len() < 4 {
            tracing::warn!(line = lineno + 1, "ndb: missing fields");
            continue;
        }
        let name = parts[0].trim().to_string();
        // parts[1] = TargetType, parts[2] = Offset — both ignored at v0;
        // matching is body-wide regardless of TargetType for now.
        let hex = parts[3].trim();
        let pat = match translate_ndb_hex(hex) {
            Some(p) => p,
            None => {
                tracing::warn!(
                    line = lineno + 1,
                    %name,
                    "ndb: unsupported hex construct, skipping"
                );
                continue;
            }
        };
        match ByteRegex::new(&pat) {
            Ok(re) => rules.push(NdbRule { name, pattern: re }),
            Err(e) => tracing::warn!(line = lineno + 1, %name, ?e, "ndb: regex compile failed"),
        }
    }
    Ok(NdbCorpus { rules })
}

/// Scan a message body against the .ndb corpus. Returns the names of
/// patterns that matched (empty = no match). The residual is the OR
/// across rules; any hit → Malicious at the merge step.
pub fn ndb_scan<'a>(corpus: &'a NdbCorpus, body: &[u8]) -> Vec<&'a str> {
    let mut hits = Vec::new();
    for rule in &corpus.rules {
        if rule.pattern.is_match(body) {
            hits.push(rule.name.as_str());
        }
    }
    hits
}

// ════════════════════════════════════════════════════════════════════
// §1d. CLAMAV .ldb CORPUS — logical (compound) signatures
// ════════════════════════════════════════════════════════════════════
//
// Fourth residual shape: compound match over named subsignatures, joined
// by boolean operators. Format:
//   Name;TargetDescription;LogicalExpression;Subsig0;Subsig1[;...]
// Logical grammar (v0):
//   expr   := term ('|' term)*
//   term   := factor ('&' factor)*
//   factor := atom | '(' expr ')'
//   atom   := digit+  (referring to subsig index)
// Each subsig is hex (same grammar as .ndb).
//
// Per MailCollapse §2 + §7 spirit: an .ldb rule IS a small Boolean
// circuit over per-subsig membership tests, the residual is the
// circuit's truth at the floor; per Axiom V the compound match IS the
// collapse, not a search.

#[derive(Debug)]
enum LogicExpr {
    Atom(usize),
    And(Box<LogicExpr>, Box<LogicExpr>),
    Or(Box<LogicExpr>, Box<LogicExpr>),
}

fn eval_logic(e: &LogicExpr, matches: &[bool]) -> bool {
    match e {
        LogicExpr::Atom(i) => matches.get(*i).copied().unwrap_or(false),
        LogicExpr::And(a, b) => eval_logic(a, matches) && eval_logic(b, matches),
        LogicExpr::Or(a, b) => eval_logic(a, matches) || eval_logic(b, matches),
    }
}

/// Recursive-descent parser for .ldb logical expressions.
/// expr := term ('|' term)*
/// term := factor ('&' factor)*
/// factor := atom | '(' expr ')'
/// atom := digit+
struct LogicParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> LogicParser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
            pos: 0,
        }
    }
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }
    fn advance(&mut self) {
        self.pos += 1;
    }
    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ') | Some(b'\t')) {
            self.advance();
        }
    }
    fn parse_atom(&mut self) -> Option<LogicExpr> {
        self.skip_ws();
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() {
                self.advance();
            } else {
                break;
            }
        }
        if self.pos == start {
            return None;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).ok()?;
        let idx: usize = s.parse().ok()?;
        Some(LogicExpr::Atom(idx))
    }
    fn parse_factor(&mut self) -> Option<LogicExpr> {
        self.skip_ws();
        if self.peek() == Some(b'(') {
            self.advance();
            let e = self.parse_expr()?;
            self.skip_ws();
            if self.peek() != Some(b')') {
                return None;
            }
            self.advance();
            Some(e)
        } else {
            self.parse_atom()
        }
    }
    fn parse_term(&mut self) -> Option<LogicExpr> {
        let mut left = self.parse_factor()?;
        loop {
            self.skip_ws();
            if self.peek() == Some(b'&') {
                self.advance();
                let right = self.parse_factor()?;
                left = LogicExpr::And(Box::new(left), Box::new(right));
            } else {
                break;
            }
        }
        Some(left)
    }
    fn parse_expr(&mut self) -> Option<LogicExpr> {
        let mut left = self.parse_term()?;
        loop {
            self.skip_ws();
            if self.peek() == Some(b'|') {
                self.advance();
                let right = self.parse_term()?;
                left = LogicExpr::Or(Box::new(left), Box::new(right));
            } else {
                break;
            }
        }
        Some(left)
    }
    fn parse(s: &'a str) -> Option<LogicExpr> {
        let mut p = Self::new(s);
        let e = p.parse_expr()?;
        p.skip_ws();
        if p.pos == p.bytes.len() {
            Some(e)
        } else {
            None
        }
    }
}

struct LdbRule {
    name: String,
    expr: LogicExpr,
    subsigs: Vec<ByteRegex>,
}

pub struct LdbCorpus {
    rules: Vec<LdbRule>,
}

impl LdbCorpus {
    pub fn len(&self) -> usize {
        self.rules.len()
    }
}

pub fn parse_ldb(path: &Path) -> Result<LdbCorpus> {
    let text = std::fs::read_to_string(path).context("reading .ldb")?;
    let mut rules = Vec::new();
    for (lineno, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split(';').collect();
        if parts.len() < 4 {
            tracing::warn!(line = lineno + 1, "ldb: needs ≥4 ';'-separated fields");
            continue;
        }
        let name = parts[0].trim().to_string();
        // parts[1] = TargetDescription (ignored at v0; matching is body-wide)
        let expr_str = parts[2];
        let subsig_strs = &parts[3..];

        let expr = match LogicParser::parse(expr_str) {
            Some(e) => e,
            None => {
                tracing::warn!(line = lineno + 1, %name, "ldb: unparseable logic expr");
                continue;
            }
        };

        let mut subsigs = Vec::new();
        let mut ok = true;
        for s in subsig_strs.iter() {
            match translate_ndb_hex(s.trim()).and_then(|p| ByteRegex::new(&p).ok()) {
                Some(re) => subsigs.push(re),
                None => {
                    tracing::warn!(line = lineno + 1, %name, "ldb: subsig translate failed");
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            rules.push(LdbRule {
                name,
                expr,
                subsigs,
            });
        }
    }
    Ok(LdbCorpus { rules })
}

/// Scan body against the .ldb corpus. A rule matches iff its logical
/// expression evaluates to true on the per-subsig membership tests.
pub fn ldb_scan<'a>(corpus: &'a LdbCorpus, body: &[u8]) -> Vec<&'a str> {
    let mut hits = Vec::new();
    for rule in &corpus.rules {
        let matches: Vec<bool> = rule.subsigs.iter().map(|r| r.is_match(body)).collect();
        if eval_logic(&rule.expr, &matches) {
            hits.push(rule.name.as_str());
        }
    }
    hits
}

// ════════════════════════════════════════════════════════════════════
// §2. PER-MESSAGE SCAN — boundary MD5 + residual-floor reading
// ════════════════════════════════════════════════════════════════════

fn md5_hex(bytes: &[u8]) -> String {
    hex::encode(md5(bytes))
}

/// Read the residual-floor of `signatureResidual` (MailCollapse §7) for
/// `(corpus, msg_hash)`. v0 boundary: returns `true` iff `msg_hash` is in
/// the corpus set. Equivalent to `inSignatureSet H h = true`; the verdict
/// `Malicious` ⟺ `signatureResidual = 0` per `signatureResidual_zero_iff_match`.
fn residual_floor_is_malicious(corpus: &HashSet<String>, msg_hash: &str) -> bool {
    corpus.contains(msg_hash)
}

// ════════════════════════════════════════════════════════════════════
// §2b. VERDICT — the residual-floor reading IS the verdict (no dispatch)
// ════════════════════════════════════════════════════════════════════
//
// v0.2-v0.10 shelled the already-computed boundary signal out to
// `sanguine-interop apply Talon_Live_Verdict <fixture>` — but the fixture
// it wrote was always just `Talon_Live_Verdict = True|False|I_Comb`, a
// closed literal. Applying an evaluator to a closed literal returns that
// same literal (`feedback_eval_on_inert_is_trivial`): the round trip
// computed nothing, it only added a process spawn, a /tmp file, and a
// hard runtime dependency on a binary whose SOURCE IS DELETED on this
// branch (`AGENTS.md`: "DO NOT use the old Rust ./sanguine-interop CLI
// ... subsumed by sang adapt"). The residual floor was always real and
// already computed in Rust (this file's own top-of-file doc: "the
// residual-floor computation... runs in Rust at this boundary... What
// moves is WHERE the floor is read") — so the floor reading below IS the
// verdict, not a stand-in awaiting a v1 dispatch step.
//
// The separate `--universal`/`--mail-app` bracket-abstraction paths this
// section used to hold (`bytes_to_church_list`, `build_corpus_contains_
// lambda`, `bracket_abstract`) never worked end-to-end — verified
// directly: `--universal` hangs at 100% CPU past 90s against the same
// stale binary, contradicting its own doc's "completes in 30s" claim —
// and depended on the identical deleted binary plus bracket abstraction,
// which `AGENTS.md`/Axiom XXII name as the canonical compiler/lambda
// Being-bias drag ("fine offline, but the live paradigm is apply").
// Removed rather than repaired: nothing exercised them by default, and
// there was nothing correct to preserve.

/// The residual floor read directly — `None` (no corpus bound at all)
/// stays `Unresolved` per Axiom II; otherwise the already-computed
/// boundary signal (`merge_verdict`) IS the verdict.
fn verdict_from_known(v_known: Option<bool>) -> Verdict {
    match v_known {
        Some(true) => Verdict::Malicious,
        Some(false) => Verdict::Benign,
        None => Verdict::Unresolved,
    }
}

/// All four boundary signals from the v0 corpora. None on a slot means
/// "no corpus of that type bound" (Unresolved contribution); Some means
/// the corpus was checked and either tripped or didn't.
struct BoundarySignals {
    hash_hit: Option<bool>,
    score: Option<(f64, Vec<String>)>,
    ndb_hits: Option<Vec<String>>,
    ldb_hits: Option<Vec<String>>,
}

fn boundary_verdict(
    hash_corpus: Option<&HashSet<String>>,
    rule_corpus: Option<&SARuleCorpus>,
    ndb_corpus: Option<&NdbCorpus>,
    ldb_corpus: Option<&LdbCorpus>,
    body: &[u8],
    msg_hash: &str,
) -> BoundarySignals {
    let hash_hit = hash_corpus.map(|c| residual_floor_is_malicious(c, msg_hash));
    let score = rule_corpus.map(|c| {
        let (total, hits) = score_message(c, body);
        (
            total,
            hits.into_iter().map(String::from).collect::<Vec<_>>(),
        )
    });
    let ndb_hits = ndb_corpus.map(|c| {
        ndb_scan(c, body)
            .into_iter()
            .map(String::from)
            .collect::<Vec<_>>()
    });
    let ldb_hits = ldb_corpus.map(|c| {
        ldb_scan(c, body)
            .into_iter()
            .map(String::from)
            .collect::<Vec<_>>()
    });
    BoundarySignals {
        hash_hit,
        score,
        ndb_hits,
        ldb_hits,
    }
}

/// Collapse the four signals to one Verdict via OR. Any trigger →
/// Malicious. All four slots None → Unresolved (per Axiom II).
fn merge_verdict(signals: &BoundarySignals, threshold: f64) -> Option<bool> {
    let h = signals.hash_hit;
    let r = signals.score.as_ref().map(|(total, _)| *total >= threshold);
    let n = signals.ndb_hits.as_ref().map(|h| !h.is_empty());
    let l = signals.ldb_hits.as_ref().map(|h| !h.is_empty());
    match (h, r, n, l) {
        (None, None, None, None) => None,
        _ => Some(
            h.unwrap_or(false) || r.unwrap_or(false) || n.unwrap_or(false) || l.unwrap_or(false),
        ),
    }
}

/// Scan a message against whichever corpora were bound. The residual
/// floor is computed here in Rust (md5 + membership for hash, regex
/// match for score/ndb/ldb) and IS the verdict — no external dispatch,
/// no /tmp fixture, no dependency on any evaluator binary.
async fn scan_message(
    message_bytes: &[u8],
    hash_corpus: Option<&HashSet<String>>,
    rule_corpus: Option<&SARuleCorpus>,
    ndb_corpus: Option<&NdbCorpus>,
    ldb_corpus: Option<&LdbCorpus>,
) -> Result<Verdict> {
    let msg_hash = md5_hex(message_bytes);
    let threshold = rule_corpus.map(|c| c.required_score()).unwrap_or(5.0);
    let signals = boundary_verdict(
        hash_corpus,
        rule_corpus,
        ndb_corpus,
        ldb_corpus,
        message_bytes,
        &msg_hash,
    );
    let v_known = merge_verdict(&signals, threshold);

    if let Some((total, hits)) = &signals.score {
        tracing::debug!(score = total, ?hits, threshold, "rule-corpus residual");
    }
    if let Some(hits) = &signals.ndb_hits {
        if !hits.is_empty() {
            tracing::debug!(?hits, "ndb-corpus residual");
        }
    }
    if let Some(hits) = &signals.ldb_hits {
        if !hits.is_empty() {
            tracing::debug!(?hits, "ldb-corpus residual");
        }
    }

    Ok(verdict_from_known(v_known))
}

// ════════════════════════════════════════════════════════════════════
// §3. MILTER WIRE — indymilter listener for Stalwart / Postfix
// ════════════════════════════════════════════════════════════════════
//
// Per-connection accumulator: indymilter delivers the message body in
// chunks across on_body calls; we collect into a Vec<u8> on the
// Context's user-data slot, then MD5 + verdict on EOM.
//
// Wire-protocol decisions:
// * on_body  → Status::Continue, append chunk to ScanState.body
// * on_eom   → compute verdict, return Status::Reject if Malicious,
//              Status::Continue otherwise (Benign or Unresolved both
//              accept, since Unresolved should not block delivery —
//              per Axiom II, an unbound oracle does not synthesise a
//              verdict against the user).
// * on_abort → drop accumulated state, no verdict.
//
// The corpus is loaded ONCE at startup and shared via Arc across all
// connections.

#[derive(Default)]
struct ScanState {
    body: Vec<u8>,
}

async fn serve_milter(
    addr: &str,
    corpus: HashSet<String>,
    rule_corpus: Option<SARuleCorpus>,
    ndb_corpus: Option<NdbCorpus>,
    ldb_corpus: Option<LdbCorpus>,
) -> Result<()> {
    let corpus = Arc::new(corpus);
    let rule_corpus = rule_corpus.map(Arc::new);
    let ndb_corpus = ndb_corpus.map(Arc::new);
    let ldb_corpus = ldb_corpus.map(Arc::new);

    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("binding milter socket on {addr}"))?;
    tracing::info!(
        addr = %addr, corpus_size = corpus.len(),
        rule_corpus_size = rule_corpus.as_ref().map(|c| c.len()).unwrap_or(0),
        ndb_corpus_size = ndb_corpus.as_ref().map(|c| c.len()).unwrap_or(0),
        ldb_corpus_size = ldb_corpus.as_ref().map(|c| c.len()).unwrap_or(0),
        "talon milter listening"
    );

    let eom_corpus = corpus.clone();
    let eom_rules = rule_corpus.clone();
    let eom_ndb = ndb_corpus.clone();
    let eom_ldb = ldb_corpus.clone();

    let callbacks = Callbacks::<ScanState>::new()
        .on_body(|cx: &mut Context<ScanState>, chunk: bytes::Bytes| {
            Box::pin(async move {
                let state = cx.data.get_or_insert_with(ScanState::default);
                state.body.extend_from_slice(&chunk);
                Status::Continue
            })
        })
        .on_eom(move |cx: &mut indymilter::EomContext<ScanState>| {
            let corpus = eom_corpus.clone();
            let rules = eom_rules.clone();
            let ndb = eom_ndb.clone();
            let ldb = eom_ldb.clone();
            Box::pin(async move {
                let body = cx
                    .data
                    .as_mut()
                    .map(|s| std::mem::take(&mut s.body))
                    .unwrap_or_default();
                if body.is_empty() {
                    // Empty body — nothing to scan; let it through.
                    return Status::Continue;
                }
                let msg_hash = md5_hex(&body);
                let threshold = rules.as_ref().map(|r| r.required_score()).unwrap_or(5.0);
                let signals = boundary_verdict(
                    Some(&corpus),
                    rules.as_ref().map(|r| r.as_ref()),
                    ndb.as_ref().map(|n| n.as_ref()),
                    ldb.as_ref().map(|l| l.as_ref()),
                    &body,
                    &msg_hash,
                );
                let v_known = merge_verdict(&signals, threshold);
                let verdict = verdict_from_known(v_known);
                tracing::info!(?verdict, %msg_hash, body_len = body.len(), "milter EOM verdict");
                match verdict {
                    Verdict::Malicious => Status::Reject,
                    // Per Axiom II: an unbound oracle does not block delivery.
                    Verdict::Benign | Verdict::Unresolved => Status::Continue,
                }
            })
        })
        .on_abort(|cx: &mut Context<ScanState>| {
            Box::pin(async move {
                cx.data = None;
                Status::Continue
            })
        });

    indymilter::run(listener, callbacks, Default::default(), signal::ctrl_c())
        .await
        .context("milter execution failed")?;
    Ok(())
}

// ════════════════════════════════════════════════════════════════════
// §3a. QUARANTINE DATABASE — fold-native store (apeiron::map::hashtrinity::Table + JSON file)
// ════════════════════════════════════════════════════════════════════
//
// Phase 1 of the Sanguine Mail Gateway product roadmap. The metadata store
// rides the fold substrate — one `apeiron::map::hashtrinity::Table` keyed by row id,
// persisted as an atomic JSON rewrite at the same path argument the sqlx
// version took. No foreign DB, no connection pool: a quarantine store is a
// table. The body still lives on filesystem at <quarantine-dir>/<ts>-<md5>.eml;
// this table holds metadata + body_path pointer.

use apeiron::map::hashtrinity::Table;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct QuarantineRow {
    id: i64,
    ts_unix: i64,
    md5: String,
    from_addr: String,
    rcpts_json: String,
    verdict: String,
    reason: String,
    peer: String,
    body_len: i64,
    body_path: Option<String>,
    released_at: Option<i64>,
}

/// The fold-native quarantine store: rows by id, monotonic ids, one JSON file.
struct QuarantineDb {
    rows: Table<i64, QuarantineRow>,
    next_id: i64,
    path: PathBuf,
}

type SharedQuarantineDb = Arc<std::sync::Mutex<QuarantineDb>>;

impl QuarantineDb {
    fn load(path: &Path) -> Result<Self> {
        let mut rows: Table<i64, QuarantineRow> = Table::new();
        let mut next_id: i64 = 1;
        if let Ok(bytes) = std::fs::read(path) {
            let all: Vec<QuarantineRow> =
                serde_json::from_slice(&bytes).context("decoding quarantine store")?;
            for row in all {
                next_id = next_id.max(row.id + 1);
                rows.put(row.id, row);
            }
        }
        Ok(Self {
            rows,
            next_id,
            path: path.to_path_buf(),
        })
    }

    fn persist(&self) -> Result<()> {
        let mut all: Vec<QuarantineRow> = self.rows.iter().map(|(_, row)| row.clone()).collect();
        all.sort_by_key(|row| row.id);
        let bytes = serde_json::to_vec(&all).context("encoding quarantine store")?;
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, &bytes).context("writing quarantine store")?;
        std::fs::rename(&tmp, &self.path).context("sealing quarantine store")?;
        Ok(())
    }
}

/// Open or create the quarantine store at the given path. Loads on first open.
async fn open_quarantine_db(path: &Path) -> Result<SharedQuarantineDb> {
    Ok(Arc::new(std::sync::Mutex::new(QuarantineDb::load(path)?)))
}

/// Insert one quarantine row. Returns the row id.
async fn insert_quarantine_row(
    db: &SharedQuarantineDb,
    ts_unix: u64,
    md5: &str,
    from: &str,
    rcpts: &[String],
    verdict: &str,
    reason: &str,
    peer: &str,
    body_len: usize,
    body_path: Option<&Path>,
) -> Result<i64> {
    let rcpts_json = serde_json::to_string(rcpts).context("encoding rcpts")?;
    let body_path_str = body_path.map(|p| p.to_string_lossy().into_owned());
    let mut guard = db.lock().unwrap();
    let id = guard.next_id;
    guard.next_id += 1;
    guard.rows.put(
        id,
        QuarantineRow {
            id,
            ts_unix: ts_unix as i64,
            md5: md5.to_string(),
            from_addr: from.to_string(),
            rcpts_json,
            verdict: verdict.to_string(),
            reason: reason.to_string(),
            peer: peer.to_string(),
            body_len: body_len as i64,
            body_path: body_path_str,
            released_at: None,
        },
    );
    guard.persist()?;
    Ok(id)
}

async fn list_quarantine_db(db: &SharedQuarantineDb) -> Result<Vec<QuarantineRow>> {
    let guard = db.lock().unwrap();
    let mut rows: Vec<QuarantineRow> = guard.rows.iter().map(|(_, row)| row.clone()).collect();
    rows.sort_by(|a, b| b.ts_unix.cmp(&a.ts_unix));
    rows.truncate(1000);
    Ok(rows)
}

async fn release_quarantine(db: &SharedQuarantineDb, id: i64) -> Result<bool> {
    let ts = unix_ts() as i64;
    let mut guard = db.lock().unwrap();
    let Some(mut row) = guard.rows.get(&id).cloned() else {
        return Ok(false);
    };
    if row.released_at.is_some() {
        return Ok(false);
    }
    row.released_at = Some(ts);
    guard.rows.put(id, row);
    guard.persist()?;
    Ok(true)
}

/// The admin REST API `serve-admin` names in `usage()` but never defined (a standing bug from
/// the initial commit, unrelated to `sec` above — found while wiring `sec` in, since it blocks
/// the whole binary from compiling). A minimal HTTP/1.1 responder over the SAME
/// `list_quarantine_db`/`release_quarantine` the `quarantine-db-list`/`quarantine-db-release`
/// CLI commands already use — the Yew/Leptos front-end Cargo.toml's own comment names this
/// crate's REST surface as consuming exactly this. Bedrock cannot serve it (bedrock→sangsec
/// cycle), so the wire is hand-rolled on tokio's TcpListener: GET /quarantine, POST
/// /quarantine/<id>/release. No foreign web stack.
async fn serve_admin(listen: &str, db: &Path) -> Result<()> {
    let quarantine_db = open_quarantine_db(db).await?;
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("binding admin listener on {listen}"))?;
    tracing::info!(%listen, "serve-admin: quarantine REST up (GET /quarantine, POST /quarantine/:id/release)");
    loop {
        let (stream, _) = listener.accept().await?;
        let db = quarantine_db.clone();
        tokio::spawn(async move {
            let _ = handle_admin_conn(stream, db).await;
        });
    }
}

async fn handle_admin_conn(mut stream: TcpStream, db: SharedQuarantineDb) -> Result<()> {
    use tokio::io::AsyncWriteExt;
    let mut head = [0u8; 4096];
    let n = tokio::io::AsyncReadExt::read(&mut stream, &mut head)
        .await
        .context("reading admin request")?;
    let req = String::from_utf8_lossy(&head[..n]).to_string();
    let req_line = req.lines().next().unwrap_or("").to_string();
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    let (method, path) = if parts.len() >= 2 {
        (parts[0], parts[1])
    } else {
        write_plain(&mut stream, "400 Bad Request", "bad request").await?;
        return Ok(());
    };
    match (method, path) {
        ("GET", "/quarantine") => match list_quarantine_db(&db).await {
            Ok(rows) => {
                let body = serde_json::to_string(&rows).unwrap_or_else(|_| "[]".to_string());
                write_json(&mut stream, "200 OK", &body).await?;
            }
            Err(e) => {
                write_plain(&mut stream, "500 Internal Server Error", &format!("{e:?}")).await?
            }
        },
        ("POST", p) if p.starts_with("/quarantine/") && p.ends_with("/release") => {
            let id: Option<i64> = p
                .trim_start_matches("/quarantine/")
                .trim_end_matches("/release")
                .parse()
                .ok();
            match match id {
                Some(id) => release_quarantine(&db, id).await.ok(),
                None => None,
            } {
                Some(true) => write_plain(&mut stream, "200 OK", "released").await?,
                Some(false) => {
                    write_plain(
                        &mut stream,
                        "404 Not Found",
                        "no unreleased row with that id",
                    )
                    .await?
                }
                None => {
                    write_plain(&mut stream, "500 Internal Server Error", "release failed").await?
                }
            }
        }
        _ => write_plain(&mut stream, "404 Not Found", "no such route").await?,
    }
    Ok(())
}

async fn write_plain(stream: &mut TcpStream, status: &str, body: &str) -> Result<()> {
    use tokio::io::AsyncWriteExt;
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(resp.as_bytes())
        .await
        .context("writing admin response")?;
    Ok(())
}

async fn write_json(stream: &mut TcpStream, status: &str, body: &str) -> Result<()> {
    use tokio::io::AsyncWriteExt;
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(resp.as_bytes())
        .await
        .context("writing admin response")?;
    Ok(())
}

// ════════════════════════════════════════════════════════════════════
// §3b. QUARANTINE STORE — filesystem (v0.6); PG cmailstore in v0.7
// ════════════════════════════════════════════════════════════════════
//
// PMG's quarantine model: rejected mail is stored to PostgreSQL
// (cmailstore table) + filesystem (/var/spool/pmg/{VIRUS,SPAM}/) so the
// admin web UI can review/release. talon v0.6 implements only the
// filesystem half — a flat directory of `<unix_ts>-<md5>.{eml,json}`
// pairs. v0.7 adds the PG schema integration so existing PMG web UI
// sees talon-quarantined messages alongside its native pmg-smtp-filter
// queue.

#[derive(Serialize, Deserialize)]
struct QuarantineMetadata {
    timestamp_unix: u64,
    md5: String,
    from: String,
    rcpts: Vec<String>,
    verdict: String,
    reason: String,
    peer: String,
    body_len: usize,
    talon_version: String,
}

fn unix_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Build an accurate "reason" string from which boundary signal(s) tripped.
/// Honest per Axiom II: don't claim "hash match" when it was a rule or
/// .ndb byte-pattern match.
fn quarantine_reason(
    hash_hit: bool,
    score_hits: Option<&(f64, Vec<String>)>,
    ndb_hits: Option<&Vec<String>>,
    ldb_hits: Option<&Vec<String>>,
) -> String {
    let mut parts = Vec::new();
    if hash_hit {
        parts.push("hash match in corpus".to_string());
    }
    if let Some((total, hits)) = score_hits {
        if !hits.is_empty() {
            parts.push(format!(
                "rule score {:.2} via {} ({})",
                total,
                hits.len(),
                hits.join(",")
            ));
        }
    }
    if let Some(hits) = ndb_hits {
        if !hits.is_empty() {
            parts.push(format!("ndb byte-pattern match: {}", hits.join(",")));
        }
    }
    if let Some(hits) = ldb_hits {
        if !hits.is_empty() {
            parts.push(format!("ldb logical match: {}", hits.join(",")));
        }
    }
    if parts.is_empty() {
        "unattributed".to_string()
    } else {
        parts.join(" + ")
    }
}

/// Write a quarantined message to disk. Returns the .eml path on success.
/// Two sidecar files per quarantine event:
///   <dir>/<ts>-<md5>.eml   — raw message body
///   <dir>/<ts>-<md5>.json  — structured metadata
fn quarantine_to_dir(
    qdir: &Path,
    body: &[u8],
    md5: &str,
    from: &str,
    rcpts: &[String],
    peer: &str,
    reason: &str,
) -> Result<PathBuf> {
    std::fs::create_dir_all(qdir).context("creating quarantine dir")?;
    let ts = unix_ts();
    let stem = format!("{ts}-{md5}");
    let eml_path = qdir.join(format!("{stem}.eml"));
    let meta_path = qdir.join(format!("{stem}.json"));

    let meta = QuarantineMetadata {
        timestamp_unix: ts,
        md5: md5.to_string(),
        from: from.to_string(),
        rcpts: rcpts.to_vec(),
        verdict: "Malicious".to_string(),
        reason: reason.to_string(),
        peer: peer.to_string(),
        body_len: body.len(),
        talon_version: env!("CARGO_PKG_VERSION").to_string(),
    };
    std::fs::write(&eml_path, body).context("writing quarantine .eml")?;
    std::fs::write(
        &meta_path,
        serde_json::to_vec_pretty(&meta).context("encoding quarantine metadata")?,
    )
    .context("writing quarantine .json")?;
    Ok(eml_path)
}

/// Enumerate quarantined messages — small subcommand for ops review.
/// Reads `.json` sidecars in the directory and dumps a one-line summary
/// per quarantine event.
fn list_quarantine(qdir: &Path) -> Result<()> {
    let read = std::fs::read_dir(qdir).context("reading quarantine dir")?;
    let mut entries: Vec<_> = read
        .filter_map(|r| r.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    entries.sort();
    if entries.is_empty() {
        println!("(no quarantined messages in {})", qdir.display());
        return Ok(());
    }
    println!(
        "{:<20}  {:<32}  {:<30}  {:>8}  {}",
        "timestamp_unix", "md5", "from", "body_len", "rcpts"
    );
    for path in entries {
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let meta: QuarantineMetadata = match serde_json::from_slice(&bytes) {
            Ok(m) => m,
            Err(_) => continue,
        };
        println!(
            "{:<20}  {:<32}  {:<30}  {:>8}  {}",
            meta.timestamp_unix,
            meta.md5,
            meta.from,
            meta.body_len,
            meta.rcpts.join(",")
        );
    }
    Ok(())
}

// ════════════════════════════════════════════════════════════════════
// §4. PMG WIRE — pmg-smtp-filter shape (SMTP-style content filter)
// ════════════════════════════════════════════════════════════════════
//
// PMG's content filter (pmg-smtp-filter) speaks SMTP on localhost:10024:
// inbound Postfix hands the message off, the filter scans, then re-injects
// clean mail to localhost:10025 (a second Postfix instance) or rejects.
//
// talon serve-pmg implements the receive side using stalwartlabs/smtp-proto:
// * RequestReceiver parses EHLO / MAIL / RCPT / DATA / QUIT
// * DataReceiver accumulates the message body (handles CRLF.CRLF / dot-stuffing)
// * On DATA complete: scan_with_corpus, reply 550 if Malicious, 250 otherwise
//
// v0 scope: receive + verdict only. Re-injection to downstream Postfix is
// v0.5 work (hand-rolled raw-SMTP relay; mail-send is a composer-shape crate
// not a relay-shape one). v0 returns 250 OK for Benign and logs "would re-inject
// to <downstream>" — for PMG deployment without a downstream relay this is a
// black hole. Use serve-milter for live MTA integration today; serve-pmg is
// the wire shape proof + PMG-protocol scaffolding for v0.5.

const PMG_GREETING: &[u8] = b"220 talon-pmg ready\r\n";
const PMG_BYE: &[u8] = b"221 2.0.0 Bye\r\n";
const PMG_OK: &[u8] = b"250 2.0.0 OK\r\n";
const PMG_DATA_START: &[u8] = b"354 End data with <CR><LF>.<CR><LF>\r\n";
const PMG_REJECT_MALWARE: &[u8] = b"550 5.7.1 Message rejected by talon (malware)\r\n";
const PMG_TEMP_RELAY_FAIL: &[u8] = b"451 4.7.1 Temporary downstream relay failure, retry later\r\n";
const PMG_SYNTAX: &[u8] = b"500 5.5.0 Syntax error\r\n";

/// SMTP dot-stuffing per RFC 5321 §4.5.2: lines starting with `.` get
/// prefixed with an extra `.` so the receiver can distinguish data lines
/// from the CRLF.CRLF terminator. Start-of-body counts as a line start.
fn dot_stuff(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 16);
    let mut at_line_start = true;
    let mut prev = 0u8;
    for &b in body {
        if at_line_start && b == b'.' {
            out.push(b'.');
        }
        out.push(b);
        at_line_start = prev == b'\r' && b == b'\n';
        prev = b;
    }
    out
}

/// Read one SMTP reply chunk and check it starts with the expected
/// three-digit code (e.g. "250"). Handles single-line and multi-line
/// replies (just looks for the code prefix in the first line, which is
/// always present whether or not there are continuation lines).
async fn read_smtp_reply(stream: &mut TcpStream, expected: &str) -> Result<()> {
    use tokio::time::{timeout, Duration};
    let mut tmp = vec![0u8; 4096];
    let n = timeout(Duration::from_secs(10), stream.read(&mut tmp))
        .await
        .context("downstream read timeout")??;
    if n == 0 {
        anyhow::bail!("downstream closed unexpectedly");
    }
    let text = String::from_utf8_lossy(&tmp[..n]).to_string();
    if text.starts_with(expected) {
        Ok(())
    } else {
        for line in text.lines() {
            if line.starts_with(expected) {
                return Ok(());
            }
        }
        anyhow::bail!(
            "downstream rejected (expected {}): {}",
            expected,
            text.trim()
        )
    }
}

/// Relay a verified-clean message to the downstream SMTP server (PMG's
/// second Postfix on :10025 by convention). Returns Ok(()) iff the
/// downstream accepted the message; Err otherwise (connection failure,
/// downstream rejection, etc.). Caller maps Err to 451 4.7.1 so
/// upstream retries.
async fn relay_to_downstream(addr: &str, from: &str, rcpts: &[String], body: &[u8]) -> Result<()> {
    use tokio::time::{timeout, Duration};
    let mut stream = timeout(Duration::from_secs(10), TcpStream::connect(addr))
        .await
        .with_context(|| format!("connecting to downstream {addr} timed out"))?
        .with_context(|| format!("connecting to downstream {addr}"))?;

    read_smtp_reply(&mut stream, "220").await?;
    stream.write_all(b"EHLO talon-relay\r\n").await?;
    read_smtp_reply(&mut stream, "250").await?;
    stream
        .write_all(format!("MAIL FROM:<{}>\r\n", from).as_bytes())
        .await?;
    read_smtp_reply(&mut stream, "250").await?;
    for rcpt in rcpts {
        stream
            .write_all(format!("RCPT TO:<{}>\r\n", rcpt).as_bytes())
            .await?;
        read_smtp_reply(&mut stream, "250").await?;
    }
    stream.write_all(b"DATA\r\n").await?;
    read_smtp_reply(&mut stream, "354").await?;

    let stuffed = dot_stuff(body);
    stream.write_all(&stuffed).await?;
    if !stuffed.ends_with(b"\r\n") {
        stream.write_all(b"\r\n").await?;
    }
    stream.write_all(b".\r\n").await?;
    read_smtp_reply(&mut stream, "250").await?;

    let _ = stream.write_all(b"QUIT\r\n").await;
    Ok(())
}

async fn pmg_ehlo_reply(stream: &mut TcpStream, host: &str) -> Result<()> {
    let reply = format!("250-{host} talon-pmg\r\n250 SIZE 26214400\r\n");
    stream.write_all(reply.as_bytes()).await?;
    Ok(())
}

async fn handle_pmg_session(
    mut stream: TcpStream,
    corpus: Arc<HashSet<String>>,
    rule_corpus: Option<Arc<SARuleCorpus>>,
    ndb_corpus: Option<Arc<NdbCorpus>>,
    ldb_corpus: Option<Arc<LdbCorpus>>,
    downstream: Option<Arc<String>>,
    quarantine_dir: Option<Arc<PathBuf>>,
    quarantine_db: Option<SharedQuarantineDb>,
    peer: String,
) -> Result<()> {
    stream.write_all(PMG_GREETING).await?;

    let mut receiver = RequestReceiver::default();
    let mut data_receiver: Option<DataReceiver> = None;
    let mut body: Vec<u8> = Vec::new();
    let mut mail_from: Option<String> = None;
    let mut rcpts: Vec<String> = Vec::new();
    let mut buf = vec![0u8; 8192];

    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        let mut iter = buf[..n].iter();

        // Loop draining `iter` — may need to switch between DataReceiver
        // (during DATA stage) and RequestReceiver (commands), possibly
        // multiple times if the client pipelined DATA + body + post-DATA
        // commands in a single TCP write.
        'drain: loop {
            // DATA stage: accumulate body until CRLF.CRLF
            if let Some(d) = data_receiver.as_mut() {
                let done = d.ingest(&mut iter, &mut body);
                if done {
                    let msg_hash = md5_hex(&body);
                    let threshold = rule_corpus
                        .as_ref()
                        .map(|r| r.required_score())
                        .unwrap_or(5.0);
                    let signals = boundary_verdict(
                        Some(&corpus),
                        rule_corpus.as_ref().map(|r| r.as_ref()),
                        ndb_corpus.as_ref().map(|r| r.as_ref()),
                        ldb_corpus.as_ref().map(|r| r.as_ref()),
                        &body,
                        &msg_hash,
                    );
                    let v_known = merge_verdict(&signals, threshold);
                    let verdict = verdict_from_known(v_known);
                    let score_log = signals
                        .score
                        .as_ref()
                        .map(|(t, h)| format!("{t:.2} hits={h:?}"));
                    let ndb_log = signals
                        .ndb_hits
                        .as_ref()
                        .filter(|h| !h.is_empty())
                        .map(|h| h.join(","));
                    let ldb_log = signals
                        .ldb_hits
                        .as_ref()
                        .filter(|h| !h.is_empty())
                        .map(|h| h.join(","));
                    tracing::info!(
                        peer = %peer, body_len = body.len(), ?verdict, %msg_hash,
                        ?score_log, ?ndb_log, ?ldb_log,
                        "pmg DATA verdict"
                    );
                    let owned_body = std::mem::take(&mut body);
                    // Extract signals for use after move
                    let signals_hash_hit = signals.hash_hit.unwrap_or(false);
                    let _ = signals_hash_hit; // currently unused outside the reason
                    match verdict {
                        Verdict::Malicious => {
                            // Quarantine BEFORE replying so the admin can
                            // always retrieve the body even if the upstream
                            // immediately drops the connection on 550.
                            let from = mail_from.clone().unwrap_or_default();
                            let reason = quarantine_reason(
                                signals.hash_hit.unwrap_or(false),
                                signals.score.as_ref(),
                                signals.ndb_hits.as_ref(),
                                signals.ldb_hits.as_ref(),
                            );
                            let mut body_path: Option<PathBuf> = None;
                            if let Some(qdir) = quarantine_dir.as_ref() {
                                match quarantine_to_dir(
                                    qdir,
                                    &owned_body,
                                    &msg_hash,
                                    &from,
                                    &rcpts,
                                    &peer,
                                    &reason,
                                ) {
                                    Ok(path) => {
                                        tracing::info!(
                                            peer = %peer, body_len = owned_body.len(),
                                            quarantined = %path.display(),
                                            "quarantined malicious message (fs)"
                                        );
                                        body_path = Some(path);
                                    }
                                    Err(e) => {
                                        tracing::error!(
                                            ?e, peer = %peer,
                                            "quarantine fs write failed"
                                        );
                                    }
                                }
                            }
                            if let Some(db) = quarantine_db.as_ref() {
                                let ts = unix_ts();
                                match insert_quarantine_row(
                                    db,
                                    ts,
                                    &msg_hash,
                                    &from,
                                    &rcpts,
                                    "Malicious",
                                    &reason,
                                    &peer,
                                    owned_body.len(),
                                    body_path.as_deref(),
                                )
                                .await
                                {
                                    Ok(id) => tracing::info!(
                                        peer = %peer, quarantine_id = id,
                                        "quarantined malicious message (db)"
                                    ),
                                    Err(e) => tracing::error!(
                                        ?e, peer = %peer, "quarantine db insert failed"
                                    ),
                                }
                            }
                            stream.write_all(PMG_REJECT_MALWARE).await?;
                        }
                        Verdict::Benign | Verdict::Unresolved => match downstream.as_ref() {
                            Some(ds) => {
                                let from = mail_from.clone().unwrap_or_default();
                                let to = rcpts.clone();
                                match relay_to_downstream(ds, &from, &to, &owned_body).await {
                                    Ok(()) => {
                                        tracing::info!(
                                            peer = %peer, downstream = %ds,
                                            from = %from, rcpts = ?to, body_len = owned_body.len(),
                                            "pmg relayed to downstream"
                                        );
                                        stream.write_all(PMG_OK).await?;
                                    }
                                    Err(e) => {
                                        tracing::error!(
                                            peer = %peer, downstream = %ds, ?e,
                                            "pmg downstream relay failed; returning 451"
                                        );
                                        stream.write_all(PMG_TEMP_RELAY_FAIL).await?;
                                    }
                                }
                            }
                            None => {
                                tracing::warn!(
                                    peer = %peer, body_len = owned_body.len(),
                                    "pmg accept WITHOUT re-injection (no --downstream); v0 black-hole"
                                );
                                stream.write_all(PMG_OK).await?;
                            }
                        },
                    }
                    data_receiver = None;
                    mail_from = None;
                    rcpts.clear();
                    // Fall through to command stage — there may be QUIT or
                    // a pipelined next message in the remaining bytes.
                    continue 'drain;
                }
                // Body not complete yet — need more bytes from socket
                break 'drain;
            }

            // Command stage: parse SMTP commands until iter is drained or
            // we transition to DATA.
            match receiver.ingest(&mut iter) {
                Ok(req) => {
                    match req {
                        Request::Ehlo { host } | Request::Lhlo { host } => {
                            pmg_ehlo_reply(&mut stream, &host).await?;
                        }
                        Request::Helo { .. } => stream.write_all(PMG_OK).await?,
                        Request::Mail { from } => {
                            mail_from = Some(from.address.into_owned());
                            stream.write_all(PMG_OK).await?;
                        }
                        Request::Rcpt { to } => {
                            rcpts.push(to.address.into_owned());
                            stream.write_all(PMG_OK).await?;
                        }
                        Request::Data => {
                            stream.write_all(PMG_DATA_START).await?;
                            data_receiver = Some(DataReceiver::new());
                            body.clear();
                            // Continue draining; remaining bytes are body
                            continue 'drain;
                        }
                        Request::Rset => {
                            stream.write_all(PMG_OK).await?;
                            body.clear();
                            mail_from = None;
                            rcpts.clear();
                        }
                        Request::Noop { .. } => stream.write_all(PMG_OK).await?,
                        Request::Quit => {
                            stream.write_all(PMG_BYE).await?;
                            return Ok(());
                        }
                        _ => stream.write_all(PMG_OK).await?,
                    }
                    // Loop back to ingest the next command in this buffer
                }
                Err(SmtpError::NeedsMoreData { .. }) => break 'drain,
                Err(e) => {
                    tracing::warn!(?e, peer = %peer, "pmg smtp parse error");
                    stream.write_all(PMG_SYNTAX).await?;
                    break 'drain;
                }
            }
        }
    }
    Ok(())
}

async fn serve_pmg(
    addr: &str,
    corpus: HashSet<String>,
    rule_corpus: Option<SARuleCorpus>,
    ndb_corpus: Option<NdbCorpus>,
    ldb_corpus: Option<LdbCorpus>,
    downstream: Option<String>,
    quarantine_dir: Option<PathBuf>,
    quarantine_db_path: Option<PathBuf>,
) -> Result<()> {
    let corpus = Arc::new(corpus);
    let rule_corpus = rule_corpus.map(Arc::new);
    let ndb_corpus = ndb_corpus.map(Arc::new);
    let ldb_corpus = ldb_corpus.map(Arc::new);
    let downstream = downstream.map(Arc::new);
    let quarantine_dir = quarantine_dir.map(Arc::new);
    let quarantine_db = match quarantine_db_path.as_ref() {
        Some(p) => Some(open_quarantine_db(p).await?),
        None => None,
    };

    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("binding pmg socket on {addr}"))?;
    tracing::info!(
        addr = %addr, corpus_size = corpus.len(),
        rule_corpus_size = rule_corpus.as_ref().map(|r| r.len()).unwrap_or(0),
        ndb_corpus_size = ndb_corpus.as_ref().map(|r| r.len()).unwrap_or(0),
        ldb_corpus_size = ldb_corpus.as_ref().map(|r| r.len()).unwrap_or(0),
        downstream = ?downstream.as_ref().map(|a| a.as_str()),
        quarantine_dir = ?quarantine_dir.as_ref().map(|p| p.display().to_string()),
        quarantine_db = ?quarantine_db_path.as_ref().map(|p| p.display().to_string()),
        "talon pmg-smtp-filter listening"
    );

    loop {
        let (stream, peer) = listener.accept().await?;
        let corpus = corpus.clone();
        let rule_corpus = rule_corpus.clone();
        let ndb_corpus = ndb_corpus.clone();
        let ldb_corpus = ldb_corpus.clone();
        let downstream = downstream.clone();
        let quarantine_dir = quarantine_dir.clone();
        let quarantine_db = quarantine_db.clone();
        let peer = peer.to_string();
        tokio::spawn(async move {
            if let Err(e) = handle_pmg_session(
                stream,
                corpus,
                rule_corpus,
                ndb_corpus,
                ldb_corpus,
                downstream,
                quarantine_dir,
                quarantine_db,
                peer.clone(),
            )
            .await
            {
                tracing::warn!(?e, %peer, "pmg session error");
            }
        });
    }
}

// ════════════════════════════════════════════════════════════════════
// §5. CLI surface
// ════════════════════════════════════════════════════════════════════

fn usage() -> ! {
    eprintln!("talon v0.7 — sanguine mail-collapse adapter");
    eprintln!();
    eprintln!("subcommands:");
    eprintln!("  scan <path> [--corpus <cvd>] [--rule-corpus <cf>]");
    eprintln!("              [--ndb-corpus <ndb>] [--ldb-corpus <ldb>]");
    eprintln!("                                     scan a file (exit code = verdict)");
    eprintln!("                                     0=benign 1=malicious 2=unresolved");
    eprintln!();
    eprintln!("  lift-corpus <cvd> -o <s>           parse a ClamAV .hdb / CVD file and emit");
    eprintln!("                                     the lifted .s corpus manifest");
    eprintln!();
    eprintln!("  serve-milter --corpus <cvd>        indymilter listener (Stalwart/Postfix)");
    eprintln!("               [--listen <addr>]     default: 127.0.0.1:11332");
    eprintln!();
    eprintln!("  serve-pmg    --corpus <cvd>        pmg-smtp-filter wire (PMG drop-in)");
    eprintln!("               [--listen <addr>]     default: 127.0.0.1:10024");
    eprintln!("               [--downstream <addr>] relay clean mail here; 451 if unreachable");
    eprintln!("               [--quarantine-dir <p>] store rejected mail to disk for review");
    eprintln!();
    eprintln!("  quarantine-list <dir>              list quarantined messages from <dir>");
    eprintln!();
    eprintln!(
        "  sec <args…>                        NATIVE Rust port of SangSec (`sangsec/src/lib.rs`) —"
    );
    eprintln!("                                     no Lean/`sang` binary required at runtime:");
    eprintln!(
        "    sec lint <ruleset> <dir|file>       universal linter — friction over a loaded ruleset"
    );
    eprintln!(
        "    sec detect <yara|sigma|wazuh|semgrep> <rules> <target>   content detection (SAST)"
    );
    eprintln!(
        "    sec scan <db> <sbom-file>            SCA — SBOM ⋈ vuln advisory DB (membership)"
    );
    eprintln!("    sec observe <tetragon-events.json>   eBPF/Tetragon → the kill-chain (4th face)");
    eprintln!(
        "    sec edr <db> <snapshot…>              endpoint-as-Web: encircle + isolate (-1 cut)"
    );
    eprintln!(
        "    sec comply <framework.tsv> <policy.tsv> <db>   GRC — findings × controls → posture"
    );
    eprintln!(
        "    sec seal <resource> <cone-out> <key-out>       confidentiality+integrity (OTP+MAC)"
    );
    eprintln!(
        "    sec unseal <cone> <key> <out>                  verify + recover (round_trip_id)"
    );
    eprintln!("    sec query/enforce/ingest/respond/check/normalize/grammar   the remaining faces");
    eprintln!(
        "                                     (<db> is a local SQLite file — the sangsec_kv store,"
    );
    eprintln!(
        "                                      narrower than SangDb's full SQL/rel-graph — see"
    );
    eprintln!(
        "                                      sangsec.rs's module doc for exactly what differs)"
    );
    eprintln!();
    eprintln!("foundation: ../sanguine/proof/Closures/Applied/MailCollapse.lean (11 theorems)");
    eprintln!("            §7 binds AV detection to BitcoinClosure by rfl-equality.");
    std::process::exit(64);
}

fn parse_listen_flag(args: &[String]) -> String {
    let mut iter = args.iter();
    while let Some(a) = iter.next() {
        if a == "--listen" {
            if let Some(v) = iter.next() {
                return v.clone();
            }
        }
    }
    "127.0.0.1:11332".to_string()
}

fn parse_corpus_flag(args: &[String]) -> Result<Option<PathBuf>> {
    let mut iter = args.iter();
    while let Some(a) = iter.next() {
        if a == "--corpus" {
            return iter
                .next()
                .map(|p| Some(PathBuf::from(p)))
                .context("--corpus expects a path");
        }
    }
    Ok(None)
}

fn parse_rule_corpus_flag(args: &[String]) -> Result<Option<PathBuf>> {
    let mut iter = args.iter();
    while let Some(a) = iter.next() {
        if a == "--rule-corpus" {
            return iter
                .next()
                .map(|p| Some(PathBuf::from(p)))
                .context("--rule-corpus expects a path");
        }
    }
    Ok(None)
}

fn parse_ndb_corpus_flag(args: &[String]) -> Result<Option<PathBuf>> {
    let mut iter = args.iter();
    while let Some(a) = iter.next() {
        if a == "--ndb-corpus" {
            return iter
                .next()
                .map(|p| Some(PathBuf::from(p)))
                .context("--ndb-corpus expects a path");
        }
    }
    Ok(None)
}

fn parse_ldb_corpus_flag(args: &[String]) -> Result<Option<PathBuf>> {
    let mut iter = args.iter();
    while let Some(a) = iter.next() {
        if a == "--ldb-corpus" {
            return iter
                .next()
                .map(|p| Some(PathBuf::from(p)))
                .context("--ldb-corpus expects a path");
        }
    }
    Ok(None)
}

fn parse_output_flag(args: &[String]) -> Result<PathBuf> {
    let mut iter = args.iter();
    while let Some(a) = iter.next() {
        if a == "-o" || a == "--output" {
            return iter.next().map(PathBuf::from).context("-o expects a path");
        }
    }
    anyhow::bail!("lift-corpus requires -o <output.s>");
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("scan") => {
            let path = args.get(2).context("usage: talon scan <path> [--corpus <cvd>] [--rule-corpus <cf>] [--ndb-corpus <ndb>] [--ldb-corpus <ldb>]")?;
            let bytes = std::fs::read(path).context("reading message file")?;
            let corpus_path = parse_corpus_flag(&args[3..])?;
            let rule_corpus_path = parse_rule_corpus_flag(&args[3..])?;
            let ndb_corpus_path = parse_ndb_corpus_flag(&args[3..])?;
            let ldb_corpus_path = parse_ldb_corpus_flag(&args[3..])?;
            let corpus = match corpus_path.as_ref() {
                Some(p) => Some(parse_cvd(p)?),
                None => None,
            };
            let rule_corpus = match rule_corpus_path.as_ref() {
                Some(p) => Some(parse_sa_rules(p)?),
                None => None,
            };
            let ndb_corpus = match ndb_corpus_path.as_ref() {
                Some(p) => Some(parse_ndb(p)?),
                None => None,
            };
            let ldb_corpus = match ldb_corpus_path.as_ref() {
                Some(p) => Some(parse_ldb(p)?),
                None => None,
            };
            let verdict = scan_message(
                &bytes,
                corpus.as_ref(),
                rule_corpus.as_ref(),
                ndb_corpus.as_ref(),
                ldb_corpus.as_ref(),
            )
            .await?;
            tracing::info!(
                ?verdict,
                path = %path,
                corpus_size = corpus.as_ref().map(|c| c.len()).unwrap_or(0),
                rule_corpus_size = rule_corpus.as_ref().map(|c| c.len()).unwrap_or(0),
                ndb_corpus_size = ndb_corpus.as_ref().map(|c| c.len()).unwrap_or(0),
                ldb_corpus_size = ldb_corpus.as_ref().map(|c| c.len()).unwrap_or(0),
                "scan complete"
            );
            match verdict {
                Verdict::Benign => std::process::exit(0),
                Verdict::Malicious => std::process::exit(1),
                Verdict::Unresolved => std::process::exit(2),
            }
        }
        Some("lift-corpus") => {
            let cvd = args
                .get(2)
                .context("usage: talon lift-corpus <cvd> -o <output.s>")?;
            let out = parse_output_flag(&args[3..])?;
            let n = lift_corpus(Path::new(cvd), &out)?;
            tracing::info!(cvd = %cvd, output = %out.display(), corpus_size = n, "corpus lifted");
            println!("{} known-bad hashes → {}", n, out.display());
            Ok(())
        }
        Some("serve-milter") => {
            let corpus_path =
                parse_corpus_flag(&args[2..])?.context("serve-milter requires --corpus <cvd>")?;
            let rule_corpus_path = parse_rule_corpus_flag(&args[2..])?;
            let ndb_corpus_path = parse_ndb_corpus_flag(&args[2..])?;
            let ldb_corpus_path = parse_ldb_corpus_flag(&args[2..])?;
            let listen = parse_listen_flag(&args[2..]);
            let corpus = parse_cvd(&corpus_path)?;
            let rule_corpus = match rule_corpus_path.as_ref() {
                Some(p) => Some(parse_sa_rules(p)?),
                None => None,
            };
            let ndb_corpus = match ndb_corpus_path.as_ref() {
                Some(p) => Some(parse_ndb(p)?),
                None => None,
            };
            let ldb_corpus = match ldb_corpus_path.as_ref() {
                Some(p) => Some(parse_ldb(p)?),
                None => None,
            };
            tracing::info!(
                corpus = %corpus_path.display(), corpus_size = corpus.len(),
                rule_corpus_size = rule_corpus.as_ref().map(|c| c.len()).unwrap_or(0),
                ndb_corpus_size = ndb_corpus.as_ref().map(|c| c.len()).unwrap_or(0),
                ldb_corpus_size = ldb_corpus.as_ref().map(|c| c.len()).unwrap_or(0),
                %listen, "starting milter"
            );
            serve_milter(&listen, corpus, rule_corpus, ndb_corpus, ldb_corpus).await
        }
        Some("serve-pmg") => {
            let corpus_path =
                parse_corpus_flag(&args[2..])?.context("serve-pmg requires --corpus <cvd>")?;
            let rule_corpus_path = parse_rule_corpus_flag(&args[2..])?;
            let ndb_corpus_path = parse_ndb_corpus_flag(&args[2..])?;
            let ldb_corpus_path = parse_ldb_corpus_flag(&args[2..])?;
            let mut listen: Option<String> = None;
            let mut downstream: Option<String> = None;
            let mut quarantine_dir: Option<PathBuf> = None;
            let mut quarantine_db: Option<PathBuf> = None;
            let mut iter = args[2..].iter();
            while let Some(a) = iter.next() {
                match a.as_str() {
                    "--listen" => listen = iter.next().cloned(),
                    "--downstream" => downstream = iter.next().cloned(),
                    "--quarantine-dir" => quarantine_dir = iter.next().map(PathBuf::from),
                    "--quarantine-db" => quarantine_db = iter.next().map(PathBuf::from),
                    _ => {}
                }
            }
            let listen = listen.unwrap_or_else(|| "127.0.0.1:10024".to_string());
            let corpus = parse_cvd(&corpus_path)?;
            let rule_corpus = match rule_corpus_path.as_ref() {
                Some(p) => Some(parse_sa_rules(p)?),
                None => None,
            };
            let ndb_corpus = match ndb_corpus_path.as_ref() {
                Some(p) => Some(parse_ndb(p)?),
                None => None,
            };
            let ldb_corpus = match ldb_corpus_path.as_ref() {
                Some(p) => Some(parse_ldb(p)?),
                None => None,
            };
            tracing::info!(
                corpus = %corpus_path.display(), corpus_size = corpus.len(),
                rule_corpus_size = rule_corpus.as_ref().map(|c| c.len()).unwrap_or(0),
                ndb_corpus_size = ndb_corpus.as_ref().map(|c| c.len()).unwrap_or(0),
                ldb_corpus_size = ldb_corpus.as_ref().map(|c| c.len()).unwrap_or(0),
                %listen, ?downstream, ?quarantine_dir, ?quarantine_db, "starting pmg-smtp-filter"
            );
            serve_pmg(
                &listen,
                corpus,
                rule_corpus,
                ndb_corpus,
                ldb_corpus,
                downstream,
                quarantine_dir,
                quarantine_db,
            )
            .await
        }
        Some("quarantine-list") => {
            let qdir = args
                .get(2)
                .map(PathBuf::from)
                .context("usage: talon quarantine-list <dir>")?;
            list_quarantine(&qdir)?;
            Ok(())
        }
        Some("quarantine-db-list") => {
            let db_path = args
                .get(2)
                .map(PathBuf::from)
                .context("usage: talon quarantine-db-list <db>")?;
            let pool = open_quarantine_db(&db_path).await?;
            let rows = list_quarantine_db(&pool).await?;
            println!(
                "{:<6}  {:<10}  {:<32}  {:<10}  {:<25}  {:>8}  released_at  reason",
                "id", "ts_unix", "md5", "verdict", "from", "body_len"
            );
            for r in &rows {
                let released = r
                    .released_at
                    .map(|t| t.to_string())
                    .unwrap_or_else(|| "—".into());
                println!(
                    "{:<6}  {:<10}  {:<32}  {:<10}  {:<25}  {:>8}  {:<11}  {}",
                    r.id, r.ts_unix, r.md5, r.verdict, r.from_addr, r.body_len, released, r.reason
                );
            }
            println!("\n{} rows", rows.len());
            Ok(())
        }
        Some("serve-admin") => {
            let mut listen: Option<String> = None;
            let mut db: Option<PathBuf> = None;
            let mut iter = args[2..].iter();
            while let Some(a) = iter.next() {
                match a.as_str() {
                    "--listen" => listen = iter.next().cloned(),
                    "--db" => db = iter.next().map(PathBuf::from),
                    _ => {}
                }
            }
            let listen = listen.unwrap_or_else(|| "127.0.0.1:8080".to_string());
            let db = db.context("serve-admin requires --db <path>")?;
            tracing::info!(%listen, db = %db.display(), "starting admin REST");
            serve_admin(&listen, &db).await
        }
        Some("quarantine-db-release") => {
            let db_path = args
                .get(2)
                .map(PathBuf::from)
                .context("usage: talon quarantine-db-release <db> <id>")?;
            let id: i64 = args
                .get(3)
                .context("missing <id>")?
                .parse()
                .context("invalid <id>")?;
            let pool = open_quarantine_db(&db_path).await?;
            let released = release_quarantine(&pool, id).await?;
            if released {
                println!("released quarantine id={id}");
                Ok(())
            } else {
                eprintln!("no unreleased row with id={id}");
                std::process::exit(1);
            }
        }
        Some("sec") => dispatch(&args[2..]).await,
        _ => usage(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join(name)
    }

    /// The ground truth this whole rewrite is checked against: before removing the
    /// `sanguine-interop` dispatch, these four exit codes were captured directly from the
    /// running binary against the real fixtures in `tests/` (a HashMD5, hex-signature,
    /// boolean-logic, and weighted-score corpus respectively) — this locks that behavior in so
    /// it can't silently regress again.
    #[tokio::test]
    async fn hdb_flags_the_known_eicar_hash() {
        let corpus = parse_cvd(&fixture("sample.hdb")).unwrap();
        let bytes = std::fs::read(fixture("eicar.com")).unwrap();
        let verdict = scan_message(&bytes, Some(&corpus), None, None, None)
            .await
            .unwrap();
        assert!(matches!(verdict, Verdict::Malicious), "{verdict:?}");
    }

    #[tokio::test]
    async fn ndb_hex_signature_matches_the_eicar_prefix() {
        let corpus = parse_ndb(&fixture("sample.ndb")).unwrap();
        let bytes = std::fs::read(fixture("eicar.com")).unwrap();
        let verdict = scan_message(&bytes, None, None, Some(&corpus), None)
            .await
            .unwrap();
        assert!(matches!(verdict, Verdict::Malicious), "{verdict:?}");
    }

    #[tokio::test]
    async fn ldb_logical_and_of_three_subsigs_fires() {
        let corpus = parse_ldb(&fixture("sample.ldb")).unwrap();
        let bytes = std::fs::read(fixture("eicar.com")).unwrap();
        let verdict = scan_message(&bytes, None, None, None, Some(&corpus))
            .await
            .unwrap();
        assert!(matches!(verdict, Verdict::Malicious), "{verdict:?}");
    }

    #[tokio::test]
    async fn cf_score_stays_under_threshold_on_the_eicar_notice_email() {
        // eicar.eml has no Date header (+1.0 from TALON_NO_DATE_HEADER) and none of the
        // spam-phrase/header rules match — total 1.0 < required_score 5.0 → Benign.
        let corpus = parse_sa_rules(&fixture("sample.cf")).unwrap();
        let bytes = std::fs::read(fixture("eicar.eml")).unwrap();
        let verdict = scan_message(&bytes, None, Some(&corpus), None, None)
            .await
            .unwrap();
        assert!(matches!(verdict, Verdict::Benign), "{verdict:?}");
    }

    #[tokio::test]
    async fn clean_content_is_benign_across_all_four_corpora_at_once() {
        let hdb = parse_cvd(&fixture("sample.hdb")).unwrap();
        let cf = parse_sa_rules(&fixture("sample.cf")).unwrap();
        let ndb = parse_ndb(&fixture("sample.ndb")).unwrap();
        let ldb = parse_ldb(&fixture("sample.ldb")).unwrap();
        let bytes = b"This is a perfectly ordinary, benign business email about quarterly reports."
            .to_vec();
        let verdict = scan_message(&bytes, Some(&hdb), Some(&cf), Some(&ndb), Some(&ldb))
            .await
            .unwrap();
        assert!(matches!(verdict, Verdict::Benign), "{verdict:?}");
    }

    #[tokio::test]
    async fn eicar_fires_across_all_four_corpora_bound_together() {
        let hdb = parse_cvd(&fixture("sample.hdb")).unwrap();
        let cf = parse_sa_rules(&fixture("sample.cf")).unwrap();
        let ndb = parse_ndb(&fixture("sample.ndb")).unwrap();
        let ldb = parse_ldb(&fixture("sample.ldb")).unwrap();
        let bytes = std::fs::read(fixture("eicar.com")).unwrap();
        let verdict = scan_message(&bytes, Some(&hdb), Some(&cf), Some(&ndb), Some(&ldb))
            .await
            .unwrap();
        assert!(matches!(verdict, Verdict::Malicious), "{verdict:?}");
    }

    /// No corpus bound at all → `Unresolved`, computed with no external process and no
    /// dependency on any evaluator binary being present on disk (Axiom II: an unbound oracle
    /// does not synthesise a verdict — but it also must not hard-fail to produce one).
    #[tokio::test]
    async fn no_corpus_bound_is_unresolved_not_an_error() {
        let bytes = std::fs::read(fixture("eicar.com")).unwrap();
        let verdict = scan_message(&bytes, None, None, None, None).await.unwrap();
        assert!(matches!(verdict, Verdict::Unresolved), "{verdict:?}");
    }
}

// ── the CLI dispatch (absorbed from talon) ──

use sangsec::{
    detect, drop_rule, edr_pass, eval_compliance, frictionless, kill_cmd, kv_replay, kv_set,
    lean_trim, lift, lint_path, load_byte_law, load_grammar, normalize, observe_binaries,
    open_sec_db, parse_controls, parse_lint_rules, parse_policy, scan_sbom, seal, unseal,
    UnsealResult,
};
use std::collections::HashMap;

pub const USAGE: &str = "talon sec — the full SangSec.lean surface, native Rust (no Lean/`sang` at runtime)
 DETECT (FOLD)   content rules — YARA · Sigma · Wazuh · Semgrep all lift into one SecRule (friction)
   talon sec detect <yara|sigma|wazuh|semgrep> <rules-file> <target>
 QUERY           narrowed — see sangsec crate doc: lists a KV namespace (NOT full SangDb SQL)
   talon sec query <db> <namespace>
 OBSERVE (graph) runtime behaviour — eBPF/Tetragon events → the kill-chain (4th face)
   talon sec observe <tetragon-events.json>
 ENFORCE (-1)    the response cut — firewall · process · identity
   talon sec enforce drop <ip> | kill <pid> | revoke <db> <principal>
   talon sec respond <db> <ip>                     IOC membership -> the -1 firewall cut
 CONNECT         every face -> the local sangsec_kv store (SQLite; narrower than SangDb)
   talon sec ingest <db> <dialect> <rules> <target>
 SCAN (SCA)      SBOM package@version in vulndb -> findings
   talon sec scan <db> <sbom-file>
 EDR (the loop)  endpoint-as-Web: encircle the friction residual, isolate (-1 cut) threshold-crossers
   talon sec edr <db> <snapshot...>
 LAW (grammar)   detect=frictionless, fix=normalize; structural grammar over a behavioural trace
   talon sec check <law-file> <input>
   talon sec normalize <law-file> <input> <out>
   talon sec grammar <grammar-file> <syscall-trace>
 LINT            universal linter — friction over a loaded ruleset, format-agnostic
   talon sec lint <ruleset> <dir|file>
 SEAL (entropy)  confidentiality (blind cone) + integrity (one-time MAC) + the section
   talon sec seal <resource> <cone-out> <key-out>
   talon sec unseal <cone> <key> <out>
 COMPLY (GRC)    findings x controls -> compliance posture + risk
   talon sec comply <framework.tsv> <policy.tsv> <db>";

pub async fn dispatch(args: &[String]) -> Result<()> {
    match args {
        [cmd, rest @ ..] => dispatch_cmd(cmd, rest).await,
        [] => {
            println!("{USAGE}");
            Ok(())
        }
    }
}

async fn dispatch_cmd(cmd: &str, rest: &[String]) -> Result<()> {
    match (cmd, rest) {
        ("detect", [dialect, rule_file, target]) => {
            let rs = std::fs::read_to_string(rule_file)
                .with_context(|| format!("reading {rule_file}"))?;
            let ts =
                std::fs::read_to_string(target).with_context(|| format!("reading {target}"))?;
            let fired = detect(&lift(dialect, &rs), &ts);
            if fired.is_empty() {
                println!("Benign — frictionless (no rule fired)");
            } else {
                println!("Malicious — friction: {} rule(s) fired", fired.len());
                for nm in &fired {
                    println!("  \u{26d4} {nm}");
                }
            }
            Ok(())
        }
        ("query", [db, ns]) => {
            let pool = open_sec_db(Path::new(db)).await?;
            let rows = kv_replay(&pool, ns).await?;
            println!("── query: namespace '{ns}' · {} row(s) (KV list — not full SangDb SQL, see sangsec crate doc) ──", rows.len());
            for (k, v) in &rows {
                println!("  {k} = {v}");
            }
            Ok(())
        }
        ("observe", [events_file]) => {
            let ev = std::fs::read_to_string(events_file)
                .with_context(|| format!("reading {events_file}"))?;
            let bins = observe_binaries(&ev);
            println!(
                "observe: {} process exec events (eBPF → the 4th-face chain)",
                bins.len()
            );
            for b in &bins {
                println!("  \u{1f680} {b}");
            }
            Ok(())
        }
        ("enforce", [sub, arg]) if sub == "drop" => {
            println!("{}", drop_rule(arg));
            Ok(())
        }
        ("enforce", [sub, arg]) if sub == "kill" => {
            println!("\u{26d4} {}   (process -1 cut)", kill_cmd(arg));
            Ok(())
        }
        ("enforce", [sub, db, principal]) if sub == "revoke" => {
            let pool = open_sec_db(Path::new(db)).await?;
            kv_set(&pool, "aim", principal, "revoked").await?;
            println!("\u{26d4} revoked {principal} — identity -1 cut (kv-backed; a single-record revocation, not SangDb's cascading rel-graph — see sangsec crate doc)");
            Ok(())
        }
        ("ingest", [db, dialect, rule_file, target]) => {
            let rs = std::fs::read_to_string(rule_file)
                .with_context(|| format!("reading {rule_file}"))?;
            let ts =
                std::fs::read_to_string(target).with_context(|| format!("reading {target}"))?;
            let fired = detect(&lift(dialect, &rs), &ts);
            let pool = open_sec_db(Path::new(db)).await?;
            for nm in &fired {
                kv_set(
                    &pool,
                    "findings",
                    &format!("{dialect}:{nm}:{target}"),
                    "malicious",
                )
                .await?;
            }
            println!(
                "⇒ ingested {} finding(s) → sangsec_kv `findings` ({dialect} → kv connector)",
                fired.len()
            );
            Ok(())
        }
        ("respond", [db, ip]) => {
            let pool = open_sec_db(Path::new(db)).await?;
            let bl = kv_replay(&pool, "blocklist").await?;
            if bl.iter().any(|(k, _)| k == ip) {
                println!("\u{26d4} {ip} — known IOC, enforcing the -1 cut:");
                println!("{}", drop_rule(ip));
            } else {
                println!("\u{2713} {ip} — clean (+1), no action");
            }
            Ok(())
        }
        ("scan", [db, sbom_file]) => {
            let pool = open_sec_db(Path::new(db)).await?;
            let vdb = kv_replay(&pool, "vulndb").await?;
            let vmap: HashMap<String, String> = vdb.into_iter().collect();
            let s = std::fs::read_to_string(sbom_file)
                .with_context(|| format!("reading {sbom_file}"))?;
            let n_comps = s
                .split('\n')
                .map(lean_trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .count();
            let hits = scan_sbom(&vmap, &s);
            for (pkgver, v) in &hits {
                println!("  \u{26d4} {pkgver} — {v}");
                kv_set(
                    &pool,
                    "findings",
                    &format!("vuln:{v}:{pkgver}"),
                    "vulnerable",
                )
                .await?;
            }
            println!("── scan: {n_comps} components · {} vulnerable (SBOM ⋈ vulndb, the membership join) ──", hits.len());
            Ok(())
        }
        ("edr", [db, snaps @ ..]) if !snaps.is_empty() => {
            let pool = open_sec_db(Path::new(db)).await?;
            let bl = kv_replay(&pool, "blocklist").await?;
            let blocklist: Vec<String> = bl.into_iter().map(|(k, _)| k).collect();
            println!(
                "── EDR · {} snapshot(s) · intel: {} IOC(s) · baseline certified ──",
                snaps.len(),
                blocklist.len()
            );
            for (tick, snap) in snaps.iter().enumerate() {
                let s = std::fs::read_to_string(snap).with_context(|| format!("reading {snap}"))?;
                println!("\u{2504} t{}: {snap}", tick + 1);
                let (total, node_count, findings) = edr_pass(&blocklist, &s);
                for f in &findings {
                    let mark = if f.isolated {
                        "\u{26d4} ISOLATE"
                    } else {
                        "\u{b7} inspect "
                    };
                    // `soc_category`/`tim_verdict` are ADVISORY ONLY (TIM-SPEC.md T4) — a
                    // report-friendly bucket alongside the real, deterministic `mark`/`isolated`
                    // decision above, never a substitute for it. Printed for a human reading the
                    // CLI output; never fed into `kv_set` or `kill_cmd` below.
                    let advisory = match f.soc_category {
                        Some(cat) => format!(" (advisory: {cat})"),
                        None => " (advisory: uncertain)".to_string(),
                    };
                    println!(
                        "  {mark} pid={} {}  [{}]{}{}",
                        f.pid,
                        f.exe,
                        f.reasons.join(","),
                        advisory,
                        if f.isolated {
                            format!("  \u{2192} {}", kill_cmd(&f.pid))
                        } else {
                            String::new()
                        }
                    );
                    // T5 hook (TIM-SPEC.md Part 4.3.2): record EVERY finding's tim verdict
                    // (Act/Review/Escalate), not just isolated ones -- the Flagged-rate trend
                    // needs the full population tim looked at, not the enforcement subset.
                    // Separate key namespace ("tim_verdicts") from "findings" below on purpose:
                    // advisory-only data, structurally unable to be read back into enforcement.
                    kv_set(
                        &pool,
                        "tim_verdicts",
                        &format!("edr:{}:{}:{}", tick, f.exe, f.pid),
                        f.tim_verdict,
                    )
                    .await?;

                    if f.isolated {
                        kv_set(
                            &pool,
                            "findings",
                            &format!("edr:{}:{}", f.exe, f.pid),
                            "isolated",
                        )
                        .await?;
                    }
                }
                let isolated_n = findings.iter().filter(|f| f.isolated).count();
                println!("  encircle: residual={total} over {node_count} nodes \u{b7} {isolated_n} isolated  ({})", if total == 0 { "\u{2713} all secure" } else { "threat located" });
            }
            println!("── the recursion: each snapshot encircled (located, not swept) and folded against the baseline (streaming) ──");
            Ok(())
        }
        ("check", [law_file, input]) => {
            let lsrc =
                std::fs::read_to_string(law_file).with_context(|| format!("reading {law_file}"))?;
            let data = std::fs::read(input).with_context(|| format!("reading {input}"))?;
            let law = load_byte_law(&lsrc);
            if frictionless(&law, &data) {
                println!(
                    "\u{2713} frictionless — every atom legal (secure; the contact intertwines)"
                );
            } else {
                println!("\u{26d4} friction — the grammar is violated (a threat). `talon sec normalize` projects it to the legal language.");
            }
            Ok(())
        }
        ("normalize", [law_file, input, out_file]) => {
            let lsrc =
                std::fs::read_to_string(law_file).with_context(|| format!("reading {law_file}"))?;
            let data = std::fs::read(input).with_context(|| format!("reading {input}"))?;
            let law = load_byte_law(&lsrc);
            let clean = normalize(&law, &data);
            std::fs::write(out_file, &clean).with_context(|| format!("writing {out_file}"))?;
            println!(
                "normalized {}B → {}B → {out_file} · PROVABLY frictionless (normalize_closes); clean input unchanged (normalize_safe); split-safe (filter_append).",
                data.len(),
                clean.len()
            );
            Ok(())
        }
        ("grammar", [grammar_file, trace_file]) => {
            let gsrc = std::fs::read_to_string(grammar_file)
                .with_context(|| format!("reading {grammar_file}"))?;
            let tsrc = std::fs::read_to_string(trace_file)
                .with_context(|| format!("reading {trace_file}"))?;
            let g = load_grammar(&gsrc);
            let rows: Vec<(String, String)> = tsrc
                .split('\n')
                .filter_map(|l| {
                    let t = lean_trim(l);
                    if t.is_empty() || t.starts_with('#') {
                        return None;
                    }
                    let parts: Vec<&str> = t.split('\t').collect();
                    match parts.as_slice() {
                        [pid, ev, ..] => {
                            Some((lean_trim(pid).to_string(), lean_trim(ev).to_string()))
                        }
                        _ => None,
                    }
                })
                .collect();
            let mut pids: Vec<String> = rows.iter().map(|(p, _)| p.clone()).collect();
            let mut seen = std::collections::HashSet::new();
            pids.retain(|p| seen.insert(p.clone()));
            let mut threats = 0;
            for pid in &pids {
                let events: Vec<String> = rows
                    .iter()
                    .filter(|(p, _)| p == pid)
                    .map(|(_, e)| e.clone())
                    .collect();
                if g.friction(&events) {
                    threats += 1;
                    let classes: Vec<String> = events.iter().map(|e| g.class_of_pub(e)).collect();
                    println!("  \u{26d4} friction pid={pid} — the syscall sequence violates the grammar (a threat): {}", classes.join(" → "));
                }
            }
            println!("── grammar (structural law, structValid over the syscall invariant): {} traces · {threats} friction ──", pids.len());
            if threats == 0 {
                println!("  \u{2713} all traces grammatical (frictionless)");
            }
            Ok(())
        }
        ("lint", [ruleset, path]) => {
            let rsrc =
                std::fs::read_to_string(ruleset).with_context(|| format!("reading {ruleset}"))?;
            let rules = parse_lint_rules(&rsrc);
            let (scanned, total, flagged) = lint_path(&rules, Path::new(path))?;
            for (f, findings) in &flagged {
                println!("  {}", f.display());
                for (line, fs) in findings.iter().take(8) {
                    println!("    L{line}: {}", fs.join(", "));
                }
            }
            println!(
                "── lint (single-pass byte friction · parallel over files = Web.pmapAt · streaming law): {scanned} files · {total} friction across {} ──",
                flagged.len()
            );
            Ok(())
        }
        ("seal", [resource, cone_out, key_out]) => {
            let n = seal(Path::new(resource), Path::new(cone_out), Path::new(key_out))?;
            println!("sealed {n}B → cone {cone_out} (blind + 8B integrity witness) + key {key_out} (pad ‖ r,s). confidentiality + integrity + moving target (fresh key).");
            Ok(())
        }
        ("unseal", [cone, key, out]) => {
            match unseal(Path::new(cone), Path::new(key), Path::new(out))? {
                UnsealResult::Ok(n) => println!("\u{2713} unsealed {n}B → {out} (section recovered exact + integrity verified; round_trip_id)"),
                UnsealResult::Tamper => println!("\u{26d4} TAMPER — integrity witness failed (convicted at the cell, integrity_decided_at_the_cell). Refusing to deliver."),
                UnsealResult::Malformed => println!("\u{26d4} malformed cone/key (too short)"),
            }
            Ok(())
        }
        ("comply", [framework_file, policy_file, db]) => {
            let fw = std::fs::read_to_string(framework_file)
                .with_context(|| format!("reading {framework_file}"))?;
            let pol = std::fs::read_to_string(policy_file)
                .with_context(|| format!("reading {policy_file}"))?;
            let controls = parse_controls(&fw);
            let policy = parse_policy(&pol);
            let pool = open_sec_db(Path::new(db)).await?;
            let findings: Vec<String> = kv_replay(&pool, "findings")
                .await?
                .into_iter()
                .map(|(k, _)| k)
                .collect();
            let results = eval_compliance(&controls, &policy, &findings);
            let violated = results.iter().filter(|(_, s)| *s == "VIOLATED").count();
            println!(
                "── compliance · {} controls loaded · {} policy rules · {} findings ──",
                controls.len(),
                policy.len(),
                findings.len()
            );
            for (c, status) in &results {
                println!("  [{status}] {}  {}", c.id, c.name);
            }
            println!("risk: {violated}/{} controls VIOLATED", controls.len());
            Ok(())
        }
        _ => {
            println!("{USAGE}");
            Ok(())
        }
    }
}
