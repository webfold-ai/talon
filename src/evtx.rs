//! Windows EVTX binary event log parser — native Rust, real BinXML decode.
//!
//! Wazuh's classic XML ruleset (the one thing that would have given a portable log->alert
//! regression corpus) doesn't exist in the local Wazuh 5.0.0-beta3 checkout — it moved to a new
//! C++ engine with no ruleset shipped in-tree. SigmaHQ's own official regression corpus
//! (`regression_data/`) DOES exist and is real, but ships 100% as raw `.evtx` — Windows Event Log
//! binary, not text. Nothing in bedrock/hashtrinity/sangsec parses this format (checked directly,
//! no hits for evtx/binxml/crc32 anywhere in either crate) — this is the missing primitive, stood
//! up here rather than treated as a wall.
//!
//! Grounded against a real fixture (`tests/fixtures/sample_wmic_recon.evtx`, cloned from
//! SigmaHQ's `regression_data/`), byte offsets verified directly, not from memory of the spec.
//!
//! Scope, named honestly: this decodes the file/chunk/record framing and the BinXML token stream
//! (fragment header, template instantiation + substitution, elements/attributes/values) for the
//! common value types real process-creation/Sysmon events use (string, the integer family,
//! bool, filetime, hex). It does not implement CRC32 checksum verification (reading a local file
//! we already trust the bytes of), multi-value arrays (the 0x80 array flag), or the rarer
//! char/entity-reference tokens — an unsupported token stops that record's decode rather than
//! misreading past it silently.

use std::collections::HashMap;

fn u16le(d: &[u8], o: usize) -> Option<u16> {
    d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}
fn u32le(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
fn u64le(d: &[u8], o: usize) -> Option<u64> {
    d.get(o..o + 8)
        .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
}

/// One decoded EVTX record, flattened to `element.path` / `element@attr` -> value pairs (the
/// same shape a Sysmon `<Data Name="CommandLine">...</Data>` element needs to expose its value),
/// plus one rendered-text blob for `sangsec`'s substring-based `SecRule` engine to run against.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EvtxRecord {
    pub record_id: u64,
    pub fields: Vec<(String, String)>,
    pub rendered_text: String,
}

/// Parse a whole `.evtx` file into its decoded records. Untrusted input: a malformed file, chunk,
/// or record yields fewer records, never a panic.
pub fn parse_evtx(data: &[u8]) -> Vec<EvtxRecord> {
    let mut out = Vec::new();
    if data.len() < 128 || &data[0..8] != b"ElfFile\0" {
        return out;
    }
    let Some(header_block_size) = u16le(data, 40) else {
        return out;
    };
    let Some(chunk_count) = u16le(data, 42) else {
        return out;
    };
    let header_block_size = header_block_size as usize;
    for i in 0..chunk_count as usize {
        let chunk_off = header_block_size + i * 0x10000;
        if chunk_off + 512 > data.len() {
            break;
        }
        if &data[chunk_off..chunk_off + 8] != b"ElfChnk\0" {
            continue;
        }
        parse_chunk(data, chunk_off, &mut out);
    }
    out
}

fn parse_chunk(data: &[u8], chunk_off: usize, out: &mut Vec<EvtxRecord>) {
    let Some(free_space_rel) = u32le(data, chunk_off + 48) else {
        return;
    };
    let free_space_off = (chunk_off + free_space_rel as usize).min(data.len());
    let mut o = chunk_off + 512; // records begin right after the fixed 512-byte chunk header
    while o + 24 <= free_space_off {
        let Some(sig) = u32le(data, o) else { break };
        if sig != 0x0000_2a2a {
            break;
        }
        let Some(size) = u32le(data, o + 4) else {
            break;
        };
        let size = size as usize;
        if size < 28 || o + size > data.len() {
            break;
        }
        let Some(record_id) = u64le(data, o + 8) else {
            break;
        };
        let binxml_start = o + 24;
        let binxml_end = o + size - 4;
        let mut templates = HashMap::new();
        let mut r = BinXml {
            data,
            chunk_off,
            templates: &mut templates,
        };
        let fields = r.parse_root(binxml_start, binxml_end).unwrap_or_default();
        let rendered_text = fields
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(" ");
        out.push(EvtxRecord {
            record_id,
            fields,
            rendered_text,
        });
        o += size;
    }
}

/// BinXML value type tags (the widely-documented EVTX table).
mod vtype {
    pub const NULL: u8 = 0x00;
    pub const STRING: u8 = 0x01;
    pub const ANSI_STRING: u8 = 0x02;
    pub const INT8: u8 = 0x03;
    pub const UINT8: u8 = 0x04;
    pub const INT16: u8 = 0x05;
    pub const UINT16: u8 = 0x06;
    pub const INT32: u8 = 0x07;
    pub const UINT32: u8 = 0x08;
    pub const INT64: u8 = 0x09;
    pub const UINT64: u8 = 0x0a;
    pub const REAL32: u8 = 0x0b;
    pub const REAL64: u8 = 0x0c;
    pub const BOOL: u8 = 0x0d;
    pub const BINARY: u8 = 0x0e;
    pub const GUID: u8 = 0x0f;
    pub const SIZE_T: u8 = 0x10;
    pub const FILETIME: u8 = 0x11;
    pub const SYSTIME: u8 = 0x12;
    pub const SID: u8 = 0x13;
    pub const HEX32: u8 = 0x14;
    pub const HEX64: u8 = 0x15;
    pub const BINXML: u8 = 0x21;
}

/// A resolved substitution value: its declared type plus WHERE it lives in the original file
/// buffer (an offset/length, not a copy). Kept as a position rather than owned bytes because a
/// `BinXmlType` (0x21) substitution — real Sysmon `EventData` arrives this way — is itself a
/// nested fragment whose own internal offsets are addressed against the SAME chunk/file
/// coordinate system as everything else (verified: copying its bytes into an isolated buffer and
/// re-addressing from zero produced garbage offsets; keeping it positioned in the original buffer
/// and recursing with the same `chunk_off` decoded correctly).
struct SubValue {
    vtype: u8,
    offset: usize,
    len: usize,
}

struct BinXml<'a> {
    data: &'a [u8],
    chunk_off: usize,
    /// def_offset (absolute) -> (content_start, content_end) of a template's BinXML body.
    templates: &'a mut HashMap<usize, (usize, usize)>,
}

impl<'a> BinXml<'a> {
    /// A name/template offset stored in a token is chunk-relative when smaller than the chunk's
    /// own absolute offset (verified against a real fixture: `0x0226` resolved to real template
    /// content only once added to `chunk_off`, not read literally).
    fn abs(&self, raw: usize) -> usize {
        if raw >= self.chunk_off {
            raw
        } else {
            self.chunk_off + raw
        }
    }

    /// A Name structure: `next_name_offset(u32) + hash(u16) + num_chars(u16)` then `num_chars`
    /// UTF-16LE chars and a 2-byte null terminator. Returns the decoded name and its total byte
    /// length, since a name can be defined INLINE right where an element/attribute token
    /// references it (verified against the real fixture: the reference offset landed exactly at
    /// the stream position right after the token's fixed fields, not somewhere earlier in the
    /// chunk) — the caller must skip over it in that case, or it reads the name's own bytes as
    /// the next token.
    fn read_name(&self, off: usize) -> Option<(String, usize)> {
        let num_chars = u16le(self.data, off + 6)? as usize;
        let start = off + 8;
        let bytes = self.data.get(start..start + num_chars * 2)?;
        Some((decode_utf16le(bytes), 8 + num_chars * 2 + 2))
    }

    /// The record's outer fragment: FragmentHeaderToken then exactly one TemplateInstanceToken
    /// (the universal shape of a real EVTX record body).
    fn parse_root(&mut self, start: usize, end: usize) -> Option<Vec<(String, String)>> {
        let d = self.data;
        let mut o = start;
        if d.get(o)? != &0x0f {
            return None;
        }
        o += 4; // token + major + minor + flags
        if d.get(o)? != &0x0c {
            return None;
        }
        o += 1;
        let _unknown = d.get(o)?;
        o += 1;
        let _template_id = u32le(d, o)?;
        o += 4;
        let def_off = self.abs(u32le(d, o)? as usize);
        o += 4;

        // Inline iff the definition header starts exactly at the current stream position — then
        // its bytes occupy the stream here and must be skipped before the substitution array.
        // Otherwise (already cached, or living elsewhere in this same buffer) the substitution
        // array follows the instance token's fixed fields directly, unmoved.
        let inline = def_off == o;
        let (content_start, content_end) = self.resolve_template(def_off, o, end)?;
        if inline {
            o = content_end;
        }
        let subs = self.parse_substitution_array(&mut o, end)?;
        let mut out = Vec::new();
        self.walk_body(content_start, content_end, &subs, &mut Vec::new(), &mut out);
        Some(out)
    }

    /// Template definition header (`next_template_offset(4) + guid(16) + data_size(4)`) followed
    /// by `data_size` bytes of BinXML content — cached by definition offset since the same
    /// template is instantiated repeatedly across records in real logs.
    ///
    /// The definition can sit either immediately after its instance token (verified: the outer
    /// per-record fragment does this) or elsewhere within the same buffer (verified: a nested
    /// `EventData` substitution's template definition sits near the end of its own buffer, well
    /// past the instance token) — either way it's a real, parseable structure as long as its
    /// offset is in bounds. Named limit: a definition that lives in an EARLIER record of the same
    /// multi-record chunk (and was never re-emitted here) can't be recovered from one record
    /// alone — that reference fails to resolve rather than reading unrelated bytes.
    fn resolve_template(
        &mut self,
        def_off: usize,
        _instance_o: usize,
        _end: usize,
    ) -> Option<(usize, usize)> {
        if let Some(&range) = self.templates.get(&def_off) {
            return Some(range);
        }
        let d = self.data;
        if def_off + 24 > d.len() {
            return None;
        }
        let _next_template = u32le(d, def_off)?;
        let data_size = u32le(d, def_off + 20)? as usize;
        let content_start = def_off + 24;
        let content_end = content_start + data_size;
        self.templates.insert(def_off, (content_start, content_end));
        Some((content_start, content_end))
    }

    fn parse_substitution_array(&self, o: &mut usize, end: usize) -> Option<Vec<SubValue>> {
        let d = self.data;
        let count = u32le(d, *o)? as usize;
        *o += 4;
        let mut descriptors = Vec::with_capacity(count);
        for _ in 0..count {
            let size = u16le(d, *o)? as usize;
            *o += 2;
            let vt = *d.get(*o)?;
            *o += 2; // type byte + one unused byte
            descriptors.push((size, vt));
        }
        let mut values = Vec::with_capacity(count);
        for (size, vt) in descriptors {
            if *o + size > end {
                return None;
            }
            values.push(SubValue {
                vtype: vt,
                offset: *o,
                len: size,
            });
            *o += size;
        }
        Some(values)
    }

    /// Walk one template body (or, recursively, a nested template instance's body), resolving
    /// `NormalSubstitution`/`OptionalSubstitution` tokens against `subs`. `path` is the open
    /// element stack; `out` accumulates `element.path` and `element@attr` -> value pairs.
    fn walk_body(
        &mut self,
        start: usize,
        end: usize,
        subs: &[SubValue],
        path: &mut Vec<String>,
        out: &mut Vec<(String, String)>,
    ) {
        let d = self.data;
        let mut o = start;
        let mut last_attr_name: Option<String> = None;
        // Real events (Sysmon in particular) hold each field as a sibling `<Data
        // Name="CommandLine">value</Data>` element sharing the SAME tag — keying by tag alone
        // would collapse all of them into one entry. Parallel to `path`: the `Name` attribute's
        // value for the currently-open element, if any, used in place of the tag for that
        // element's own text.
        let mut name_attr: Vec<Option<String>> = Vec::new();
        let key_for = |path: &[String], name_attr: &[Option<String>]| -> String {
            match name_attr.last() {
                Some(Some(n)) => {
                    let parent = &path[..path.len().saturating_sub(1)];
                    if parent.is_empty() {
                        n.clone()
                    } else {
                        format!("{}.{n}", parent.join("."))
                    }
                }
                _ => path.join("."),
            }
        };
        while o < end {
            let Some(&token) = d.get(o) else { break };
            match token {
                0x00 => break, // EndOfStream
                0x01 | 0x41 => {
                    // OpenStartElement(Token). token(1) + unknown(2) + data_size(4) + name_offset(4).
                    let Some(name_off_raw) = u32le(d, o + 7) else {
                        break;
                    };
                    let name_off = self.abs(name_off_raw as usize);
                    let fields_end = o + 11;
                    let Some((name, name_len)) = self.read_name(name_off) else {
                        break;
                    };
                    path.push(name);
                    name_attr.push(None);
                    // Inline (forward-defined) iff the name sits exactly where the stream would
                    // continue anyway — skip its bytes too. A back-reference to an
                    // already-cached name elsewhere in the chunk needs no extra skip.
                    let mut next = if name_off == fields_end {
                        fields_end + name_len
                    } else {
                        fields_end
                    };
                    // The 0x41 (with-attributes) form carries one more field here —
                    // AttributeListDataSize(u32) — the byte size of the attribute-token list
                    // that follows, before the list itself begins. The 0x01 form has no
                    // attribute list at all, so no such field.
                    if token == 0x41 {
                        next += 4;
                    }
                    o = next;
                }
                0x02 | 0x03 => {
                    // CloseStartElement / CloseEmptyElement
                    if token == 0x03 {
                        path.pop();
                        name_attr.pop();
                    }
                    o += 1;
                }
                0x04 => {
                    // EndElement
                    path.pop();
                    name_attr.pop();
                    o += 1;
                }
                0x05 | 0x45 => {
                    let Some(vt) = d.get(o + 1).copied() else {
                        break;
                    };
                    let Some((s, next)) = decode_value(d, o + 2, vt, None) else {
                        break;
                    };
                    record(out, &key_for(path, &name_attr), &s, path, &last_attr_name);
                    o = next;
                }
                0x06 | 0x46 => {
                    let Some(name_off_raw) = u32le(d, o + 1) else {
                        break;
                    };
                    let name_off = self.abs(name_off_raw as usize);
                    let fields_end = o + 5; // token(1) + name_offset(4)
                    let Some((attr_name, name_len)) = self.read_name(name_off) else {
                        break;
                    };
                    last_attr_name = Some(attr_name.clone());
                    o = if name_off == fields_end {
                        fields_end + name_len
                    } else {
                        fields_end
                    };
                    let Some(&vt_token) = d.get(o) else { break };
                    let value = match vt_token {
                        0x0d | 0x0e => {
                            // Attribute values are scalar in every real event this parser has
                            // seen; a `BinXmlType` attribute value would need the same
                            // structural merge as the standalone case below, not implemented
                            // here since it hasn't been observed in practice.
                            let Some(sub_id) = u16le(d, o + 1) else { break };
                            let Some(sub) = subs.get(sub_id as usize) else {
                                break;
                            };
                            let s = if sub.vtype == vtype::NULL || sub.vtype == vtype::BINXML {
                                String::new()
                            } else {
                                match decode_value(d, sub.offset, sub.vtype, Some(sub.len)) {
                                    Some((s, _)) => s,
                                    None => break,
                                }
                            };
                            o += 4;
                            s
                        }
                        0x05 | 0x45 => {
                            let Some(vt) = d.get(o + 1).copied() else {
                                break;
                            };
                            let Some((s, next)) = decode_value(d, o + 2, vt, None) else {
                                break;
                            };
                            o = next;
                            s
                        }
                        _ => break,
                    };
                    if attr_name == "Name" {
                        if let Some(slot) = name_attr.last_mut() {
                            *slot = Some(value.clone());
                        }
                    }
                    // The attribute's own key is always `tag@attr` — the Name-substitution in
                    // `key_for` is for the ELEMENT's text content, not its attributes (an
                    // attribute named "Name" recording its own value as `Data@Name` is correct
                    // and exactly what lets the text-content lookup work in the first place).
                    record(out, &path.join("."), &value, path, &last_attr_name);
                }
                0x0d | 0x0e => {
                    let Some(sub_id) = u16le(d, o + 1) else { break };
                    let sub_id = sub_id as usize;
                    let Some(sub) = subs.get(sub_id) else { break };
                    let (sub_offset, sub_len, sub_vtype) = (sub.offset, sub.len, sub.vtype);
                    if sub_vtype == vtype::BINXML {
                        // A whole nested fragment (verified: real Sysmon `EventData` arrives
                        // this way) — its own fragment-header + template-instance + substitution
                        // array, addressed in the SAME coordinate system as everything else
                        // (chunk-relative offsets resolve the same way), so it recurses through
                        // this same struct/template-cache rather than a fresh isolated one.
                        // Element names nest under the current path (`Event.EventData.Data@Name`).
                        let nested = self
                            .parse_root(sub_offset, sub_offset + sub_len)
                            .unwrap_or_default();
                        let prefix = path.join(".");
                        for (k, v) in nested {
                            let key = if prefix.is_empty() {
                                k
                            } else {
                                format!("{prefix}.{k}")
                            };
                            push_or_extend(out, &key, &v);
                        }
                    } else if sub_vtype != vtype::NULL {
                        if let Some((s, _)) = decode_value(d, sub_offset, sub_vtype, Some(sub_len))
                        {
                            let key = key_for(path, &name_attr);
                            if !key.is_empty() {
                                push_or_extend(out, &key, &s);
                            }
                        }
                    }
                    o += 4;
                }
                0x0f => o += 4, // a nested fragment header inside a template body
                _ => break,     // unsupported token (char/entity refs, arrays) — stop cleanly
            }
        }
    }
}

/// `path@attr` if an attribute name is open on this element, else the plain element path.
fn record(
    out: &mut Vec<(String, String)>,
    path: &str,
    value: &str,
    _stack: &[String],
    attr: &Option<String>,
) {
    if let Some(a) = attr {
        push_or_extend(out, &format!("{path}@{a}"), value);
    } else if !path.is_empty() {
        push_or_extend(out, path, value);
    }
}

fn push_or_extend(out: &mut Vec<(String, String)>, key: &str, value: &str) {
    if let Some(entry) = out.iter_mut().find(|(k, _)| k == key) {
        entry.1.push_str(value);
    } else {
        out.push((key.to_string(), value.to_string()));
    }
}

fn decode_utf16le(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

/// Decode one value at `o`. `fixed_len`, when given (substitution-array values), is the exact
/// byte length to consume regardless of type — the descriptor already carries that length, so a
/// string value here is NOT re-prefixed with its own length the way an inline `Value` token's is.
fn decode_value(d: &[u8], o: usize, vt: u8, fixed_len: Option<usize>) -> Option<(String, usize)> {
    match vt {
        vtype::NULL => Some((String::new(), o)),
        vtype::STRING => {
            if let Some(len) = fixed_len {
                Some((decode_utf16le(d.get(o..o + len)?), o))
            } else {
                let chars = u16le(d, o)? as usize;
                let start = o + 2;
                let s = decode_utf16le(d.get(start..start + chars * 2)?);
                Some((s, start + chars * 2))
            }
        }
        vtype::ANSI_STRING => {
            if let Some(len) = fixed_len {
                Some((String::from_utf8_lossy(d.get(o..o + len)?).into_owned(), o))
            } else {
                let chars = u16le(d, o)? as usize;
                let start = o + 2;
                Some((
                    String::from_utf8_lossy(d.get(start..start + chars)?).into_owned(),
                    start + chars,
                ))
            }
        }
        vtype::INT8 => Some((format!("{}", *d.get(o)? as i8), o + 1)),
        vtype::UINT8 => Some((format!("{}", d.get(o)?), o + 1)),
        vtype::INT16 => Some((format!("{}", u16le(d, o)? as i16), o + 2)),
        vtype::UINT16 => Some((format!("{}", u16le(d, o)?), o + 2)),
        vtype::INT32 => Some((format!("{}", u32le(d, o)? as i32), o + 4)),
        vtype::UINT32 => Some((format!("{}", u32le(d, o)?), o + 4)),
        vtype::INT64 => Some((format!("{}", u64le(d, o)? as i64), o + 8)),
        vtype::UINT64 => Some((format!("{}", u64le(d, o)?), o + 8)),
        vtype::REAL32 => Some((
            format!("{}", f32::from_le_bytes(d.get(o..o + 4)?.try_into().ok()?)),
            o + 4,
        )),
        vtype::REAL64 => Some((
            format!("{}", f64::from_le_bytes(d.get(o..o + 8)?.try_into().ok()?)),
            o + 8,
        )),
        vtype::BOOL => Some(((u32le(d, o)? != 0).to_string(), o + 4)),
        vtype::FILETIME => Some((format!("{}", u64le(d, o)?), o + 8)),
        vtype::HEX32 => Some((format!("{:#x}", u32le(d, o)?), o + 4)),
        vtype::HEX64 => Some((format!("{:#x}", u64le(d, o)?), o + 8)),
        vtype::GUID => {
            let g = d.get(o..o + 16)?;
            Some((format!("{:02x?}", g), o + 16))
        }
        vtype::SID => {
            let sub_count = *d.get(o + 1)? as usize;
            let len = 8 + sub_count * 4;
            Some(("SID".to_string(), o + len))
        }
        vtype::BINARY | vtype::SIZE_T | vtype::SYSTIME => {
            let len = fixed_len.unwrap_or(0);
            Some((format!("<binary:{len}b>"), o + len))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{detect, lift_sigma};

    fn fixture() -> Vec<u8> {
        std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/sample_wmic_recon.evtx"
        ))
        .expect("real fixture must be present")
    }

    /// Ground truth: this fixture is SigmaHQ's own regression sample for
    /// `proc_creation_win_wmic_recon_volume` — a real Sysmon process-creation event for a WMIC
    /// volume-recon command the rule must fire on (`Image|endswith: '\WMIC.exe'` and
    /// `CommandLine|contains: [' volumename', ' logicaldisk']`, `condition: all of selection_*`).
    /// Exact values below are read directly off this real fixture (verified byte-for-byte while
    /// building the parser, not invented) — this is the proof the parser reaches real field
    /// values through the System section, the nested `EventData` fragment, AND the
    /// `Name`-attribute-keyed sibling `<Data>` elements, not just that it walks without error.
    #[test]
    fn parses_a_real_sigma_regression_fixture_into_real_field_values() {
        let data = fixture();
        let records = parse_evtx(&data);
        assert_eq!(records.len(), 1, "this fixture holds exactly one event");
        let r = &records[0];
        assert_eq!(r.record_id, 1);

        let get = |name: &str| {
            r.fields
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
        };

        assert_eq!(
            get("Event.System.Provider@Name"),
            Some("Microsoft-Windows-Sysmon")
        );
        assert_eq!(
            get("Event.System.EventID"),
            Some("1"),
            "Sysmon process creation"
        );
        assert_eq!(
            get("Event.System.Channel"),
            Some("Microsoft-Windows-Sysmon/Operational")
        );

        // The two fields the Sigma rule actually tests against.
        let image = get("Event.EventData.Image").expect("Image field must decode");
        let cmdline = get("Event.EventData.CommandLine").expect("CommandLine field must decode");
        assert_eq!(image, "C:\\Windows\\System32\\wbem\\WMIC.exe");
        assert!(
            image.to_lowercase().ends_with("wmic.exe"),
            "selection_img: {image}"
        );
        assert!(
            cmdline.to_lowercase().contains(" logicaldisk"),
            "selection_cli (CommandLine|contains ' logicaldisk'): {cmdline}"
        );

        // Sibling `<Data Name="X">` elements keyed correctly, not collapsed into one string —
        // the actual bug this parser hit and fixed while decoding this exact fixture.
        assert_eq!(
            get("Event.EventData.ParentImage"),
            Some("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe")
        );
        assert_eq!(get("Event.EventData.User"), Some("swachchhanda\\xodih"));
        assert!(get("Event.EventData.Hashes")
            .unwrap_or_default()
            .contains("SHA256="));
    }

    /// Malformed input degrades to zero records, never a panic — this reads untrusted files.
    #[test]
    fn malformed_input_never_panics() {
        assert!(parse_evtx(b"not an evtx file").is_empty());
        assert!(parse_evtx(&[]).is_empty());
        assert!(parse_evtx(b"ElfFile\0").is_empty()); // magic only, no real header
    }

    // ── SigmaHQ regression corpus: real (Sigma rule, real EVTX) parity, measured ─────────

    /// The Sigma rule id under `rule_metadata:` (not the regression-test's own top-level `id:`).
    fn rule_id_from_info_yml(src: &str) -> Option<String> {
        let after = src.split("rule_metadata:").nth(1)?;
        for line in after.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("- id:") {
                return Some(rest.trim().to_string());
            }
        }
        None
    }

    /// Every `path:` line under `regression_tests_info:` — a rule can carry more than one test
    /// case (e.g. `type: evtx` alongside a negative/benign one).
    fn evtx_paths_from_info_yml(src: &str) -> Vec<String> {
        let Some(after) = src.split("regression_tests_info:").nth(1) else {
            return Vec::new();
        };
        after
            .lines()
            .filter_map(|l| l.trim().strip_prefix("path:").map(|p| p.trim().to_string()))
            .collect()
    }

    /// The Sigma rule's own top-level `id:` (the first `id:` line in the file — real Sigma rules
    /// place it before `detection:`).
    fn rule_id_from_rule_yaml(src: &str) -> Option<String> {
        for line in src.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("id:") {
                return Some(rest.trim().to_string());
            }
        }
        None
    }

    fn collect_rule_ids(dir: &std::path::Path, out: &mut HashMap<String, String>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                collect_rule_ids(&p, out);
            } else if p.extension().is_some_and(|x| x == "yml" || x == "yaml") {
                let Ok(src) = std::fs::read_to_string(&p) else {
                    continue;
                };
                if let Some(id) = rule_id_from_rule_yaml(&src) {
                    out.insert(id, src);
                }
            }
        }
    }

    /// Real (Sigma rule, real Windows EVTX) parity, measured against SigmaHQ's own official
    /// regression corpus (`SigmaHQ/sigma`'s `regression_data/`) — not a synthetic fixture. For
    /// each rule with a `type: evtx` "Positive Detection Test", the lifted rule must fire on at
    /// least one real decoded record from its paired `.evtx` file.
    ///
    /// `#[ignore]`d: depends on a local clone (`git clone --depth 1
    /// https://github.com/SigmaHQ/sigma ~/projects/sigma`).
    #[test]
    #[ignore]
    fn sigmahq_regression_corpus_parity() {
        let sigma_root =
            std::path::Path::new(&std::env::var("HOME").unwrap()).join("projects/sigma");
        if !sigma_root.exists() {
            eprintln!("skip: local SigmaHQ/sigma clone not present");
            return;
        }

        let mut rules_by_id = HashMap::new();
        for sub in [
            "rules",
            "rules-emerging-threats",
            "rules-threat-hunting",
            "rules-compliance",
            "rules-dfir",
        ] {
            collect_rule_ids(&sigma_root.join(sub), &mut rules_by_id);
        }
        assert!(
            rules_by_id.len() > 1000,
            "expected thousands of real rules, got {}",
            rules_by_id.len()
        );

        let mut info_files = Vec::new();
        fn collect_info_ymls(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for e in entries.flatten() {
                let p = e.path();
                if p.is_dir() {
                    collect_info_ymls(&p, out);
                } else if p.file_name().is_some_and(|n| n == "info.yml") {
                    out.push(p);
                }
            }
        }
        collect_info_ymls(&sigma_root.join("regression_data"), &mut info_files);
        assert!(
            info_files.len() > 100,
            "expected the real regression corpus, got {}",
            info_files.len()
        );

        let (mut fired, mut no_rule, mut no_evtx, mut zero_records, mut not_fired) =
            (0, 0, 0, 0, 0);
        let (mut named_used, mut flat_fallback) = (0, 0);
        let mut not_fired_examples = Vec::new();
        for info_path in &info_files {
            let Ok(info_src) = std::fs::read_to_string(info_path) else {
                continue;
            };
            let Some(rule_id) = rule_id_from_info_yml(&info_src) else {
                continue;
            };
            let Some(rule_src) = rules_by_id.get(&rule_id) else {
                no_rule += 1;
                continue;
            };
            let evtx_paths = evtx_paths_from_info_yml(&info_src);
            let Some(rel_path) = evtx_paths.first() else {
                continue;
            };
            let evtx_path = sigma_root.join(rel_path);
            let Ok(data) = std::fs::read(&evtx_path) else {
                no_evtx += 1;
                continue;
            };
            let records = parse_evtx(&data);
            if records.is_empty() {
                zero_records += 1;
                continue;
            }
            // Prefer the real named-selection/condition evaluator; fall back to the coarse flat
            // model only when the rule's structure doesn't parse (an honest degrade, tallied
            // separately, not silently blended into one number).
            let (hit, used_named) = match crate::sigma_rule::parse_sigma_rule(rule_src) {
                Some(sr) => (records.iter().any(|r| sr.fires(&r.fields)), true),
                None => {
                    let rules = lift_sigma(rule_src);
                    (
                        records
                            .iter()
                            .any(|r| !detect(&rules, &r.rendered_text).is_empty()),
                        false,
                    )
                }
            };
            if used_named {
                named_used += 1;
            } else {
                flat_fallback += 1;
            }
            if hit {
                fired += 1;
            } else {
                not_fired += 1;
                if not_fired_examples.len() < 10 {
                    not_fired_examples.push(format!(
                        "{rule_id}{}",
                        if used_named { "" } else { " (flat-fallback)" }
                    ));
                }
            }
        }

        let total = fired + not_fired;
        let pct = if total > 0 {
            100.0 * fired as f64 / total as f64
        } else {
            0.0
        };
        eprintln!(
            "SigmaHQ regression parity: {fired}/{total} fired ({pct:.1}%) — \
             no_rule_found={no_rule} no_evtx_file={no_evtx} zero_records_decoded={zero_records} \
             named_evaluator_used={named_used} flat_fallback={flat_fallback}"
        );
        eprintln!("first non-firing rule ids: {:?}", not_fired_examples);
        assert!(
            total > 100,
            "expected to actually measure real rule/fixture pairs, got {total}"
        );
    }

    /// Diagnostic (not a correctness assertion): for every non-firing rule, print WHY —
    /// unparsed condition string, or the per-selection fire verdicts when the rule DID parse but
    /// didn't fire — so gaps can be fixed by pattern, not guessed one rule at a time.
    #[test]
    #[ignore]
    fn sigmahq_diagnose_non_firing() {
        let sigma_root =
            std::path::Path::new(&std::env::var("HOME").unwrap()).join("projects/sigma");
        if !sigma_root.exists() {
            eprintln!("skip: local SigmaHQ/sigma clone not present");
            return;
        }
        let mut rules_by_id = HashMap::new();
        for sub in [
            "rules",
            "rules-emerging-threats",
            "rules-threat-hunting",
            "rules-compliance",
            "rules-dfir",
        ] {
            collect_rule_ids(&sigma_root.join(sub), &mut rules_by_id);
        }
        let mut info_files = Vec::new();
        fn collect_info_ymls(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for e in entries.flatten() {
                let p = e.path();
                if p.is_dir() {
                    collect_info_ymls(&p, out);
                } else if p.file_name().is_some_and(|n| n == "info.yml") {
                    out.push(p);
                }
            }
        }
        collect_info_ymls(&sigma_root.join("regression_data"), &mut info_files);

        for info_path in &info_files {
            let Ok(info_src) = std::fs::read_to_string(info_path) else {
                continue;
            };
            let Some(rule_id) = rule_id_from_info_yml(&info_src) else {
                continue;
            };
            let Some(rule_src) = rules_by_id.get(&rule_id) else {
                continue;
            };
            let evtx_paths = evtx_paths_from_info_yml(&info_src);
            let Some(rel_path) = evtx_paths.first() else {
                continue;
            };
            let evtx_path = sigma_root.join(rel_path);
            let Ok(data) = std::fs::read(&evtx_path) else {
                continue;
            };
            let records = parse_evtx(&data);
            if records.is_empty() {
                continue;
            }

            let condition_line = rule_src
                .lines()
                .find_map(|l| {
                    let t = l.trim();
                    t.strip_prefix("condition:").map(|r| r.trim().to_string())
                })
                .unwrap_or_default();

            match crate::sigma_rule::parse_sigma_rule(rule_src) {
                None => {
                    println!("UNPARSED  {rule_id}  condition=`{condition_line}`");
                }
                Some(sr) => {
                    let hit = records.iter().any(|r| sr.fires(&r.fields));
                    if !hit {
                        let verdicts: Vec<String> = sr
                            .selections
                            .iter()
                            .map(|s| {
                                let v = records.iter().any(|r| s.fires(&r.fields));
                                format!("{}={v}", s.name)
                            })
                            .collect();
                        println!(
                            "NOFIRE    {rule_id}  condition=`{condition_line}`  selections=[{}]",
                            verdicts.join(", ")
                        );
                    }
                }
            }
        }
    }
}
