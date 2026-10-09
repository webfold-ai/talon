//! HAR 1.2 adapter.
//!
//! The file is parsed with a streaming `serde` visitor that walks `log.entries` and hands each
//! entry over as a `serde_json::Value` one at a time, so peak memory is the largest single entry
//! rather than the whole archive. Response bodies (`response.content.text`) are used as-is, or
//! base64-decoded (bounded) when `response.content.encoding` is `base64`.

use super::{AdapterStats, Limits};
use crate::web::record::{bounded_text, is_text_media_type, WebRecord};
use crate::web::util::base64_decode_bounded;
use anyhow::{bail, Context, Result};
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;

/// Read a HAR file, calling `sink` once per usable entry.
pub fn read(path: &Path, limits: &Limits, sink: &mut dyn FnMut(WebRecord)) -> Result<AdapterStats> {
    let meta = std::fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
    if meta.len() > limits.max_input_bytes {
        bail!(
            "HAR {} is {} bytes, over the --max-input-bytes limit of {}",
            path.display(),
            meta.len(),
            limits.max_input_bytes
        );
    }
    let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut de = serde_json::Deserializer::from_reader(BufReader::new(file));
    let file_label = path.display().to_string();
    let mut stats = AdapterStats::default();
    let mut index = 0usize;
    let mut saw_entries = false;
    {
        let mut on_entry = |entry: Value| {
            let i = index;
            index += 1;
            match entry_to_record(&entry, i, &file_label, limits) {
                Ok(Some((rec, truncated))) => {
                    stats.records += 1;
                    if truncated {
                        stats.truncated += 1;
                    }
                    sink(rec);
                }
                Ok(None) => {
                    stats.skipped += 1;
                }
                Err(why) => {
                    stats.skipped += 1;
                    stats.warn(format!("{file_label}: entries[{i}] skipped: {why}"));
                }
            }
        };
        let root = Root {
            on_entry: &mut on_entry,
            saw_entries: &mut saw_entries,
        };
        root.deserialize(&mut de)
            .with_context(|| format!("parsing HAR {}", path.display()))?;
    }
    de.end()
        .with_context(|| format!("trailing data after HAR document in {}", path.display()))?;
    if !saw_entries {
        bail!("{} is not a HAR file: no log.entries array", path.display());
    }
    Ok(stats)
}

struct Root<'a> {
    on_entry: &'a mut dyn FnMut(Value),
    saw_entries: &'a mut bool,
}

impl<'de> DeserializeSeed<'de> for Root<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for Root<'_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a HAR object")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key::<String>()? {
            if key == "log" {
                map.next_value_seed(Log {
                    on_entry: &mut *self.on_entry,
                    saw_entries: &mut *self.saw_entries,
                })?;
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(())
    }
}

struct Log<'a> {
    on_entry: &'a mut dyn FnMut(Value),
    saw_entries: &'a mut bool,
}

impl<'de> DeserializeSeed<'de> for Log<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for Log<'_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a HAR log object")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key::<String>()? {
            if key == "entries" {
                *self.saw_entries = true;
                map.next_value_seed(Entries {
                    on_entry: &mut *self.on_entry,
                })?;
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(())
    }
}

struct Entries<'a> {
    on_entry: &'a mut dyn FnMut(Value),
}

impl<'de> DeserializeSeed<'de> for Entries<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for Entries<'_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a HAR entries array")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while let Some(entry) = seq.next_element::<Value>()? {
            (self.on_entry)(entry);
        }
        Ok(())
    }
}

fn header_list(v: Option<&Value>) -> Vec<(String, String)> {
    v.and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|h| {
                    let name = h.get("name")?.as_str()?;
                    if name.starts_with(':') {
                        return None; // HTTP/2 pseudo-header
                    }
                    let value = h.get("value").and_then(Value::as_str).unwrap_or("");
                    Some((name.to_string(), value.to_string()))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Rebuild a `Set-Cookie` line from a HAR cookie object (used only when the capture has no
/// `Set-Cookie` header, e.g. because the browser hid it).
fn cookie_object_to_line(c: &Value) -> Option<String> {
    let name = c.get("name")?.as_str()?;
    let mut line = format!("{name}=x");
    if let Some(p) = c.get("path").and_then(Value::as_str) {
        line.push_str(&format!("; Path={p}"));
    }
    if let Some(d) = c.get("domain").and_then(Value::as_str) {
        line.push_str(&format!("; Domain={d}"));
    }
    if c.get("secure").and_then(Value::as_bool) == Some(true) {
        line.push_str("; Secure");
    }
    if c.get("httpOnly").and_then(Value::as_bool) == Some(true) {
        line.push_str("; HttpOnly");
    }
    if let Some(s) = c.get("sameSite").and_then(Value::as_str) {
        line.push_str(&format!("; SameSite={s}"));
    }
    Some(line)
}

type Converted = Option<(WebRecord, bool)>;

fn entry_to_record(
    entry: &Value,
    index: usize,
    file: &str,
    limits: &Limits,
) -> Result<Converted, String> {
    let request = entry.get("request").ok_or("no request object")?;
    let url = request
        .get("url")
        .and_then(Value::as_str)
        .ok_or("request.url missing")?;
    let Some(response) = entry.get("response") else {
        return Ok(None);
    };
    let status = response.get("status").and_then(Value::as_u64).unwrap_or(0);
    if status == 0 || status > 999 {
        // Failed, blocked or cached-without-response entries carry no response to scan.
        return Ok(None);
    }
    let mut rec = WebRecord::new(url, format!("har:{file}#entries[{index}]"));
    rec.file = file.to_string();
    rec.status = status as u16;
    if let Some(m) = request.get("method").and_then(Value::as_str) {
        rec.method = m.to_string();
    }
    rec.set_request_headers(header_list(request.get("headers")));

    let resp_headers = header_list(response.get("headers"));
    let had_headers = !resp_headers.is_empty();
    rec.set_response_headers(resp_headers);
    rec.headers_captured = had_headers;
    if rec.set_cookies.is_empty() {
        if let Some(cookies) = response.get("cookies").and_then(Value::as_array) {
            for c in cookies {
                if let Some(line) = cookie_object_to_line(c) {
                    rec.set_cookies
                        .push(crate::web::record::scrub_set_cookie(&line));
                }
            }
        }
    }

    let content = response.get("content");
    if rec.content_type.is_empty() {
        if let Some(mt) = content
            .and_then(|c| c.get("mimeType"))
            .and_then(Value::as_str)
        {
            rec.content_type = mt.trim().to_ascii_lowercase();
        }
    }
    let mut truncated = false;
    if let Some(content) = content {
        let declared_size = content.get("size").and_then(Value::as_i64).unwrap_or(-1);
        if let Some(text) = content.get("text").and_then(Value::as_str) {
            if is_text_media_type(&rec.content_type) {
                let is_b64 = content
                    .get("encoding")
                    .and_then(Value::as_str)
                    .is_some_and(|e| e.eq_ignore_ascii_case("base64"));
                if is_b64 {
                    let (bytes, cut) = base64_decode_bounded(text, limits.max_body_bytes)
                        .ok_or("response.content.text is not valid base64")?;
                    let (body, t2) = bounded_text(&bytes, limits.max_body_bytes);
                    rec.body = body;
                    truncated = cut || t2;
                    rec.body_len = if declared_size >= 0 {
                        declared_size as u64
                    } else {
                        (text.len() / 4 * 3) as u64
                    };
                } else {
                    let (body, cut) = bounded_text(text.as_bytes(), limits.max_body_bytes);
                    rec.body = body;
                    truncated = cut;
                    rec.body_len = if declared_size >= 0 {
                        declared_size as u64
                    } else {
                        text.len() as u64
                    };
                }
            }
        } else if declared_size > 0 {
            rec.body_len = declared_size as u64;
        }
    }
    rec.body_truncated = truncated;
    Ok(Some((rec, truncated)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn write_tmp(name: &str, content: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("sangsec-har-{name}-{}.har", std::process::id()));
        let mut f = File::create(&p).unwrap();
        f.write_all(content.as_bytes()).unwrap();
        p
    }

    const HAR: &str = r#"{"log":{"version":"1.2","creator":{"name":"t","version":"1"},"pages":[],"entries":[
      {"request":{"method":"GET","url":"https://a.test/","headers":[{"name":"Origin","value":"https://evil.test"},{"name":"Cookie","value":"sid=abc"},{"name":":authority","value":"a.test"}],"cookies":[]},
       "response":{"status":200,"headers":[{"name":"Content-Type","value":"text/html; charset=utf-8"},{"name":"Set-Cookie","value":"sid=SECRET; Path=/; Secure"}],"cookies":[],
         "content":{"size":11,"mimeType":"text/html","text":"aGVsbG8gd29ybGQ=","encoding":"base64"}}},
      {"request":{"method":"GET","url":"https://a.test/x.js","headers":[]},
       "response":{"status":200,"headers":[{"name":"content-type","value":"application/javascript"}],"cookies":[{"name":"k","value":"v","secure":true,"httpOnly":true,"sameSite":"Lax","path":"/"}],"content":{"size":3,"mimeType":"application/javascript","text":"abc"}}},
      {"request":{"method":"GET","url":"https://a.test/failed","headers":[]},"response":{"status":0,"headers":[],"content":{"size":0}}},
      {"request":{"method":"GET","url":"https://a.test/img.png","headers":[]},"response":{"status":200,"headers":[{"name":"Content-Type","value":"image/png"}],"content":{"size":2,"mimeType":"image/png","text":"AAAA","encoding":"base64"}}}
    ]}}"#;

    #[test]
    fn reads_entries_decodes_base64_and_scrubs() {
        let p = write_tmp("ok", HAR);
        let mut recs = Vec::new();
        let stats = read(&p, &Limits::default(), &mut |r| recs.push(r)).unwrap();
        std::fs::remove_file(&p).ok();
        assert_eq!(stats.records, 3);
        assert_eq!(stats.skipped, 1);
        let a = &recs[0];
        assert_eq!(a.body, "hello world");
        assert_eq!(a.status, 200);
        assert!(a.is_html());
        assert_eq!(a.set_cookies, vec!["sid=[redacted]; Path=/; Secure"]);
        assert_eq!(a.request_header("cookie"), Some("[redacted]"));
        assert_eq!(a.request_header("origin"), Some("https://evil.test"));
        assert!(a.request_header(":authority").is_none());
        assert!(a.headers_captured);
        assert!(a.source.ends_with("#entries[0]"));
        let b = &recs[1];
        assert_eq!(b.body, "abc");
        assert_eq!(
            b.set_cookies,
            vec!["k=[redacted]; Path=/; Secure; HttpOnly; SameSite=Lax"]
        );
        let c = &recs[2];
        assert!(c.body.is_empty(), "binary media types get no text body");
    }

    #[test]
    fn body_limit_truncates_and_counts() {
        let p = write_tmp("trunc", HAR);
        let mut recs = Vec::new();
        let limits = Limits {
            max_body_bytes: 4,
            ..Limits::default()
        };
        let stats = read(&p, &limits, &mut |r| recs.push(r)).unwrap();
        std::fs::remove_file(&p).ok();
        assert_eq!(recs[0].body, "hell");
        assert!(recs[0].body_truncated);
        assert_eq!(stats.truncated, 1);
    }

    #[test]
    fn rejects_non_har_and_garbage() {
        let p = write_tmp("notharr", r#"{"log":{"version":"1.2"}}"#);
        assert!(read(&p, &Limits::default(), &mut |_| {}).is_err());
        let q = write_tmp("garbage", "not json at all");
        assert!(read(&q, &Limits::default(), &mut |_| {}).is_err());
        std::fs::remove_file(&p).ok();
        std::fs::remove_file(&q).ok();
    }

    #[test]
    fn input_size_limit_is_enforced() {
        let p = write_tmp("big", HAR);
        let limits = Limits {
            max_input_bytes: 10,
            ..Limits::default()
        };
        let err = read(&p, &limits, &mut |_| {}).unwrap_err().to_string();
        std::fs::remove_file(&p).ok();
        assert!(err.contains("max-input-bytes"), "{err}");
    }
}
