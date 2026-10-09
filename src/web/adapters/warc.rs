//! WARC adapter (plain `.warc` and gzip `.warc.gz`), response records only.
//!
//! Two record shapes are understood, because both exist in the wild:
//!
//! 1. **Standard** (`wget --warc-file`, `warcio`, Common Crawl): the record's `Content-Type` is
//!    `application/http; msgtype=response` and the block is a full HTTP response — status line,
//!    headers, body. Status, response headers and cookies are all recovered. `chunked`
//!    transfer-encoding and `gzip`/`deflate` content-encoding are decoded (bounded).
//! 2. **webfold** (`webfold::warc::WarcWriter`): the block is *just the response body*, the WARC
//!    `Content-Type` carries the page's media type, and the HTTP status/headers are *not* stored
//!    (the status only appears in the optional `<file>.cdx` sidecar, which is read when present).
//!    Such records get `headers_captured = false`, so header rules are skipped rather than
//!    reporting every header as missing.
//!
//! Memory is bounded: a record's block is read only up to a cap derived from the body limit and
//! the rest is skipped without buffering; the decompressed stream is capped by
//! `Limits::max_input_bytes`.

use super::{AdapterStats, Limits};
use crate::web::record::{bounded_text, is_text_media_type, WebRecord};
use anyhow::{anyhow, bail, Context, Result};
use flate2::read::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;

/// Longest single WARC header line accepted.
const MAX_LINE: usize = 64 * 1024;
/// Largest WARC header block accepted.
const MAX_HEADER_BLOCK: usize = 256 * 1024;
/// Room for the HTTP status line and headers inside an `application/http` block.
const HTTP_HEAD_SLACK: usize = 64 * 1024;
/// Cap on CDX sidecar lines loaded.
const MAX_CDX_LINES: usize = 1_000_000;

/// Read a WARC file, calling `sink` once per response record.
pub fn read(path: &Path, limits: &Limits, sink: &mut dyn FnMut(WebRecord)) -> Result<AdapterStats> {
    let mut file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut magic = [0u8; 2];
    let n = file.read(&mut magic)?;
    drop(file);
    let gz = n == 2 && magic == [0x1f, 0x8b];
    let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let label = path.display().to_string();
    let cdx = load_cdx(path);
    if gz {
        let dec = MultiGzDecoder::new(BufReader::new(file));
        read_stream(
            BufReader::new(Budget::new(dec, limits.max_input_bytes)),
            &label,
            limits,
            &cdx,
            sink,
        )
    } else {
        read_stream(
            BufReader::new(Budget::new(file, limits.max_input_bytes)),
            &label,
            limits,
            &cdx,
            sink,
        )
    }
}

/// Reader that fails (rather than silently truncating) once its byte budget is spent and more
/// data remains.
struct Budget<R> {
    inner: R,
    remaining: u64,
}

impl<R: Read> Budget<R> {
    fn new(inner: R, remaining: u64) -> Self {
        Budget { inner, remaining }
    }
}

impl<R: Read> Read for Budget<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            let mut probe = [0u8; 1];
            return match self.inner.read(&mut probe)? {
                0 => Ok(0),
                _ => Err(io::Error::other(
                    "input exceeds the --max-input-bytes limit",
                )),
            };
        }
        let cap = usize::try_from(self.remaining)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let n = self.inner.read(&mut buf[..cap])?;
        self.remaining -= n as u64;
        Ok(n)
    }
}

/// Load `<warc>.cdx` (as written by webfold) into a `url -> status` map. Absent or malformed
/// sidecars simply yield an empty map: the sidecar is a convenience, never required.
fn load_cdx(warc_path: &Path) -> HashMap<String, u16> {
    let mut cdx_path = warc_path.as_os_str().to_os_string();
    cdx_path.push(".cdx");
    let mut map = HashMap::new();
    let Ok(f) = File::open(&cdx_path) else {
        return map;
    };
    for line in BufReader::new(f).lines().take(MAX_CDX_LINES) {
        let Ok(line) = line else { break };
        // surt, timestamp, url, mime, status, sha256, offset, length
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() >= 5 {
            if let Ok(status) = cols[4].trim().parse::<u16>() {
                map.entry(cols[2].to_string()).or_insert(status);
            }
        }
    }
    map
}

fn read_stream<R: BufRead>(
    mut r: R,
    file_label: &str,
    limits: &Limits,
    cdx: &HashMap<String, u16>,
    sink: &mut dyn FnMut(WebRecord),
) -> Result<AdapterStats> {
    let mut stats = AdapterStats::default();
    let mut undecodable: HashMap<String, usize> = HashMap::new();
    let mut ordinal = 0usize;
    while let Some(headers) =
        read_header_block(&mut r).with_context(|| format!("{file_label}: record {ordinal}"))?
    {
        let this = ordinal;
        ordinal += 1;
        let len = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.trim().parse::<u64>().ok())
            .ok_or_else(|| {
                anyhow!("{file_label}: record {this}: missing or invalid Content-Length")
            })?;
        let warc_type = header_of(&headers, "warc-type")
            .unwrap_or("")
            .to_ascii_lowercase();
        if warc_type != "response" {
            skip_exact(&mut r, len).with_context(|| format!("{file_label}: record {this}"))?;
            stats.skipped += 1;
            continue;
        }
        let warc_ct = header_of(&headers, "content-type")
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let is_http = warc_ct.starts_with("application/http");
        let cap = if is_http {
            (HTTP_HEAD_SLACK as u64)
                .saturating_add((limits.max_body_bytes as u64).saturating_mul(2))
        } else {
            limits.max_body_bytes as u64
        };
        let want = len.min(cap);
        let mut raw = Vec::with_capacity(usize::try_from(want).unwrap_or(0).min(1 << 20));
        (&mut r)
            .take(want)
            .read_to_end(&mut raw)
            .with_context(|| format!("{file_label}: record {this}: reading block"))?;
        if (raw.len() as u64) < want {
            bail!("{file_label}: record {this}: truncated record body");
        }
        skip_exact(&mut r, len - want)
            .with_context(|| format!("{file_label}: record {this}: skipping rest of block"))?;
        let block_truncated = len > want;

        let Some(url) = header_of(&headers, "warc-target-uri")
            .map(|u| u.trim().trim_matches(['<', '>']).to_string())
            .filter(|u| !u.is_empty())
        else {
            stats.skipped += 1;
            stats.warn(format!(
                "{file_label}: record {this}: response without WARC-Target-URI"
            ));
            continue;
        };
        let source = format!("warc:{file_label}#record[{this}]");
        let mut rec = WebRecord::new(url.clone(), source);
        rec.file = file_label.to_string();

        let mut truncated = block_truncated;
        if is_http {
            match parse_http_response(&raw, limits.max_body_bytes) {
                Some(parsed) => {
                    rec.status = parsed.status;
                    rec.set_response_headers(parsed.headers);
                    if let Some(enc) = parsed.undecodable_encoding {
                        *undecodable.entry(enc).or_insert(0) += 1;
                    }
                    truncated |= parsed.truncated;
                    if is_text_media_type(&rec.content_type) {
                        let (body, cut) = bounded_text(&parsed.body, limits.max_body_bytes);
                        rec.body = body;
                        truncated |= cut;
                    }
                    rec.body_len = parsed.body.len() as u64;
                }
                None => {
                    stats.skipped += 1;
                    stats.warn(format!(
                        "{file_label}: record {this}: unparsable HTTP response block"
                    ));
                    continue;
                }
            }
        } else {
            // webfold-style: the block is the body; no status line or headers were stored.
            rec.status = cdx.get(&url).copied().unwrap_or(0);
            rec.content_type = warc_ct;
            rec.headers_captured = false;
            if is_text_media_type(&rec.content_type) {
                let (body, cut) = bounded_text(&raw, limits.max_body_bytes);
                rec.body = body;
                truncated |= cut;
            }
            rec.body_len = len;
        }
        rec.body_truncated = truncated;
        if truncated {
            stats.truncated += 1;
        }
        stats.records += 1;
        sink(rec);
    }
    let mut kinds: Vec<_> = undecodable.into_iter().collect();
    kinds.sort();
    for (enc, n) in kinds {
        stats.warn(format!(
            "{file_label}: {n} record(s) use content-encoding `{enc}`, which is not decoded; their bodies were not scanned"
        ));
    }
    Ok(stats)
}

fn header_of<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Read one line (including its `\n`) into `buf`, bounded by [`MAX_LINE`]. Returns bytes read.
fn read_line_bounded<R: BufRead>(r: &mut R, buf: &mut Vec<u8>) -> Result<usize> {
    buf.clear();
    let n = r.by_ref().take(MAX_LINE as u64).read_until(b'\n', buf)?;
    if n == MAX_LINE && buf.last() != Some(&b'\n') {
        bail!("header line longer than {MAX_LINE} bytes");
    }
    Ok(n)
}

/// Read the next WARC header block (version line + headers + blank line). `Ok(None)` at a clean
/// end of input. Blank lines between records are skipped.
fn read_header_block<R: BufRead>(r: &mut R) -> Result<Option<Vec<(String, String)>>> {
    let mut line = Vec::new();
    loop {
        let n = read_line_bounded(r, &mut line)?;
        if n == 0 {
            return Ok(None);
        }
        if trim_eol(&line).is_empty() {
            continue;
        }
        break;
    }
    let version = String::from_utf8_lossy(trim_eol(&line)).into_owned();
    if !version.starts_with("WARC/") {
        bail!(
            "expected a `WARC/x.y` version line, found {:?}",
            truncate(&version, 40)
        );
    }
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut total = 0usize;
    loop {
        let n = read_line_bounded(r, &mut line)?;
        if n == 0 {
            bail!("unexpected end of input inside WARC headers");
        }
        total += n;
        if total > MAX_HEADER_BLOCK {
            bail!("WARC header block larger than {MAX_HEADER_BLOCK} bytes");
        }
        let l = trim_eol(&line);
        if l.is_empty() {
            return Ok(Some(headers));
        }
        let text = String::from_utf8_lossy(l).into_owned();
        if text.starts_with([' ', '\t']) {
            // Continuation of the previous header value.
            if let Some(last) = headers.last_mut() {
                last.1.push(' ');
                last.1.push_str(text.trim());
            }
            continue;
        }
        match text.split_once(':') {
            Some((k, v)) => headers.push((k.trim().to_string(), v.trim().to_string())),
            None => bail!("malformed WARC header line {:?}", truncate(&text, 40)),
        }
    }
}

fn truncate(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

fn trim_eol(b: &[u8]) -> &[u8] {
    let mut end = b.len();
    while end > 0 && (b[end - 1] == b'\n' || b[end - 1] == b'\r') {
        end -= 1;
    }
    &b[..end]
}

/// Discard exactly `n` bytes; errors if the input ends first.
fn skip_exact<R: Read>(r: &mut R, n: u64) -> Result<()> {
    if n == 0 {
        return Ok(());
    }
    let copied = io::copy(&mut r.by_ref().take(n), &mut io::sink())?;
    if copied < n {
        bail!("record is truncated: expected {n} more bytes, input ended after {copied}");
    }
    Ok(())
}

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    truncated: bool,
    undecodable_encoding: Option<String>,
}

fn find_subslice(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

/// Parse an HTTP/1.x response message held in `raw`, decoding chunked and gzip/deflate bodies up
/// to `max_body` bytes of output.
fn parse_http_response(raw: &[u8], max_body: usize) -> Option<HttpResponse> {
    let (head_end, body_start) =
        match (find_subslice(raw, b"\r\n\r\n"), find_subslice(raw, b"\n\n")) {
            (Some(a), Some(b)) if b < a => (b, b + 2),
            (Some(a), _) => (a, a + 4),
            (None, Some(b)) => (b, b + 2),
            (None, None) => return None,
        };
    let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
    let mut lines = head.lines();
    let status_line = lines.next()?;
    let mut parts = status_line.split_whitespace();
    let proto = parts.next()?;
    if !proto.to_ascii_uppercase().starts_with("HTTP/") {
        return None;
    }
    let status: u16 = parts.next()?.parse().ok()?;
    let mut headers: Vec<(String, String)> = Vec::new();
    for l in lines {
        if l.starts_with([' ', '\t']) {
            if let Some(last) = headers.last_mut() {
                last.1.push(' ');
                last.1.push_str(l.trim());
            }
            continue;
        }
        if let Some((k, v)) = l.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let body_raw = raw.get(body_start..).unwrap_or(&[]);
    let te = header_of(&headers, "transfer-encoding")
        .unwrap_or("")
        .to_ascii_lowercase();
    let ce = header_of(&headers, "content-encoding")
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    let mut truncated = false;
    let dechunked: Vec<u8>;
    let mut body_bytes: &[u8] = body_raw;
    if te.contains("chunked") {
        // Allow encoded data to exceed the decoded cap (it may be compressed).
        let (d, cut) = dechunk(body_raw, max_body.saturating_mul(2));
        dechunked = d;
        truncated |= cut;
        body_bytes = &dechunked;
    }
    let mut undecodable = None;
    let body = match ce.as_str() {
        "" | "identity" => {
            if body_bytes.len() > max_body {
                truncated = true;
            }
            body_bytes[..body_bytes.len().min(max_body)].to_vec()
        }
        "gzip" | "x-gzip" => {
            let (b, cut) = read_capped(flate2::read::GzDecoder::new(body_bytes), max_body);
            truncated |= cut;
            b
        }
        "deflate" => {
            // HTTP "deflate" is zlib-wrapped in theory and raw deflate in practice.
            let (b, cut) = read_capped(ZlibDecoder::new(body_bytes), max_body);
            if b.is_empty() && !body_bytes.is_empty() {
                let (b2, cut2) = read_capped(DeflateDecoder::new(body_bytes), max_body);
                truncated |= cut2;
                b2
            } else {
                truncated |= cut;
                b
            }
        }
        other => {
            undecodable = Some(other.to_string());
            Vec::new()
        }
    };
    Some(HttpResponse {
        status,
        headers,
        body,
        truncated,
        undecodable_encoding: undecodable,
    })
}

/// Read up to `max` bytes from a decoder; decoding errors keep whatever decoded cleanly. The
/// flag is true when more than `max` bytes were available.
fn read_capped<R: Read>(r: R, max: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let _ = r.take(max as u64 + 1).read_to_end(&mut out);
    let cut = out.len() > max;
    out.truncate(max);
    (out, cut)
}

/// Decode an HTTP chunked body, tolerating truncation and garbage (returns what decoded).
fn dechunk(data: &[u8], max_out: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < data.len() {
        let Some(eol) = data[i..].iter().position(|&b| b == b'\n') else {
            break;
        };
        let size_line = String::from_utf8_lossy(&data[i..i + eol]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        i += eol + 1;
        if size == 0 {
            break;
        }
        let end = i.saturating_add(size).min(data.len());
        let room = max_out.saturating_sub(out.len());
        if end - i > room {
            out.extend_from_slice(&data[i..i + room]);
            return (out, true);
        }
        out.extend_from_slice(&data[i..end]);
        i = end;
        // Skip the CRLF after the chunk data.
        if data.get(i) == Some(&b'\r') {
            i += 1;
        }
        if data.get(i) == Some(&b'\n') {
            i += 1;
        }
    }
    (out, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    /// A record laid out byte-for-byte like `webfold::warc::WarcWriter` emits it: header block,
    /// then the raw body, then a single CRLF.
    pub(crate) fn webfold_record(url: &str, ct: &str, body: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(b"WARC/1.0\r\nWARC-Type: response\r\n");
        v.extend_from_slice(format!("WARC-Target-URI: {url}\r\n").as_bytes());
        v.extend_from_slice(b"WARC-Date: 2026-10-09T00:00:00.000000Z\r\n");
        v.extend_from_slice(b"WARC-Record-ID: <urn:uuid:00000000-0000-4000-8000-000000000000>\r\n");
        v.extend_from_slice(format!("Content-Type: {ct}\r\n").as_bytes());
        v.extend_from_slice(b"Webfold-Body-SHA256-B64: AAAA\r\nWebfold-Parser-Version: 0.1.0\r\nWebfold-Backend: NativeFetcher\r\n");
        v.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
        v.extend_from_slice(body);
        v.extend_from_slice(b"\r\n");
        v
    }

    /// A standard `application/http; msgtype=response` record (wget/warcio shape).
    pub(crate) fn http_record(url: &str, http: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(b"WARC/1.0\r\nWARC-Type: response\r\n");
        v.extend_from_slice(format!("WARC-Target-URI: {url}\r\n").as_bytes());
        v.extend_from_slice(b"WARC-Date: 2026-10-09T00:00:00Z\r\n");
        v.extend_from_slice(b"Content-Type: application/http; msgtype=response\r\n");
        v.extend_from_slice(format!("Content-Length: {}\r\n\r\n", http.len()).as_bytes());
        v.extend_from_slice(http);
        v.extend_from_slice(b"\r\n\r\n");
        v
    }

    fn request_record(url: &str) -> Vec<u8> {
        let http = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";
        let mut v = Vec::new();
        v.extend_from_slice(b"WARC/1.0\r\nWARC-Type: request\r\n");
        v.extend_from_slice(format!("WARC-Target-URI: {url}\r\n").as_bytes());
        v.extend_from_slice(b"Content-Type: application/http; msgtype=request\r\n");
        v.extend_from_slice(format!("Content-Length: {}\r\n\r\n", http.len()).as_bytes());
        v.extend_from_slice(http);
        v.extend_from_slice(b"\r\n\r\n");
        v
    }

    fn run(bytes: Vec<u8>, limits: &Limits) -> Result<(Vec<WebRecord>, AdapterStats)> {
        let mut recs = Vec::new();
        let stats = read_stream(
            BufReader::new(io::Cursor::new(bytes)),
            "t.warc",
            limits,
            &HashMap::new(),
            &mut |r| recs.push(r),
        )?;
        Ok((recs, stats))
    }

    fn tmp(name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("sangsec-warc-{name}-{}", std::process::id()));
        std::fs::write(&p, bytes).unwrap();
        p
    }

    #[test]
    fn webfold_shape_has_body_but_no_headers() {
        let mut w = webfold_record(
            "https://a.test/",
            "text/html; charset=utf-8",
            b"<html>hi</html>",
        );
        w.extend(webfold_record("https://a.test/b", "image/png", b"\x89PNG"));
        let (recs, stats) = run(w, &Limits::default()).unwrap();
        assert_eq!(stats.records, 2);
        assert_eq!(recs[0].body, "<html>hi</html>");
        assert!(recs[0].is_html());
        assert!(!recs[0].headers_captured);
        assert_eq!(recs[0].status, 0);
        assert!(recs[1].body.is_empty(), "binary type gets no text body");
        assert!(recs[0].source.contains("record[0]") && recs[1].source.contains("record[1]"));
    }

    #[test]
    fn standard_http_block_yields_status_headers_cookies() {
        let http = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sid=zzz; Secure\r\nServer: nginx/1.18.0\r\n\r\n<p>x</p>";
        let mut w = request_record("https://a.test/");
        w.extend(http_record("https://a.test/", http));
        let (recs, stats) = run(w, &Limits::default()).unwrap();
        assert_eq!(stats.records, 1);
        assert_eq!(stats.skipped, 1, "request record skipped");
        assert!(
            stats.warnings.is_empty(),
            "request records are skipped silently: {:?}",
            stats.warnings
        );
        let r = &recs[0];
        assert_eq!(r.status, 200);
        assert!(r.headers_captured);
        assert_eq!(r.header("server"), Some("nginx/1.18.0"));
        assert_eq!(r.set_cookies, vec!["sid=[redacted]; Secure"]);
        assert_eq!(r.body, "<p>x</p>");
    }

    #[test]
    fn chunked_and_gzip_bodies_are_decoded() {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(b"hello gzip body").unwrap();
        let gzb = gz.finish().unwrap();
        let mut http = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        http.extend_from_slice(format!("{:x}\r\n", gzb.len()).as_bytes());
        http.extend_from_slice(&gzb);
        http.extend_from_slice(b"\r\n0\r\n\r\n");
        let (recs, _) = run(http_record("https://a.test/", &http), &Limits::default()).unwrap();
        assert_eq!(recs[0].body, "hello gzip body");
    }

    #[test]
    fn brotli_is_reported_not_silently_ignored() {
        let http =
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: br\r\n\r\n\x01\x02";
        let (recs, stats) = run(http_record("https://a.test/", http), &Limits::default()).unwrap();
        assert!(recs[0].body.is_empty());
        assert!(
            stats.warnings.iter().any(|w| w.contains("`br`")),
            "{:?}",
            stats.warnings
        );
    }

    #[test]
    fn body_limit_skips_rest_without_buffering() {
        let big = vec![b'a'; 100_000];
        let mut w = webfold_record("https://a.test/", "text/html", &big);
        w.extend(webfold_record("https://a.test/next", "text/html", b"ok"));
        let limits = Limits {
            max_body_bytes: 1000,
            ..Limits::default()
        };
        let (recs, stats) = run(w, &limits).unwrap();
        assert_eq!(recs[0].body.len(), 1000);
        assert!(recs[0].body_truncated);
        assert_eq!(stats.truncated, 1);
        assert_eq!(recs[1].body, "ok", "stream stays aligned after skipping");
    }

    #[test]
    fn malformed_inputs_error_cleanly() {
        assert!(run(b"NOT-WARC\r\n".to_vec(), &Limits::default()).is_err());
        assert!(run(
            b"WARC/1.0\r\nWARC-Type: response\r\n".to_vec(),
            &Limits::default()
        )
        .is_err());
        let mut trunc = webfold_record("https://a.test/", "text/html", b"0123456789");
        trunc.truncate(trunc.len() - 8);
        assert!(run(trunc, &Limits::default()).is_err());
        assert!(run(
            b"WARC/1.0\r\nWARC-Type: response\r\nContent-Length: x\r\n\r\n".to_vec(),
            &Limits::default()
        )
        .is_err());
        assert!(run(Vec::new(), &Limits::default()).unwrap().0.is_empty());
    }

    #[test]
    fn plain_gzip_and_multimember_files_roundtrip() {
        let one = webfold_record("https://a.test/1", "text/html", b"one");
        let two = webfold_record("https://a.test/2", "text/html", b"two");
        // single-stream gzip (what webfold's WarcWriter::new_gz produces)
        let mut e = GzEncoder::new(Vec::new(), Compression::default());
        e.write_all(&one).unwrap();
        e.write_all(&two).unwrap();
        let single = e.finish().unwrap();
        // multi-member gzip (one member per record: Common Crawl / warcio shape)
        let mut multi = Vec::new();
        for rec in [&one, &two] {
            let mut e = GzEncoder::new(Vec::new(), Compression::default());
            e.write_all(rec).unwrap();
            multi.extend(e.finish().unwrap());
        }
        for (name, bytes) in [("single.warc.gz", single), ("multi.warc.gz", multi)] {
            let p = tmp(name, &bytes);
            let mut recs = Vec::new();
            let stats = read(&p, &Limits::default(), &mut |r| recs.push(r)).unwrap();
            std::fs::remove_file(&p).ok();
            assert_eq!(stats.records, 2, "{name}");
            assert_eq!(recs[1].body, "two", "{name}");
        }
        let mut plain = one.clone();
        plain.extend(&two);
        let p = tmp("plain.warc", &plain);
        let mut n = 0;
        read(&p, &Limits::default(), &mut |_| n += 1).unwrap();
        std::fs::remove_file(&p).ok();
        assert_eq!(n, 2);
    }

    #[test]
    fn cdx_sidecar_supplies_status_for_webfold_records() {
        let rec = webfold_record("https://a.test/", "text/html", b"x");
        let p = tmp("cdx.warc", &rec);
        let mut cdx = p.as_os_str().to_os_string();
        cdx.push(".cdx");
        std::fs::write(
            &cdx,
            "test,a)/\t20261009000000\thttps://a.test/\ttext/html\t404\tAAAA\t0\t1\n",
        )
        .unwrap();
        let mut recs = Vec::new();
        read(&p, &Limits::default(), &mut |r| recs.push(r)).unwrap();
        std::fs::remove_file(&p).ok();
        std::fs::remove_file(&cdx).ok();
        assert_eq!(recs[0].status, 404);
    }

    #[test]
    fn decompressed_size_budget_is_enforced() {
        let big = webfold_record("https://a.test/", "text/html", &vec![b'a'; 50_000]);
        let mut e = GzEncoder::new(Vec::new(), Compression::default());
        e.write_all(&big).unwrap();
        let gz = e.finish().unwrap();
        let p = tmp("bomb.warc.gz", &gz);
        let limits = Limits {
            max_input_bytes: 10_000,
            ..Limits::default()
        };
        let err = read(&p, &limits, &mut |_| {}).unwrap_err();
        std::fs::remove_file(&p).ok();
        assert!(format!("{err:#}").contains("max-input-bytes"), "{err:#}");
    }

    #[test]
    fn dechunk_is_tolerant() {
        assert_eq!(
            dechunk(b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n", 100).0,
            b"abcde"
        );
        assert_eq!(dechunk(b"5;ext=1\r\nab", 100).0, b"ab");
        assert_eq!(dechunk(b"zz\r\nabc", 100).0, b"");
        assert!(dechunk(b"a\r\n0123456789\r\n0\r\n", 4).1);
    }
}
