//! Directory-of-saved-responses adapter.
//!
//! Walks a directory (no symlinks followed, `.git`/`node_modules` skipped) and turns every saved
//! HTML page — plus common text assets (`.js`, `.css`, `.json`, `.map`, `.xml`, `.txt`) — into a
//! record. A saved file carries no HTTP metadata, so records have `headers_captured = false`,
//! status `200`, a media type guessed from the extension, and a URL built from `--base-url` and
//! the file's path relative to the scanned directory (`file:///<relative path>` without one).
//! Rules that need a page's scheme (mixed content, forms over HTTP) therefore need `--base-url`.

use super::{AdapterStats, Limits};
use crate::web::record::{bounded_text, WebRecord};
use anyhow::{Context, Result};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

const SKIP_DIRS: &[&str] = &[".git", "node_modules", ".harness", ".cargo", "target"];

fn media_type_for(path: &Path) -> Option<&'static str> {
    match path
        .extension()
        .and_then(|e| e.to_str())?
        .to_ascii_lowercase()
        .as_str()
    {
        "html" | "htm" => Some("text/html"),
        "xhtml" => Some("application/xhtml+xml"),
        "js" | "mjs" => Some("application/javascript"),
        "css" => Some("text/css"),
        "json" | "map" => Some("application/json"),
        "xml" => Some("application/xml"),
        "txt" => Some("text/plain"),
        _ => None,
    }
}

/// Read a directory (or a single saved file) of responses.
pub fn read(
    root: &Path,
    limits: &Limits,
    base_url: Option<&str>,
    sink: &mut dyn FnMut(WebRecord),
) -> Result<AdapterStats> {
    let mut files = Vec::new();
    collect(root, &mut files)?;
    files.sort();
    let mut stats = AdapterStats::default();
    for f in files {
        let Some(mt) = media_type_for(&f) else {
            continue;
        };
        let rel = f
            .strip_prefix(root)
            .ok()
            .filter(|r| !r.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(f.file_name().unwrap_or_default()));
        let rel_str = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        let file = match fs::File::open(&f) {
            Ok(file) => file,
            Err(e) => {
                stats.skipped += 1;
                stats.warn(format!("{}: unreadable: {e}", f.display()));
                continue;
            }
        };
        let total = file.metadata().map(|m| m.len()).unwrap_or(0);
        let mut bytes = Vec::new();
        if let Err(e) = file
            .take(limits.max_body_bytes as u64 + 1)
            .read_to_end(&mut bytes)
        {
            stats.skipped += 1;
            stats.warn(format!("{}: unreadable: {e}", f.display()));
            continue;
        }
        let (body, truncated) = bounded_text(&bytes, limits.max_body_bytes);
        let url = match base_url {
            Some(b) => format!("{}/{}", b.trim_end_matches('/'), rel_str),
            None => format!("file:///{rel_str}"),
        };
        let mut rec = WebRecord::new(url, format!("html:{rel_str}"));
        rec.file = f.display().to_string();
        rec.status = 200;
        rec.content_type = mt.to_string();
        rec.body = body;
        rec.body_len = total;
        rec.body_truncated = truncated;
        rec.headers_captured = false;
        if truncated {
            stats.truncated += 1;
        }
        stats.records += 1;
        sink(rec);
    }
    Ok(stats)
}

fn collect(root: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    if root.is_file() {
        out.push(root.to_path_buf());
        return Ok(());
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries =
            fs::read_dir(&dir).with_context(|| format!("reading directory {}", dir.display()))?;
        for entry in entries {
            let entry = entry?;
            let ft = entry.file_type()?;
            if ft.is_symlink() {
                continue;
            }
            let p = entry.path();
            if ft.is_dir() {
                let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if !SKIP_DIRS.contains(&name) {
                    stack.push(p);
                }
            } else if ft.is_file() {
                out.push(p);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(name: &str) -> PathBuf {
        let mut d = std::env::temp_dir();
        d.push(format!("sangsec-htmldir-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn reads_html_and_assets_sorted_with_base_url() {
        let d = tmpdir("ok");
        fs::create_dir_all(d.join("sub")).unwrap();
        fs::write(d.join("b.html"), "<p>b</p>").unwrap();
        fs::write(d.join("sub/a.js"), "var a=1;").unwrap();
        fs::write(d.join("img.png"), [0u8, 1, 2]).unwrap();
        fs::create_dir_all(d.join("node_modules")).unwrap();
        fs::write(d.join("node_modules/x.js"), "x").unwrap();
        let mut recs = Vec::new();
        let stats = read(
            &d,
            &Limits::default(),
            Some("https://site.test/"),
            &mut |r| recs.push(r),
        )
        .unwrap();
        fs::remove_dir_all(&d).ok();
        assert_eq!(stats.records, 2);
        assert_eq!(recs[0].url, "https://site.test/b.html");
        assert_eq!(recs[1].url, "https://site.test/sub/a.js");
        assert!(recs[1].is_script());
        assert!(!recs[0].headers_captured);
        assert_eq!(recs[0].source, "html:b.html");
    }

    #[test]
    fn without_base_url_uses_file_scheme() {
        let d = tmpdir("nobase");
        fs::write(d.join("p.html"), "x").unwrap();
        let mut recs = Vec::new();
        read(&d, &Limits::default(), None, &mut |r| recs.push(r)).unwrap();
        fs::remove_dir_all(&d).ok();
        assert_eq!(recs[0].url, "file:///p.html");
    }

    #[test]
    fn symlinks_are_not_followed_and_limit_applies() {
        let d = tmpdir("sym");
        fs::write(d.join("big.html"), vec![b'a'; 5000]).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&d, d.join("loop")).unwrap();
        let mut recs = Vec::new();
        let limits = Limits {
            max_body_bytes: 100,
            ..Limits::default()
        };
        let stats = read(&d, &limits, None, &mut |r| recs.push(r)).unwrap();
        fs::remove_dir_all(&d).ok();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].body.len(), 100);
        assert_eq!(stats.truncated, 1);
    }
}
