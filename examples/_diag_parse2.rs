//! Diagnostic — check bundle content parsing too
use hashtrinity::codec::syntax::{parse_surface, Atom, Surface, SyntaxTerm};

fn str_field_val(fields: &[(String, SyntaxTerm)], key: &str) -> Option<String> {
    fields.iter().find(|(k, _)| k == key).and_then(|(_, v)| {
        if let SyntaxTerm::B(Atom::Str(s)) = v {
            Some(s.clone())
        } else {
            None
        }
    })
}

fn main() {
    let text = std::fs::read_to_string("/tmp/clawhub/data/test.jsonl").unwrap();
    let mut found = 0;
    for line in text.lines() {
        if found >= 2 {
            break;
        }
        let term = parse_surface(Surface::Json, line).unwrap();
        let fields = match &term {
            SyntaxTerm::Bu(f) => f,
            _ => continue,
        };

        // Check bundle content
        if let Some((_, SyntaxTerm::Fourth(items))) =
            fields.iter().find(|(k, _)| k == "skill_bundle_content")
        {
            for item in items {
                if let SyntaxTerm::Bu(bf) = item {
                    let path = bf
                        .iter()
                        .find(|(k, _)| k == "path")
                        .and_then(|(_, v)| {
                            if let SyntaxTerm::B(Atom::Str(s)) = v {
                                Some(s.clone())
                            } else {
                                None
                            }
                        })
                        .unwrap_or_default();
                    let content = bf
                        .iter()
                        .find(|(k, _)| k == "content")
                        .and_then(|(_, v)| {
                            if let SyntaxTerm::B(Atom::Str(s)) = v {
                                Some(s.clone())
                            } else {
                                None
                            }
                        })
                        .unwrap_or_default();

                    let non_ascii = content.chars().filter(|&c| c as u32 > 127).count();
                    let backslash = content.chars().filter(|&c| c == '\\').count();
                    println!(
                        "  bundle: path={}, bytes={}, non_ascii={}, backslash_count={}",
                        path,
                        content.len(),
                        non_ascii,
                        backslash
                    );
                    if content.len() > 0 {
                        let preview: String = content.chars().take(120).collect();
                        println!("  preview: {}...", preview);
                    }

                    found += 1;
                    if found >= 2 {
                        break;
                    }
                }
            }
        }
    }
}
