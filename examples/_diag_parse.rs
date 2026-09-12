//! Diagnostic — verify hashtrinity JSON parser output vs Python json.loads.
//! Run: cargo run --release --example _diag_parse -p sangsec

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
    for (i, line) in text.lines().enumerate() {
        if i > 3 {
            break;
        }
        let term = parse_surface(Surface::Json, line).unwrap();
        let fields = match &term {
            SyntaxTerm::Bu(f) => f,
            _ => {
                eprintln!("  not Bu");
                continue;
            }
        };
        let slug = str_field_val(fields, "skill_slug").unwrap_or_default();
        let md = str_field_val(fields, "skill_md_content").unwrap_or_default();
        let verdict = str_field_val(fields, "clawscan_verdict").unwrap_or_default();

        let byte_len = md.len();
        let char_len = md.chars().count();
        let non_ascii = md.chars().filter(|&c| c as u32 > 127).count();
        let literal_backslash_u = md.matches("\\u").count();
        let has_actual_unicode = non_ascii > 0;

        println!("[{}] slug={}, verdict={}", i, slug, verdict);
        println!(
            "  md: bytes={}, chars={}, non_ascii_chars={}, literal_backslash_u={}",
            byte_len, char_len, non_ascii, literal_backslash_u
        );
        if md.len() > 0 {
            let preview: String = md.chars().take(80).collect();
            println!("  preview: {}...", preview);
        }
        println!();
    }
}
