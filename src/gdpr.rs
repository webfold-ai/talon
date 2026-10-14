//! GDPR (General Data Protection Regulation) — `lift_gdpr` + `GdprArticle`.
//!
//! ## What this is
//!
//! The 99 articles of the GDPR (Regulation (EU) 2016/679), each with a title and
//! a short summary. The full text is in EUR-Lex; this module reads a TSV/JSON
//! snapshot (one row per article).
//!
//! Reference: <https://eur-lex.europa.eu/eli/reg/2016/679/oj>
//!
//! ## What this is NOT
//!
//! This module does not implement the right-of-erasure flow, the DPIA
//! process, the data-portability export, or the consent-management
//! machinery. Those are separate Ptyktos products. sangsec is the
//! catalog + the reconciliation surface (a `sangsec-comply --framework gdpr
//! --report service-config.json` call confirms a service's stated behavior
//! against the articles it touches).

#![forbid(unsafe_code)]

use crate::{parse_controls, Control, SecRule};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GdprArticle {
    pub article: String, // "Art-17" or "Art-5(1)(e)"
    pub title: String,
    pub summary: String,
    pub chapter: u8, // GDPR has 11 chapters
}

pub fn lift_gdpr(src: &str) -> Vec<GdprArticle> {
    crate::tsv_rows(src)
        .into_iter()
        .filter_map(|row| match row.as_slice() {
            [article, title, summary, chapter, ..] => Some(GdprArticle {
                article: article.clone(),
                title: title.clone(),
                summary: summary.clone(),
                chapter: chapter.parse().unwrap_or(0),
            }),
            [article, title, summary] => Some(GdprArticle {
                article: article.clone(),
                title: title.clone(),
                summary: summary.clone(),
                chapter: 0,
            }),
            _ => None,
        })
        .collect()
}

pub fn lift_gdpr_file(path: impl AsRef<Path>) -> Vec<GdprArticle> {
    let Ok(s) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    lift_gdpr(&s)
}

pub fn gdpr_to_secrules(articles: &[GdprArticle]) -> Vec<SecRule> {
    articles
        .iter()
        .map(|a| SecRule {
            name: a.article.clone(),
            patterns: vec![a.article.clone()],
            cond: crate::Cond::AnyOf,
        })
        .collect()
}

pub fn parse_gdpr_controls_tsv(src: &str) -> Vec<Control> {
    parse_controls(src)
        .into_iter()
        .filter(|c| c.id.starts_with("Art-"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str =
        "Art-5\tPrinciples\tLawfulness fairness transparency\t5\nArt-17\tRight to erasure\tData subject can request deletion\t3\n";

    #[test]
    fn lift_gdpr_parses_basic() {
        let arts = lift_gdpr(FIXTURE);
        assert_eq!(arts.len(), 2);
        assert_eq!(arts[0].article, "Art-5");
        assert_eq!(arts[0].chapter, 5);
    }
}
