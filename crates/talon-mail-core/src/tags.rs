//! The tag-list parser shared by DMARC, DKIM, MTA-STS, TLS-RPT, BIMI and the
//! DKIM key record: a semicolon-separated list of `name=value` pairs.
//!
//! The parser is deliberately permissive about whitespace and keeps every
//! pair in order, including duplicates and empty values: the checks decide
//! what a duplicate or an empty value means, the parser never hides one.

/// A parsed tag list.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TagList {
    tags: Vec<(String, String)>,
    raw: String,
}

impl TagList {
    /// Parse `raw`. A segment without `=` is kept with an empty name and the
    /// whole segment as value, so a check can report it as malformed.
    pub fn parse(raw: &str) -> Self {
        let tags = raw
            .split(';')
            .map(str::trim)
            .filter(|segment| !segment.is_empty())
            .map(|segment| match segment.split_once('=') {
                Some((name, value)) => (name.trim().to_ascii_lowercase(), value.trim().to_string()),
                None => (String::new(), segment.to_string()),
            })
            .collect();
        TagList {
            tags,
            raw: raw.to_string(),
        }
    }

    /// The original string.
    pub fn raw(&self) -> &str {
        &self.raw
    }

    /// The first value of `name`.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.tags
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// Every value of `name`, in order.
    pub fn all(&self, name: &str) -> Vec<&str> {
        self.tags
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
            .collect()
    }

    /// Every tag name, including duplicates.
    pub fn names(&self) -> Vec<&str> {
        self.tags.iter().map(|(n, _)| n.as_str()).collect()
    }

    /// The `v=` tag, if any.
    pub fn version(&self) -> Option<&str> {
        self.get("v")
    }

    /// The pairs in order.
    pub fn entries(&self) -> &[(String, String)] {
        &self.tags
    }

    /// True when a tag appears more than once.
    pub fn duplicates(&self) -> Vec<&str> {
        let mut seen = Vec::new();
        let mut dup = Vec::new();
        for (name, _) in &self.tags {
            if seen.contains(&name.as_str()) {
                if !dup.contains(&name.as_str()) {
                    dup.push(name.as_str());
                }
            } else {
                seen.push(name.as_str());
            }
        }
        dup
    }

    /// True when any segment had no `=`.
    pub fn has_malformed_segment(&self) -> bool {
        self.tags.iter().any(|(name, _)| name.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_dmarc_record() {
        let tags = TagList::parse(
            "v=DMARC1; p=reject; rua=mailto:a@example.com,mailto:b@example.com; pct=50",
        );
        assert_eq!(tags.version(), Some("DMARC1"));
        assert_eq!(tags.get("p"), Some("reject"));
        assert_eq!(tags.get("pct"), Some("50"));
        assert!(tags.get("adkim").is_none());
    }

    #[test]
    fn keeps_duplicates_and_order() {
        let tags = TagList::parse("v=DMARC1;p=none;p=reject;");
        assert_eq!(tags.all("p"), vec!["none", "reject"]);
        assert_eq!(tags.duplicates(), vec!["p"]);
        assert_eq!(tags.names(), vec!["v", "p", "p"]);
    }

    #[test]
    fn values_may_contain_equals() {
        let tags = TagList::parse("v=BIMI1; l=https://x.example/logo.svg?a=b");
        assert_eq!(tags.get("l"), Some("https://x.example/logo.svg?a=b"));
    }

    #[test]
    fn malformed_segment_is_kept() {
        let tags = TagList::parse("v=STSv1; garbage; id=1");
        assert!(tags.has_malformed_segment());
        assert_eq!(tags.get("id"), Some("1"));
    }
}
