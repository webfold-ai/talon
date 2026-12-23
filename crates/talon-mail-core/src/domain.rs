//! Domain-name helpers: the organizational domain (RFC 7489 Section 6.6.3
//! needs it for the DMARC fallback), parent/child tests and the ASCII form.
//!
//! The public-suffix knowledge here is a small, explicit table of the
//! two-label suffixes Talon Mail's own domains can meet; a full public suffix
//! list is a data dependency the design does not carry in this slice. A
//! domain under a suffix not in the table falls back to its last two labels,
//! which is the right answer for every ordinary `example.com`-shaped name.

use idna::domain_to_ascii;

/// Two-label public suffixes (a subset of the Public Suffix List).
const TWO_LABEL_SUFFIXES: &[&str] = &[
    "ac.uk", "co.uk", "gov.uk", "ltd.uk", "me.uk", "net.uk", "nhs.uk", "org.uk", "plc.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au", "co.nz", "net.nz",
    "org.nz", "govt.nz", "ac.nz", "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp", "com.br", "net.br",
    "org.br", "gov.br", "co.za", "org.za", "net.za", "gov.za", "com.cn", "net.cn", "org.cn",
    "gov.cn", "com.mx", "org.mx", "com.tr", "net.tr", "org.tr", "co.in", "net.in", "org.in",
    "gen.in", "firm.in", "co.id", "or.id", "web.id", "com.sg", "com.hk", "com.tw", "co.kr",
    "or.kr", "com.ar", "com.co", "com.pe", "com.ve", "co.ke", "co.il", "com.my", "com.ph",
    "com.pk", "com.sa", "com.ua", "com.vn", "co.uz",
];

/// Normalise to lowercase ASCII without a trailing dot, using IDNA when the
/// name is not ASCII. Returns the input lowercased when IDNA conversion
/// fails, so a broken name is still checkable.
pub fn ascii_name(domain: &str) -> String {
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_ascii() {
        return domain;
    }
    match domain_to_ascii(&domain) {
        Ok(ascii) => ascii,
        Err(_) => domain,
    }
}

/// The labels of a name, ASCII form, without the trailing empty label.
pub fn labels(domain: &str) -> Vec<String> {
    ascii_name(domain)
        .split('.')
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

/// The organizational domain: the registrable domain (one label below the
/// public suffix). `a.b.example.co.uk` -> `example.co.uk`.
pub fn organizational_domain(domain: &str) -> String {
    let labels = labels(domain);
    if labels.len() <= 2 {
        return labels.join(".");
    }
    let last_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    if TWO_LABEL_SUFFIXES.contains(&last_two.as_str()) {
        if labels.len() >= 3 {
            return format!("{}.{}", labels[labels.len() - 3], last_two);
        }
        return last_two;
    }
    last_two
}

/// Alias for [`organizational_domain`]: the registrable domain.
pub fn registrable_domain(domain: &str) -> String {
    organizational_domain(domain)
}

/// The parent name, one label up, or `None` at a single label.
pub fn parent_domain(domain: &str) -> Option<String> {
    let labels = labels(domain);
    if labels.len() <= 1 {
        return None;
    }
    Some(labels[1..].join("."))
}

/// True when `child` is `parent` or a name below it.
pub fn is_subdomain_of(child: &str, parent: &str) -> bool {
    let child = ascii_name(child);
    let parent = ascii_name(parent);
    child == parent || child.ends_with(&format!(".{parent}"))
}

/// The host part of a URI-ish string (`mailto:` addresses keep their domain).
pub fn host_of(value: &str) -> Option<String> {
    let value = value.trim();
    if let Some(rest) = value.strip_prefix("mailto:") {
        let address = rest.split(['?', ',']).next().unwrap_or(rest);
        return address
            .rsplit_once('@')
            .map(|(_, domain)| ascii_name(domain));
    }
    let without_scheme = match value.split_once("://") {
        Some((_, rest)) => rest,
        None => value,
    };
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(without_scheme);
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = host.split(':').next().unwrap_or(host);
    if host.is_empty() {
        None
    } else {
        // Unicode is preserved so confusable analysis can run on it; DNS
        // callers normalise with [`ascii_name`].
        Some(host.trim_end_matches('.').to_lowercase())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn organizational_domains() {
        assert_eq!(organizational_domain("example.com"), "example.com");
        assert_eq!(organizational_domain("mail.example.com"), "example.com");
        assert_eq!(organizational_domain("a.b.example.co.uk"), "example.co.uk");
        assert_eq!(organizational_domain("example.co.uk"), "example.co.uk");
        assert_eq!(organizational_domain("deep.sub.example.org"), "example.org");
    }

    #[test]
    fn parents_and_children() {
        assert_eq!(
            parent_domain("_dmarc.example.com"),
            Some("example.com".into())
        );
        assert_eq!(parent_domain("ai"), None);
        assert!(is_subdomain_of("_dmarc.example.com", "example.com"));
        assert!(!is_subdomain_of("example.com.evil.example", "example.com"));
    }

    #[test]
    fn uri_hosts() {
        assert_eq!(
            host_of("mailto:dmarc@example.com"),
            Some("example.com".into())
        );
        assert_eq!(
            host_of("https://mta-sts.example.com/.well-known/mta-sts.txt"),
            Some("mta-sts.example.com".into())
        );
        assert_eq!(
            host_of("https://user:pw@example.com:8443/x"),
            Some("example.com".into())
        );
    }

    #[test]
    fn idn_to_ascii() {
        let ascii = ascii_name("exаmple.org");
        assert!(ascii.starts_with("xn--"), "{ascii}");
        assert!(ascii.ends_with(".org"), "{ascii}");
    }
}
