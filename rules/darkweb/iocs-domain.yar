// iocs-domain.yar — sangsec rule pack for domain / URL IOCs.

rule domain_high_risk_tld
{
    meta:
        author      = "sangsec"
        description = "Domain under a high-abuse TLD (.top/.xyz/.tk/.ml/.ga/.cf/.gq/.click/.download)"
        severity    = "low"
        category    = "domain"
    strings:
        $a = /\b[a-z0-9\-]+\.(top|xyz|tk|ml|ga|cf|gq|click|download|work|support)\b/ ascii nocase
    condition:
        any of them
}

rule domain_punycode_idn
{
    meta:
        author      = "sangsec"
        description = "Punycode (xn--) domain — possible IDN homoglyph"
        severity    = "medium"
        category    = "domain"
    strings:
        $a = /\bxn--[a-z0-9\-]+\b/ ascii nocase
    condition:
        any of them
}

rule url_with_ip
{
    meta:
        author      = "sangsec"
        description = "URL with literal IPv4 host (rare for legit sites; common in phishing/leaks)"
        severity    = "medium"
        category    = "url"
    strings:
        $a = /https?:\/\/[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}/ ascii nocase
    condition:
        any of them
}

rule url_nonstandard_scheme
{
    meta:
        author      = "sangsec"
        description = "Non-HTTP scheme (file://, ftp://, javascript:, data:, magnet:, tg://)"
        severity    = "medium"
        category    = "url"
    strings:
        $a = /\b(file|ftp|magnet|tg|whatsapp|javascript|data|chrome):\/\// ascii nocase
    condition:
        any of them
}