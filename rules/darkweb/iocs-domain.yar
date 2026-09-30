// iocs-domain.yar — sangsec rule pack for domain / URL IOCs.

rule domain_high_risk_tld
{
    meta:
        author      = "sangsec"
        severity = "sev-low"
        category = "cti-domain-ioc"
    strings:
        $a = /\b[a-z0-9\-]+\.(top|xyz|tk|ml|ga|cf|gq|click|download|work|support)\b/ ascii nocase
    condition:
        any of them
}

rule domain_punycode_idn
{
    meta:
        author      = "sangsec"
        severity = "sev-medium"
        category = "cti-domain-ioc"
    strings:
        $a = /\bxn--[a-z0-9\-]+\b/ ascii nocase
    condition:
        any of them
}

rule url_with_ip
{
    meta:
        author      = "sangsec"
        severity = "sev-medium"
        category = "cti-url-ioc"
    strings:
        $a = /https?:\/\/[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}/ ascii nocase
    condition:
        any of them
}

rule url_nonstandard_scheme
{
    meta:
        author      = "sangsec"
        severity = "sev-medium"
        category = "cti-url-ioc"
    strings:
        $a = /\b(file|ftp|magnet|tg|whatsapp|javascript|data|chrome):\/\// ascii nocase
    condition:
        any of them
}