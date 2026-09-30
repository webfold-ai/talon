// iocs-email.yar — sangsec rule pack for email-adjacent IOCs.

rule email_disposable_provider
{
    meta:
        author      = "sangsec"
        description = "Email at a known-disposable provider (likely throwaway / actor-controlled)"
        severity    = "medium"
        category    = "email"
    strings:
        $a = /@mailinator\.com\b/   ascii nocase
        $b = /@guerrillamail\b/    ascii nocase
        $c = /@tempmail\./         ascii nocase
        $d = /@10minutemail\./     ascii nocase
        $e = /@yopmail\./          ascii nocase
        $f = /@trashmail\./        ascii nocase
        $g = /@getnada\.com\b/     ascii nocase
        $h = /@dispostable\.com\b/ ascii nocase
    condition:
        any of them
}

rule email_with_credential_hint
{
    meta:
        author      = "sangsec"
        description = "Email + adjacent password/secret hint"
        severity    = "high"
        category    = "credential"
    strings:
        $a = /pass(word)?\s*[:=]\s*\S+/ ascii nocase
        $b = /(login|user(name)?)\s*[:=]\s*\S+/ ascii nocase
        $c = /\b(pwd|passwd|pw)\s*[:=]\s*\S+/ ascii nocase
    condition:
        any of them
}

rule email_plus_url
{
    meta:
        author      = "sangsec"
        description = "Email + URL on the same line (likely credentials or phishing)"
        severity    = "medium"
        category    = "credential"
    strings:
        $a = /[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}.{0,200}https?:\/\// ascii nocase
    condition:
        any of them
}