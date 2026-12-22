// iocs-email.yar — talon rule pack for email-adjacent IOCs.

rule email_disposable_provider
{
    meta:
        author      = "talon"
        severity = "sev-medium"
        category = "cti-email-ioc"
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
        author      = "talon"
        severity = "sev-high"
        category = "cti-email-ioc"
    strings:
        // Split spellings rather than `(password|pass)`: the engine (apeiron tregex at the
        // pinned tag) rejects a quantified group, so the old `(password|pass)\s*` never
        // compiled and the rule could not fire. AnyOf over the expanded spellings has exactly
        // the same match set.
        $a = /password\s*[:=]\s*\S+/ ascii nocase
        $b = /pass\s*[:=]\s*\S+/ ascii nocase
        $c = /login\s*[:=]\s*\S+/ ascii nocase
        $d = /username\s*[:=]\s*\S+/ ascii nocase
        $e = /user\s*[:=]\s*\S+/ ascii nocase
        $f = /\bpwd\s*[:=]\s*\S+/ ascii nocase
        $g = /\bpasswd\s*[:=]\s*\S+/ ascii nocase
        $h = /\bpw\s*[:=]\s*\S+/ ascii nocase
    condition:
        any of them
}

rule email_plus_url
{
    meta:
        author      = "talon"
        severity = "sev-medium"
        category = "cti-email-ioc"
    strings:
        $a = /[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}.{0,200}https?:\/\// ascii nocase
    condition:
        any of them
}