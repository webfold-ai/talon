// iocs-onion.yar — sangsec rule pack for Tor onion address IOCs.
//
// Naming convention: `onion_v<version>_<shape>`.

rule onion_v3_address
{
    meta:
        author      = "sangsec"
        severity = "sev-medium"
        category = "cti-onion-ioc"
    strings:
        $a = /\b[0-9a-z2-7]{56}\.onion\b/ ascii nocase
    condition:
        any of them
}

rule onion_v2_address_legacy
{
    meta:
        author      = "sangsec"
        severity = "sev-low"
        category = "cti-onion-ioc"
    strings:
        $a = /\b[0-9a-z]{16}\.onion\b/ ascii nocase
    condition:
        any of them
}