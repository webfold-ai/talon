// iocs-onion.yar — sangsec rule pack for Tor onion address IOCs.
//
// Naming convention: `onion_v<version>_<shape>`.

rule onion_v3_address
{
    meta:
        author      = "sangsec"
        description = "Tor v3 onion address (56 base32 chars + .onion)"
        severity    = "medium"
        category    = "onion-address"
    strings:
        $a = /\b[0-9a-z2-7]{56}\.onion\b/ ascii nocase
    condition:
        any of them
}

rule onion_v2_address_legacy
{
    meta:
        author      = "sangsec"
        description = "Tor v2 onion address (deprecated since 2021; flag for review, do not connect)"
        severity    = "low"
        category    = "onion-address"
    strings:
        $a = /\b[0-9a-z]{16}\.onion\b/ ascii nocase
    condition:
        any of them
}