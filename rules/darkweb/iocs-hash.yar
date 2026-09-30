// iocs-hash.yar — sangsec rule pack for hash IOCs.
// Each rule's pattern is a structural check: any 32/40/64 hex string of
// the right shape is flagged. Operators cross-check against their own
// intel feeds before elevating to confirmed IOC.

rule hash_md5
{
    meta:
        author      = "sangsec"
        description = "MD5 hash (32 hex chars)"
        severity    = "low"
        category    = "hash"
    strings:
        $a = /\b[0-9a-fA-F]{32}\b/ ascii
    condition:
        any of them
}

rule hash_sha1
{
    meta:
        author      = "sangsec"
        description = "SHA-1 hash (40 hex chars)"
        severity    = "low"
        category    = "hash"
    strings:
        $a = /\b[0-9a-fA-F]{40}\b/ ascii
    condition:
        any of them
}

rule hash_sha256
{
    meta:
        author      = "sangsec"
        description = "SHA-256 hash (64 hex chars)"
        severity    = "low"
        category    = "hash"
    strings:
        $a = /\b[0-9a-fA-F]{64}\b/ ascii
    condition:
        any of them
}

rule hash_sha512
{
    meta:
        author      = "sangsec"
        description = "SHA-512 hash (128 hex chars)"
        severity    = "low"
        category    = "hash"
    strings:
        $a = /\b[0-9a-fA-F]{128}\b/ ascii
    condition:
        any of them
}