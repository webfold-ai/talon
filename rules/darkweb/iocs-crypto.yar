// iocs-crypto.yar — sangsec rule pack for crypto wallet IOCs.
//
// Compatible with `sangsec::lift_yara` (SecRule form) AND stock YARA.
// All patterns are byte-for-byte transliterations of the regexes maintained
// in pii-svc's crypto detector; keep them in lockstep.
//
// Rule naming convention: `crypto_<chain>_<shape>`.
// Each rule has:
//   - one or more `$` patterns
//   - condition `any of them`
//
// sangsec::lift_yara will turn each quoted-string pattern into a SecRule
// pattern; stock YARA will compile and run the rule as written.

rule crypto_btc_bech32_address
{
    meta:
        author      = "sangsec"
        description = "Bitcoin bech32 address (bc1…) — possible BTC wallet"
        severity    = "high"
        category    = "crypto-wallet"
    strings:
        $a = /bc1[0-9a-z]{25,42}/ ascii nocase
    condition:
        any of them
}

rule crypto_xmr_monero_address
{
    meta:
        author      = "sangsec"
        description = "Monero address (4…) — possible XMR wallet"
        severity    = "high"
        category    = "crypto-wallet"
    strings:
        $a = /4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}/ ascii
    condition:
        any of them
}

rule crypto_eth_address
{
    meta:
        author      = "sangsec"
        description = "Ethereum address (0x + 40 hex)"
        severity    = "high"
        category    = "crypto-wallet"
    strings:
        $a = /0x[0-9a-fA-F]{40}\b/ ascii
    condition:
        any of them
}

rule crypto_ltc_address
{
    meta:
        author      = "sangsec"
        description = "Litecoin address (L/M + 33 chars or ltc1 + bech32)"
        severity    = "medium"
        category    = "crypto-wallet"
    strings:
        $a = /\b[LM][0-9a-zA-Z]{33}\b/ ascii
        $b = /\bltc1[0-9a-z]{25,42}\b/ ascii nocase
    condition:
        any of them
}

rule crypto_bch_cashaddr
{
    meta:
        author      = "sangsec"
        description = "Bitcoin Cash cashaddr (q/p + 42 chars)"
        severity    = "medium"
        category    = "crypto-wallet"
    strings:
        $a = /\b[qp][0-9a-z]{41}\b/ ascii
    condition:
        any of them
}