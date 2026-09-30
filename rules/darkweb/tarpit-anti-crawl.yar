// tarpit-anti-crawl.yar — sangsec rule pack for adversarial surface signals:
// tar-pits, honeypots, and known anti-crawler fingerprints.
//
// If any of these fire, the Webfold worker should:
//   1) classify the target as adversarial (fleet-health::onion::OnionChurnProbe)
//   2) drop crawl rate for the target
//   3) write a finding with category `adversarial-surface`
//   4) NOT escalate to a new Tor circuit on retry (the host is hostile)

rule tarpit_infinite_response_marker
{
    meta:
        author      = "sangsec"
        description = "Tar-pit anti-crawler signature: a body that loops many short links with no terminating markup"
        severity    = "high"
        category    = "adversarial-surface"
    strings:
        // 200+ short anchor tags in a row, separated by whitespace
        $a = /(<a [^>]{1,80}href=[\"'][^\"']{1,80}[\"']>(\s*[\.\w]{1,3}\s*){200,}<\/a>)/
    condition:
        any of them
}

rule honeypot_link_density
{
    meta:
        author      = "sangsec"
        description = "Page contains a high density of off-domain links (honeypot marker)"
        severity    = "high"
        category    = "adversarial-surface"
    strings:
        $a = /<a [^>]+href=\"https?:\/\/[^\"]+\"/ ascii
    condition:
        #a > 100 and filesize < 200KB
}

rule crawler_fingerprint_ack
{
    meta:
        author      = "sangsec"
        description = "Body acknowledges a known crawler user-agent (probe / tar-pit trigger)"
        severity    = "high"
        category    = "adversarial-surface"
    strings:
        $a = "we see you, bot" ascii nocase
        $b = "headless browser detected" ascii nocase
        $c = "captcha is required to proceed" ascii nocase
    condition:
        any of them
}

rule hidden_canary_link
{
    meta:
        author      = "sangsec"
        description = "Hidden canary link in body (operator trap for unauthorized crawlers)"
        severity    = "medium"
        category    = "adversarial-surface"
    strings:
        $a = /display\s*:\s*none[^{}]*<a [^>]+>/mi
        $b = /visibility\s*:\s*hidden[^{}]*<a [^>]+>/mi
    condition:
        any of them
}