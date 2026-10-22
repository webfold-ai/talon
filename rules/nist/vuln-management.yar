// rules/nist/vuln-management.yar — NIST 800-53 RA-5 + SI-2 + SI-3 + SI-4
// Source: https://csrc.nist.gov/projects/risk-management/sp800-53-controls/release-search

rule nist_ra5_vuln_scan_disabled
{
    meta:
        framework = "NIST 800-53"
        control   = "RA-5"
        severity  = "HIGH"
    strings:
        $a = /vuln.*scan.*disabled/i
        $b = /vulnerability.*scan.*not.*run/i
    condition:
        any of them
}

rule nist_si2_flaw_remediation_overdue
{
    meta:
        framework = "NIST 800-53"
        control   = "SI-2"
        severity  = "HIGH"
    strings:
        $a = /cve.*patch.*overdue/i
        $b = /critical.*cve.*unpatched/i
    condition:
        any of them
}
