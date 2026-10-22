// rules/scuba/m365-audit-log.yar — CISA SCuBA M365 audit-log controls
// Compatible with sangsec::lift_yara (SecRule form) and stock YARA.
// Source: https://github.com/cisagov/ScuBA

rule scuba_m365_audit_log_disabled
{
    meta:
        framework = "CISA SCuBA"
        control   = "SCUBA-M365-AM-1"
        severity  = "HIGH"
    strings:
        $a = /audit.*log.*search.*disabled/i
        $b = /auditlogsearch.*disabled/i
    condition:
        any of them
}

rule scuba_m365_audit_log_retention_short
{
    meta:
        framework = "CISA SCuBA"
        control   = "SCUBA-M365-AM-2"
        severity  = "MEDIUM"
    strings:
        $a = /audit.*retention.*<.*90/i
        $b = /audit.*log.*retention.*short/i
    condition:
        any of them
}
