// rules/gdpr/data-subject-rights.yar — GDPR data-subject rights (Arts 15-22)
// Source: https://eur-lex.europa.eu/eli/reg/2016/679/oj

rule gdpr_art17_no_erasure_endpoint
{
    meta:
        framework = "GDPR"
        control   = "Art-17"
        severity  = "HIGH"
    strings:
        $a = /no.*erasure.*endpoint/i
        $b = /erasure.*not.*implemented/i
    condition:
        any of them
}

rule gdpr_art20_no_export_endpoint
{
    meta:
        framework = "GDPR"
        control   = "Art-20"
        severity  = "MEDIUM"
    strings:
        $a = /no.*data.*export.*endpoint/i
        $b = /portability.*not.*implemented/i
    condition:
        any of them
}

rule gdpr_art33_breach_reporting
{
    meta:
        framework = "GDPR"
        control   = "Art-33"
        severity  = "HIGH"
    strings:
        $a = /breach.*not.*reported.*within.*72h/i
        $b = /no.*breach.*notification.*process/i
    condition:
        any of them
}
