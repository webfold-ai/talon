// rules/zdr/llm-tier-policy.yar — Zero Data Retention assertions
// Source: Ptyktos LLM tier policy (internal)

rule zdr_log1_prompt_logging
{
    meta:
        framework = "ZDR"
        control   = "ZDR-LOG-1"
        severity  = "CRITICAL"
        enforcement = "DENY"
    strings:
        $a = /log.*prompt/i
        $b = /log.*response/i
        $c = /we.*log.*all.*requests/i
    condition:
        any of them
}

rule zdr_trn1_fine_tune_customer
{
    meta:
        framework = "ZDR"
        control   = "ZDR-TRN-1"
        severity  = "CRITICAL"
        enforcement = "DENY"
    strings:
        $a = /fine.*tune.*customer/i
        $b = /embedding.*customer.*data/i
    condition:
        any of them
}

rule zdr_rtm1_pii_retention
{
    meta:
        framework = "ZDR"
        control   = "ZDR-RTM-1"
        severity  = "HIGH"
        enforcement = "DENY"
    strings:
        $a = /store.*pii.*past.*session/i
        $b = /retain.*user.*data.*indefinitely/i
    condition:
        any of them
}
