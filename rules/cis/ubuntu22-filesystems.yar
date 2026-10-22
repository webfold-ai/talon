// rules/cis/ubuntu22-filesystems.yar — CIS Ubuntu 22.04 L1 filesystem hardening
// Source: https://www.cisecurity.org/benchmark/ubuntu_linux

rule cis_ubuntu22_cramfs_installed
{
    meta:
        framework = "CIS Benchmarks"
        control   = "CIS-UBUNTU-22-01.02"
        severity  = "L1"
    strings:
        $a = /cramfs.*installed/i
        $b = /cramfs.*module.*loaded/i
    condition:
        any of them
}

rule cis_ubuntu22_aslr_disabled
{
    meta:
        framework = "CIS Benchmarks"
        control   = "CIS-UBUNTU-22-05.01"
        severity  = "L1"
    strings:
        $a = /kernel.randomize_va_space.*=.*0/
    condition:
        any of them
}
