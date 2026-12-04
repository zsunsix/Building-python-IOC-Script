rule Webshell_PHP_Eval_Input
{
    meta:
        description = "Webshell PHP genérica: eval/assert sobre entrada do usuário"
        severity = "high"
        reference = "MITRE ATT&CK T1505.003"
    strings:
        $php = "<?php" nocase
        $exec1 = /(eval|assert|system|passthru|shell_exec)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)/ nocase
        $exec2 = /(eval|assert)\s*\(\s*base64_decode\s*\(\s*\$_(GET|POST|REQUEST)/ nocase
    condition:
        $php and any of ($exec*)
}
