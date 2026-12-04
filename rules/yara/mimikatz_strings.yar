rule HackTool_Mimikatz_Strings
{
    meta:
        description = "Strings características do Mimikatz"
        severity = "critical"
        reference = "MITRE ATT&CK T1003.001"
    strings:
        $s1 = "sekurlsa::logonpasswords" ascii wide nocase
        $s2 = "gentilkiwi" ascii wide
        $s3 = "mimikatz" ascii wide nocase
        $s4 = "kerberos::golden" ascii wide nocase
    condition:
        2 of them
}
