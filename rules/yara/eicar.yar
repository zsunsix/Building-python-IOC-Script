rule EICAR_Test_File
{
    meta:
        description = "Arquivo de teste EICAR (inofensivo)"
        severity = "low"
    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
    condition:
        $eicar
}
