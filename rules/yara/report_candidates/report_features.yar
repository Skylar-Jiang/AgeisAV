rule Course_Feature_Extra1 : course report_candidate
{
    meta:
        author = "AegisAV course integration"
        version = "1.1.0"
        description = "Report-derived candidate; bounded PE + token controls; original bytes pending"
    strings:
        $s1 = "b.wnry" ascii wide nocase fullword
        $s2 = "c.wnry" ascii wide nocase fullword
        $s3 = "r.wnry" ascii wide nocase fullword
        $s4 = "tasksche.exe" ascii wide nocase fullword
        $s5 = "taskdl.exe" ascii wide nocase fullword
        $s6 = "taskse.exe" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and
        uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and
        uint32(0x3C) <= filesize - 24 and uint32(uint32(0x3C)) == 0x00004550 and
        (all of ($s1,$s2,$s3) and 2 of ($s4,$s5,$s6))
}

rule Course_Feature_Extra3 : course report_candidate
{
    meta:
        author = "AegisAV course integration"
        version = "1.1.0"
        description = "Report-derived candidate; bounded PE + token controls; original bytes pending"
    strings:
        $s1 = "C:\\bug32\\runner.vbs" ascii wide nocase fullword
        $s2 = "DisableTaskMgr" ascii wide nocase fullword
        $s3 = "DisableRegistryTools" ascii wide nocase fullword
        $s4 = "Please enter the password." ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and
        uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and
        uint32(0x3C) <= filesize - 24 and uint32(uint32(0x3C)) == 0x00004550 and
        (all of them)
}

rule Course_Feature_Extra4 : course report_candidate
{
    meta:
        author = "AegisAV course integration"
        version = "1.2.0"
        description = "Report-derived candidate; bounded PE + token controls; token boundary checked on course bytes"
    strings:
        $s1 = "C:\\Windows\\System32\\Syste2.exe" ascii wide nocase
        $s2 = "CurrentVersion\\Run\\Syste2.exe" ascii wide nocase fullword
        $s3 = "taskkill /f /im explorer.exe" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and
        uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and
        uint32(0x3C) <= filesize - 24 and uint32(uint32(0x3C)) == 0x00004550 and
        (all of them)
}

rule Course_Feature_Extra5 : course report_candidate
{
    meta:
        author = "AegisAV course integration"
        version = "1.1.0"
        description = "Report-derived candidate; bounded PE + token controls; original bytes pending"
    strings:
        $s1 = "C:\\Program Files\\mrsmajor\\Launcher.vbs" ascii wide nocase fullword
        $s2 = "creepysound.mp3" ascii wide nocase fullword
        $s3 = "DreS_X.bat" ascii wide nocase fullword
        $s4 = "DisableTaskMgr" ascii wide nocase fullword
    condition:
        filesize >= 0x40 and filesize <= 16MB and
        uint16(0) == 0x5A4D and uint32(0x3C) >= 0x40 and
        uint32(0x3C) <= filesize - 24 and uint32(uint32(0x3C)) == 0x00004550 and
        (all of them)
}
