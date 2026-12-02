rule PMA_Feature_Lab03_01 : course report_candidate
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Report-derived candidate; unvalidated"
    strings:
        $s1 = "CONNECT %s:%i HTTP/1.0" ascii wide nocase
        $s2 = "VideoDriver" ascii wide nocase
        $s3 = "vmx32to64.exe" ascii wide nocase
        $s4 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and
        (all of them)
}

rule PMA_Feature_Lab03_02 : course report_candidate
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Report-derived candidate; unvalidated"
    strings:
        $s1 = "Install" ascii wide nocase
        $s2 = "ServiceMain" ascii wide nocase
        $s3 = "UninstallService" ascii wide nocase
        $s4 = "installA" ascii wide nocase
        $s5 = "uninstallA" ascii wide nocase
        $s6 = "IPRIP" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and
        (all of them)
}

rule PMA_Feature_Lab07_01 : course report_candidate
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Report-derived candidate; unvalidated"
    strings:
        $s1 = "Malservice" ascii wide nocase
        $s2 = "HGL345" ascii wide nocase
        $s3 = "CreateServiceA" ascii wide nocase
        $s4 = "InternetOpenUrlA" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and
        (all of them)
}

rule PMA_Feature_Lab07_02 : course report_candidate
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Report-derived candidate; unvalidated"
    strings:
        $s1 = "http://www.malwareanalysisbook.com/ad.html" ascii wide nocase
        $s2 = "CoCreateInstance" ascii wide nocase
        $s3 = "SysAllocString" ascii wide nocase
        $s4 = "OleInitialize" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and
        (all of them)
}

rule PMA_Feature_Lab07_03_EXE : course report_candidate
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Report-derived candidate; unvalidated"
    strings:
        $s1 = "WARNING_THIS_WILL_DESTROY_YOUR_MACHINE" ascii wide nocase
        $s2 = "kerne132.dll" ascii wide nocase
        $s3 = "CreateFileMappingA" ascii wide nocase
        $s4 = "MapViewOfFile" ascii wide nocase
        $s5 = "CopyFileA" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and
        (all of them)
}

rule PMA_Feature_Lab07_03_DLL : course report_candidate
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Report-derived candidate; unvalidated"
    strings:
        $s1 = "SADFHUHF" ascii wide nocase
        $s2 = "127.26.152.13" ascii wide nocase
        $s3 = "CreateProcessA" ascii wide nocase
        $s4 = "CreateMutexA" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and
        (all of them)
}

rule Course_Feature_Extra1 : course report_candidate
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Report-derived candidate; unvalidated"
    strings:
        $s1 = "b.wnry" ascii wide nocase
        $s2 = "c.wnry" ascii wide nocase
        $s3 = "r.wnry" ascii wide nocase
        $s4 = "tasksche.exe" ascii wide nocase
        $s5 = "taskdl.exe" ascii wide nocase
        $s6 = "taskse.exe" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and
        (all of ($s1,$s2,$s3) and 2 of ($s4,$s5,$s6))
}

rule Course_Feature_Extra3 : course report_candidate
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Report-derived candidate; unvalidated"
    strings:
        $s1 = "C:\\bug32\\runner.vbs" ascii wide nocase
        $s2 = "DisableTaskMgr" ascii wide nocase
        $s3 = "DisableRegistryTools" ascii wide nocase
        $s4 = "Please enter the password." ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and
        (all of them)
}

rule Course_Feature_Extra4 : course report_candidate
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Report-derived candidate; unvalidated"
    strings:
        $s1 = "C:\\Windows\\System32\\Syste2.exe" ascii wide nocase
        $s2 = "CurrentVersion\\Run\\Syste2.exe" ascii wide nocase
        $s3 = "taskkill /f /im explorer.exe" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and
        (all of them)
}

rule Course_Feature_Extra5 : course report_candidate
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Report-derived candidate; unvalidated"
    strings:
        $s1 = "C:\\Program Files\\mrsmajor\\Launcher.vbs" ascii wide nocase
        $s2 = "creepysound.mp3" ascii wide nocase
        $s3 = "DreS_X.bat" ascii wide nocase
        $s4 = "DisableTaskMgr" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and
        (all of them)
}
