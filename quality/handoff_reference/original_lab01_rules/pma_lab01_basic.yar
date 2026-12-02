/*
  PMA Lab01 - basic rules
  Method: YARA strings + hexadecimal bytes + condition expressions.
  All rules target the five Chapter_1L samples in the supplied archive.
*/

rule PMA_Lab01_01_DLL : pma lab01 dll backdoor basic
{
    meta:
        description = "PMA Lab01-01.dll: command backdoor"
        sample = "Lab01-01.dll"
        author = "student"
        reference = "YARA string/condition method"
    strings:
        $cmd_exec = "exec" ascii fullword
        $cmd_sleep = "sleep" ascii fullword
        $cmd_hello = "hello" ascii fullword
        $c2_ip = "127.26.152.13" ascii fullword
        $marker = "SADFHUHF" ascii fullword
        $prologue = { 55 8B EC 53 8B 5D 08 56 8B 75 0C 57 }
    condition:
        uint16(0) == 0x5A4D and
        filesize == 160KB and
        4 of ($cmd_*, $c2_ip, $marker) and
        $prologue
}

rule PMA_Lab01_01_EXE : pma lab01 exe dropper basic
{
    meta:
        description = "PMA Lab01-01.exe: copies Lab01-01.dll as kerne132.dll"
        sample = "Lab01-01.exe"
        author = "student"
    strings:
        $fake_dll = "kerne132.dll" ascii fullword
        $fake_dll_path = "C:\\windows\\system32\\kerne132.dll" ascii
        $source_dll = "Lab01-01.dll" ascii fullword
        $warning = "WARNING_THIS_WILL_DESTROY_YOUR_MACHINE" ascii fullword
        $entry_prologue = { 55 8B EC 6A FF 68 70 20 40 00 68 60 19 40 00 }
    condition:
        uint16(0) == 0x5A4D and
        filesize == 16KB and
        all of ($fake_dll, $fake_dll_path, $source_dll, $warning) and
        $entry_prologue
}

rule PMA_Lab01_02_UPX : pma lab01 exe packed upx basic
{
    meta:
        description = "PMA Lab01-02.exe: UPX packed service/network sample"
        sample = "Lab01-02.exe"
        author = "student"
    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx2 = "UPX2" ascii
        $upx_magic = "UPX!" ascii
        $stub = { 60 BE 00 50 40 00 8D BE 00 C0 FF FF 57 EB 0B 90 }
    condition:
        uint16(0) == 0x5A4D and
        filesize == 3KB and
        all of ($upx*) and
        $stub at 0x810
}

rule PMA_Lab01_03_FSG : pma lab01 exe packed fsg basic
{
    meta:
        description = "PMA Lab01-03.exe: FSG-packed sample"
        sample = "Lab01-03.exe"
        author = "student"
    strings:
        $ole_a = "ole32.vd" ascii
        $ole_b = "}OLEAUTLA" ascii
        $loader_a = "LoadLibraryA" ascii
        $loader_b = "GetProcAddress" ascii
        $fsg_entry = { BB D0 01 40 00 BF 00 10 40 00 BE 00 40 40 00 53 E8 0A 00 00 00 }
    condition:
        uint16(0) == 0x5A4D and
        filesize == 4752 and
        all of ($ole_*, $loader_*) and
        $fsg_entry at 0xE00
}

rule PMA_Lab01_04 : pma lab01 exe downloader injector basic
{
    meta:
        description = "PMA Lab01-04.exe: embedded downloader/injector"
        sample = "Lab01-04.exe"
        author = "student"
    strings:
        $url = "http://www.practicalmalwareanalysis.com/updater.exe" ascii
        $service_binary = "\\system32\\wupdmgrd.exe" ascii
        $drop_name = "\\winup.exe" ascii
        $privilege = "SeDebugPrivilege" ascii fullword
        $resource_id = "#101" ascii
    condition:
        uint16(0) == 0x5A4D and
        filesize == 36KB and
        all of ($url, $service_binary, $drop_name, $privilege, $resource_id)
}

