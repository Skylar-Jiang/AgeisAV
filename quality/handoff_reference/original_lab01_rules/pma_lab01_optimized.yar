/*
  PMA Lab01 - optimized rules
  Performance design used from the course slides:
  1) a global, inexpensive PE/size gate; 2) private reusable gate;
  3) long, discriminative ASCII atoms; 4) exact size/offset checks;
  5) no regex, nocase, wide, or short common atoms.
*/

private global rule PMA_Lab01_Small_PE_Gate
{
    condition:
        filesize <= 512KB and
        uint16(0) == 0x5A4D and
        uint32(uint32(0x3C)) == 0x00004550 and
        uint16(uint32(0x3C) + 4) == 0x014C
}

private rule PMA_Lab01_Valid_PE32
{
    condition:
        uint16(0) == 0x5A4D and
        uint32(uint32(0x3C)) == 0x00004550 and
        uint16(uint32(0x3C) + 4) == 0x014C
}

rule PMA_Lab01_01_DLL : pma lab01 dll backdoor optimized
{
    meta:
        description = "PMA Lab01-01.dll, optimized"
        sample = "Lab01-01.dll"
        performance = "two long, distinctive ASCII atoms plus exact size"
    strings:
        $c2_ip = "127.26.152.13" ascii fullword
        $marker = "SADFHUHF" ascii fullword
    condition:
        PMA_Lab01_Valid_PE32 and
        filesize == 160KB and
        all of them
}

rule PMA_Lab01_01_EXE : pma lab01 exe dropper optimized
{
    meta:
        description = "PMA Lab01-01.exe, optimized"
        sample = "Lab01-01.exe"
        performance = "long warning atom, fake DLL atom, exact size"
    strings:
        $warning = "WARNING_THIS_WILL_DESTROY_YOUR_MACHINE" ascii fullword
        $fake_path = "C:\\windows\\system32\\kerne132.dll" ascii
    condition:
        PMA_Lab01_Valid_PE32 and
        filesize == 16KB and
        all of them
}

rule PMA_Lab01_02_UPX : pma lab01 exe packed upx optimized
{
    meta:
        description = "PMA Lab01-02.exe, optimized UPX stub signature"
        sample = "Lab01-02.exe"
        performance = "one selective ASCII atom and exact offset byte pattern"
    strings:
        $upx_magic = "UPX!" ascii
        $stub = { 60 BE 00 50 40 00 8D BE 00 C0 FF FF 57 EB 0B 90 }
    condition:
        PMA_Lab01_Valid_PE32 and
        filesize == 3KB and
        $upx_magic and
        $stub at 0x810
}

rule PMA_Lab01_03_FSG : pma lab01 exe packed fsg optimized
{
    meta:
        description = "PMA Lab01-03.exe, optimized FSG stub signature"
        sample = "Lab01-03.exe"
        performance = "one selective ASCII atom and exact offset byte pattern"
    strings:
        $ole_marker = "}OLEAUTLA" ascii
        $fsg_entry = { BB D0 01 40 00 BF 00 10 40 00 BE 00 40 40 00 53 E8 0A 00 00 00 }
    condition:
        PMA_Lab01_Valid_PE32 and
        filesize == 4752 and
        $ole_marker and
        $fsg_entry at 0xE00
}

rule PMA_Lab01_04 : pma lab01 exe downloader injector optimized
{
    meta:
        description = "PMA Lab01-04.exe, optimized"
        sample = "Lab01-04.exe"
        performance = "long URL atom and exact size"
    strings:
        $url = "http://www.practicalmalwareanalysis.com/updater.exe" ascii
        $service_binary = "\\system32\\wupdmgrd.exe" ascii
    condition:
        PMA_Lab01_Valid_PE32 and
        filesize == 36KB and
        all of them
}

