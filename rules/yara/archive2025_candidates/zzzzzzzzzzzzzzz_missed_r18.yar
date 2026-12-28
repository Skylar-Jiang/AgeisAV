rule Archive_Feature_PE251G001_Mbrlock : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 1 in Malware2025_1 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 55 FB FF 4B 75 EE 8D 45 BC 50 8D 4D B4 BA 80 FA 44 00 A1 DC }
        $code2 = { 52 5E 50 5B 83 7B 10 00 75 0F B2 01 A1 08 1B 41 00 E8 54 9C }
        $data3 = { 6C 73 74 72 63 70 79 6E 41 00 00 00 4C 6F 61 64 4C 69 62 72 }
        $code4 = { 08 4B 85 DB 7C 1F 43 33 F6 6A 00 8B D6 8B 45 F4 E8 15 49 FE }
        $code5 = { C2 04 00 90 53 56 57 83 C4 F0 52 5E 50 5B 8B C3 E8 6F 26 00 }
        $code6 = { 0C 5F 5E 5B C3 8D 40 00 53 56 8B F2 8B D8 F6 43 1C 10 75 3D }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE252G003_Fugrafa : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 3 in Malware2025_2 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { FF 75 08 68 9F 65 40 00 E8 83 09 00 00 C9 C2 04 00 55 8B EC }
        $code2 = { 55 08 03 D0 8B 7D 0C 33 C9 8A 04 11 88 04 39 83 C1 01 84 C0 }
        $data3 = { 10 11 12 13 14 15 16 17 18 19 1A 1B 1C 1D 1E 1F 20 21 22 23 }
        $code4 = { 8B D9 51 83 EB 01 6B DB 04 81 C3 94 42 40 00 68 97 5A 40 00 }
        $code5 = { 68 EE 41 40 00 6A 00 FF 35 34 55 40 00 E8 B2 0C 00 00 83 F8 }
        $code6 = { 20 36 40 00 FF 35 97 64 40 00 E8 7F 03 00 00 6A 04 68 45 40 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE24G004_Ulise : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 4 in Malware2024 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { E9 ED C3 00 00 13 54 24 04 66 85 CC 83 C4 08 E9 DD D4 00 00 }
        $code2 = { E2 1F 8D 14 92 DB AC 53 33 4E 40 00 DE F9 C1 E8 05 74 34 89 }
        $data3 = { 24 A9 40 00 04 A9 40 00 F8 6E 44 00 DC A7 40 00 E4 AB 40 00 }
        $code4 = { B9 EE 51 9C 3F 0F B7 CF 13 54 24 04 D2 DD 33 C8 83 C4 08 52 }
        $code5 = { 68 FD FF 8B D0 85 D2 74 03 83 EA D4 B8 4C 6F 44 00 E8 F1 A2 }
        $code6 = { 02 88 27 FE A3 C9 37 3C 9D 80 8D F6 EF 0D B6 48 97 ED 28 CE }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE252G004_Juko : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 4 in Malware2025_2 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 8A 06 3A C3 74 04 3C 20 76 F2 89 5D D0 8D 45 A4 50 FF 15 10 }
        $code2 = { D2 39 08 5F 0F 94 C2 23 F2 8B C6 5E 48 5B F7 D8 1B C0 C9 C3 }
        $data3 = { 4B 8F 72 1B 3F 13 4E 4C 05 CA EA 27 02 D5 29 06 E5 BC 7C B8 }
        $code4 = { 81 EC 5C 08 00 00 53 56 8B F1 33 DB 57 39 5E 14 0F 85 6D 04 }
        $code5 = { 83 C4 0C 01 46 20 38 5F 04 75 0F FF 76 18 E8 B1 44 00 00 59 }
        $code6 = { FE FF 57 50 E8 3B 24 00 00 8B 45 F4 83 C4 10 38 5D 0B 89 85 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE23G002_Hoax : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 2 in Malware2023 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 00 83 FB 01 75 25 8B 15 78 E4 40 00 FF 35 A8 E7 40 00 E8 AA }
        $code2 = { 7E 0C 8A 4C 34 10 88 0F 4E 47 85 F6 7F F4 5E 2B EF 83 C5 20 }
        $data3 = { 99 19 C4 6D 07 8F F4 6A 70 35 A5 63 E9 A3 95 64 9E 32 88 DB }
        $code4 = { 14 39 1E 75 13 8B 46 04 85 C0 74 0C 50 FF 15 64 D8 40 00 89 }
        $code5 = { DD 02 33 FF 39 7D 18 7E 1D 0F B6 0C 38 89 4D E0 8D 74 FD B4 }
        $code6 = { 8B CE 57 8D 79 01 74 1B 8A 11 41 84 D2 75 F9 2B CF 51 56 50 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE24G007_Agent : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 7 in Malware2024 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 51 49 8A 44 39 06 88 04 31 75 F6 2B C0 AC 8B C8 80 E1 F0 24 }
        $code2 = { AF 41 63 1F BD E4 A9 C3 8C F4 E5 16 A7 4E F1 23 20 48 A5 DB }
        $code3 = { 27 93 DF 01 CB 39 03 0D 9D 41 98 EC 77 08 59 D8 60 95 75 1F }
        $code4 = { 1C 8C C0 82 C8 A8 68 4E BC ED A0 2D 32 C4 7A 04 48 6B 0F B1 }
        $code5 = { B2 EB 6C CD 86 FC DB 81 A7 12 6D 16 45 F3 4C 84 D3 0B C8 A9 }
        $code6 = { DA CC 64 B5 49 61 76 1B 52 48 C8 F1 2C FF 88 A1 4E E9 94 C1 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE252G006_Generickdz : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 6 in Malware2025_2 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 55 8B EC 83 C4 F0 53 B8 7C BF 46 00 E8 0B A8 F9 FF 8B 1D DC }
        $code2 = { 03 6B FB FF 8B 15 34 D4 47 00 3B 02 75 0F 33 C0 E8 AA A2 FC }
        $data3 = { 47 00 FC BE 41 00 08 18 41 00 14 7B 40 00 8C BF 41 00 5C E9 }
        $code4 = { 8B 40 08 E8 53 8A FE FF 89 45 D4 33 C0 55 68 B6 FE 41 00 64 }
        $code5 = { EB 0B 84 DB 74 07 C6 05 2C E9 47 00 01 33 C0 8A C3 C6 80 24 }
        $code6 = { DB 7E 07 8B C7 E8 A7 11 FD FF 5F 5E 5B C3 8D 40 00 55 8B EC }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE252G007_Lmir : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 7 in Malware2025_2 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 00 FF 00 EB 04 43 4E 75 DA A1 0C B9 42 00 83 38 02 7F 51 8D }
        $code2 = { 56 57 89 D7 8B 70 D4 31 C9 8A 0E 41 F3 A4 5F 5E C3 8D 40 00 }
        $data3 = { CE DB D8 CA D9 DA DC DD DE DF E0 E1 E3 00 E4 E5 8D 40 00 52 }
        $code4 = { B2 A2 CC E1 B9 A9 BF D5 BC E4 28 35 4D 29 A3 AC B3 FD C1 CB }
        $code5 = { 33 C0 89 03 5D 5F 5E 5B C3 90 53 56 57 55 83 C4 EC 89 4C 24 }
        $code6 = { DB 80 7D E7 2D 75 0A 29 CA 73 04 01 D1 31 D2 F3 A4 87 D9 29 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE252G010_Zusy : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 10 in Malware2025_2 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { C9 75 08 E8 24 00 00 00 83 C1 02 03 CD 2B D9 72 09 56 8D 34 }
        $code2 = { AC 9A 26 07 0C 09 39 35 44 7C 00 28 34 4D 93 64 C4 1E 9D 8C }
        $data3 = { 73 61 67 65 42 6F 78 41 00 00 00 77 73 70 72 69 6E 74 66 41 }
        $code4 = { 48 4E 8C DF CB 6B 9B EA FC 05 64 CE 2F 65 E0 5D 25 7C 23 50 }
        $code5 = { 98 73 71 D7 51 8D 30 EE C7 DC 05 16 7A 06 2D D9 63 D5 20 45 }
        $code6 = { DA B0 39 B9 E8 BF 79 31 D7 F6 D0 D8 10 81 18 73 17 16 70 7F }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE24G011_Generic : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 11 in Malware2024 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 8B C8 0F BA F7 1F 73 04 F3 A5 EB 0A 60 52 56 57 FF 53 14 61 }
        $code2 = { A2 50 58 72 65 31 6C 6F 53 AE 38 26 04 41 A9 95 11 C4 28 F3 }
        $code3 = { 80 61 5E E8 C7 4B 43 3F 40 09 83 E4 F8 82 B3 10 02 14 06 C4 }
        $code4 = { A7 7B 9C 0F E7 CB 78 40 92 51 E8 52 67 7C 1A 84 ED D4 C7 1C }
        $code5 = { 8B 8D 4D E4 51 D2 C6 64 5C 10 4E 99 54 14 FE 44 60 81 A9 34 }
        $code6 = { 59 4A 26 2C 41 08 A1 A3 9A F4 37 52 A5 C4 0C EB 25 D4 FF A9 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE23G004_Mixed : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 4 in Malware2023 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 09 83 CE 01 89 35 AC DD 40 00 5F 5E 33 C0 5B C9 C3 55 8B EC }
        $code2 = { 1C 1D 1E 1F 20 21 22 23 24 25 26 27 28 29 2A 2B 2C 2D 2E 2F }
        $data3 = { 00 61 62 63 64 65 66 67 68 69 6A 6B 6C 6D 6E 6F 70 71 72 73 }
        $code4 = { 8B 07 8D 73 10 83 F8 FE 74 0D 8B 4F 04 03 CE 33 0C 30 E8 45 }
        $code5 = { 83 F8 FF 74 04 47 89 7D E4 83 FE 14 7C 29 A1 38 EC 40 00 8B }
        $code6 = { E8 89 84 8D 00 FC FF FF A8 01 74 09 D1 E8 35 20 83 B8 ED EB }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE24G014_Generic : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 14 in Malware2024 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { E8 42 06 9E 08 90 76 79 AC B7 87 82 74 AB 1A 11 3A C2 A4 8F }
        $code2 = { 7E F8 FD 46 13 01 B0 9B 24 B3 AC 79 A9 F3 F1 3F 0D F2 00 32 }
        $data3 = { A6 A8 FF 0E C1 40 33 FA 67 80 CF 42 DF 3C C3 02 01 A0 D3 C0 }
        $code4 = { E8 61 C9 49 68 6A 7A 05 8C 19 BD D5 A4 A6 3E 63 F9 01 F4 81 }
        $code5 = { E9 ED 52 E8 22 66 A5 FB 72 5C 20 F6 3A BB 84 DA FC 9C A1 B8 }
        $code6 = { D0 AB 64 6A A3 CA DA CC A9 E6 AA E7 59 69 AF 4F 76 79 EA F7 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE23G009_Generic : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 9 in Malware2023 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 29 F8 80 EB E8 01 F0 89 07 83 C7 05 88 D8 E2 D9 8D BE 00 D0 }
        $code2 = { FF DE FE FB E8 06 03 C2 5C 08 A9 B6 33 C0 C3 90 00 85 DB 75 }
        $code3 = { 08 BC 5B D1 DF AD 38 80 4B B6 0D 6A C9 14 70 CE 1D 20 A3 60 }
        $code4 = { C5 51 01 45 F2 62 95 1E B8 47 43 73 B1 C7 8B 63 20 53 F4 C3 }
        $code5 = { 50 A8 C0 EC 67 DD 0C 6B 40 8E 88 11 D7 C3 28 51 30 2C 41 A4 }
        $code6 = { 92 A7 AB AF A6 82 29 99 B3 B7 2F BB 94 4C 6D 4A BF 25 C3 C9 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE23G011_Gobot : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 11 in Malware2023 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { C8 CD CE DB D8 CA D9 DA DC DD DE DF E0 E1 E3 00 E4 E5 8D 40 }
        $code2 = { F2 66 AF 74 0A 59 8B 76 DC 85 F6 75 E3 5F C3 58 01 C0 29 C8 }
        $data3 = { 57 21 3B 27 76 31 2E 36 5D 6A 1F 0C 14 16 65 60 15 1B 1E 24 }
        $code4 = { DA 7D 1F 29 D3 85 C9 7C 19 39 D9 7F 11 01 C2 8B 44 24 08 E8 }
        $code5 = { FF 8B D8 80 C3 05 84 DB 76 34 8D 55 F8 66 B8 02 00 E8 42 01 }
        $code6 = { FF D5 85 DB 7F EC 5D 5F 5E 5B C3 90 53 56 57 55 8B F9 8B EA }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE24G017_Fragtor : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 17 in Malware2024 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { C2 E8 C0 F0 75 FE 00 45 BD 06 04 1D 66 B3 1C 05 B2 33 CB 54 }
        $code2 = { 8F CA C9 31 87 E9 BB 46 2C E5 3D A7 7C AD 88 B1 4C 16 0F 27 }
        $code3 = { 99 20 01 38 3C C2 32 23 BE 2B 9C AE 1E 8E 3A E9 DC A5 68 09 }
        $code4 = { 9E AF 7F 18 C7 74 E8 DF D9 1F 24 F1 27 50 37 7D A5 99 A4 4A }
        $code5 = { 0C 3C 77 E7 2E 2D 81 B2 5C A6 14 0A FE C9 F6 67 F9 C4 7D 21 }
        $code6 = { 93 0F 98 CF CE 84 83 AE 94 C7 AF 7A 1F 16 77 B9 99 AC 18 09 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE251G011_Mixed : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 11 in Malware2025_1 with 5 separated byte fragments shared by reviewed files"
    strings:
        $code1 = { 93 02 57 61 69 74 46 6F 72 53 69 6E 67 6C 65 4F 62 6A 65 63 }
        $code2 = { 4C 4C 00 41 44 56 41 50 49 33 32 2E 44 4C 4C 00 43 52 54 44 }
        $code3 = { 43 72 65 61 74 65 49 6E 73 74 61 6E 63 65 00 00 7C 00 43 4C }
        $code4 = { 6F 77 00 00 5B 00 44 65 66 57 69 6E 64 6F 77 50 72 6F 63 41 }
        $code5 = { 74 65 6D 44 69 72 65 63 74 6F 72 79 41 00 4D 01 47 65 74 54 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE24G019_Zusy : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 19 in Malware2024 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { BB BF 3C 3F 78 6D 6C 20 76 65 72 73 69 6F 6E 3D 22 31 2E 30 }
        $code2 = { 7A 25 0E 45 12 75 2C 1F 9B F5 0D 5C 16 4B 2F 15 14 10 62 24 }
        $code3 = { 72 0C E3 A4 7C 44 F2 4F 47 53 0D E3 91 60 2D 34 62 2C 3C D8 }
        $code4 = { 66 93 D8 EB BC 5E 17 D8 BB FB 35 D9 A8 61 47 F2 F0 6D A2 15 }
        $code5 = { 63 29 7E A8 65 65 A2 60 13 32 E6 E7 D7 4C 50 F0 A9 CC 89 77 }
        $code6 = { F6 1C 10 60 60 69 A0 14 67 E9 63 E3 A3 64 8B 81 01 51 A0 A2 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE251G014_76082b : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 14 in Malware2025_1 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 55 8B EC 83 C4 F0 53 B8 5C 8E 48 00 E8 8B C4 F7 FF 8B 1D B8 }
        $code2 = { 6D 73 B8 20 45 00 03 0B 54 50 72 69 6E 74 53 63 61 6C 65 01 }
        $data3 = { 0F CF 3F FF 80 40 B0 70 8C 4C BC 7C 83 43 B3 73 8F 4F BF 7F }
        $code4 = { 5D C2 08 00 53 83 C4 F8 8B D8 E8 E1 37 FB FF 89 04 24 C6 44 }
        $code5 = { D8 8D 45 E0 8B 15 88 7D 40 00 E8 8F E6 F9 FF 33 C0 55 68 B2 }
        $code6 = { 83 2D 68 29 49 00 01 73 05 E8 CA 54 F8 FF C3 90 55 8B EC 33 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE252G022_VBGeneric : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 22 in Malware2025_2 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 7C BC 7F E4 BC E0 89 45 84 4E 73 21 B0 F1 D7 5C 0A 00 02 00 }
        $code2 = { 51 8D 55 B8 52 6A 02 FF 15 14 11 40 00 83 C4 0C C7 45 AC 04 }
        $code3 = { 55 D8 51 8D 45 DC 52 50 6A 03 FF 15 14 11 40 00 83 C4 10 8D }
        $code4 = { 50 11 40 00 8D 4D 94 51 8D 55 A4 52 6A 02 FF D6 83 C4 0C 33 }
        $code5 = { 8D 4D D8 FF 15 74 11 40 00 C3 66 8B 45 DC 8B 4D E0 64 89 0D }
        $code6 = { 00 FF D6 EB 06 8B 35 48 10 40 00 8B 55 C0 8D 4D D0 51 52 E8 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE23G019_QQpass : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 19 in Malware2023 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 83 C1 02 03 CD 2B D9 72 09 56 8D 34 38 F3 A4 5E EB 9C 58 58 }
        $code2 = { C1 88 E1 AE 38 29 BC 39 36 04 52 A7 D3 C2 6C A3 8E FA B8 A6 }
        $data3 = { 69 70 6C 75 73 2E 64 6C 6C 00 4D 53 49 4D 47 33 32 2E 64 6C }
        $code4 = { 63 AE 62 DB 87 80 DA 40 99 45 18 B5 21 1C E2 E3 94 BA 96 0A }
        $code5 = { 78 C8 30 64 67 E1 49 FB C7 15 3E 75 1A 27 93 F2 17 8F 8C D3 }
        $code6 = { 64 43 FB 14 50 F1 D0 75 CA EB 6C CF 35 ED 94 47 66 7D 8B E1 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE23G020_Generic : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 20 in Malware2023 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { C4 98 53 56 57 A1 08 74 42 00 31 45 F8 33 C5 50 8D 45 F0 64 }
        $code2 = { E0 41 00 FF D0 83 C4 08 8B 55 FC 0F BE 02 83 F8 2D 75 15 8B }
        $data3 = { 93 94 95 96 97 98 99 9A 9B 9C 9D 9E 9F A0 A1 A2 A3 A4 A5 A6 }
        $code4 = { C4 0C 83 7D CC 7B 75 1F 8B 4D D4 0F B6 11 83 FA 5D 75 14 C6 }
        $code5 = { 73 0B 8B 15 D4 7B 42 00 89 55 E4 EB 09 8B 45 0C 83 E8 01 89 }
        $code6 = { 8D 4D C0 E8 BA 63 FE FF 50 8B 4D FC 51 8B 15 08 7C 42 00 52 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE251G019_Drixed : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 19 in Malware2025_1 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { CA 03 01 C2 FF E0 CC 55 89 E5 53 56 57 83 E4 F8 81 EC D0 00 }
        $code2 = { 89 7B A2 7E 4E D7 0F 40 B6 5A 23 BC DF 53 B4 15 1F 46 C6 22 }
        $data3 = { 05 37 DF 3C 2F F5 64 AF 3D 06 08 96 20 1C CD FC 16 6C 43 78 }
        $code4 = { 7B A2 7E 4E D7 0F 40 B6 5A 23 BC DF 53 B4 15 1F 46 C6 22 4F }
        $code5 = { 81 F6 62 B1 37 6A 66 89 94 24 8C 02 00 00 0F B7 7F 0C 39 F7 }
        $code6 = { CC CC 55 89 E5 53 56 57 83 E4 F8 83 EC 68 8B 45 08 B9 FE 29 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE23G021_Generic : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 21 in Malware2023 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 4E 18 2B F8 49 3B FB 89 4E 04 7E 1D 57 50 FF 75 0C E8 37 4D }
        $code2 = { 6B F6 28 8B 0B 0F B6 4C 31 04 83 E1 01 74 BF 50 E8 AD 39 00 }
        $data3 = { 94 95 96 97 98 99 9A 9B 9C 9D 9E 9F A0 A1 A2 A3 A4 A5 A6 A7 }
        $code4 = { C3 83 EC 18 A1 FC 10 41 00 33 C4 89 44 24 14 53 8B 1D 00 E0 }
        $code5 = { A8 18 41 00 89 08 33 C0 5E C3 8B 44 24 04 56 33 F6 3B C6 75 }
        $code6 = { 24 3C 22 75 09 29 C9 85 FF 0F 94 C1 51 5F 0F B6 C0 50 E8 7F }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE23G022_Generickdz : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 22 in Malware2023 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 51 49 8A 44 39 06 88 04 31 75 F6 2B C0 AC 8B C8 80 E1 F0 24 }
        $code2 = { 08 D3 1E 2F 54 95 0D 71 33 67 41 C8 12 AD A8 D7 9D 3D 1D C7 }
        $code3 = { A5 1B 7C A7 F3 09 8A A8 06 BB B9 FD 40 0E A2 B5 49 EC 79 AE }
        $code4 = { 04 4B 89 EC 9E 56 10 1A D9 0F B5 8E 55 F8 74 57 E6 42 2E 49 }
        $code5 = { 93 FE 01 54 AD 1B 9D 33 43 82 9C A4 F0 F4 BA 42 99 08 B0 F8 }
        $code6 = { 24 84 78 B8 BC 37 E0 07 5E 72 44 DA B0 A3 9E 3F 27 6B 6E 1D }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE24G022_Generic : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 22 in Malware2024 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 86 38 05 00 00 83 F8 01 B8 87 0A B7 48 B9 4B F0 12 BE 0F 44 }
        $code2 = { 05 FF EF 23 22 2D 84 2E DF B6 8B 8E 44 03 00 00 0F AF C8 83 }
        $code3 = { C2 01 BE 05 0D E8 74 BF E5 E9 CE 57 0F 45 FE 89 BD 98 FE FF }
        $code4 = { 30 22 BA 81 C7 E3 54 A3 48 2D 8B 79 97 B6 29 C7 0F AF CF 83 }
        $code5 = { 83 F9 0A 0F 9C C7 88 D8 20 F8 30 FB 08 D8 A8 01 B9 76 38 9F }
        $code6 = { C7 88 D8 20 F8 30 FB 08 D8 A8 01 B9 6E 54 16 46 BA F0 B1 4F }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE252G026_Nevereg : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 26 in Malware2025_2 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { C8 CD CE DB D8 DA D9 CA DC DD DE DF E0 E1 E3 00 E4 E5 8D 40 }
        $code2 = { F0 FF 49 F8 75 27 50 89 C8 31 C9 8A 4A 01 8B 54 11 06 85 D2 }
        $data3 = { 28 B1 40 00 3C C8 40 00 CC C8 40 00 0C 10 41 00 A0 D0 40 00 }
        $code4 = { 2C 01 72 20 FE C8 74 02 EB 0E 33 C9 BA E4 5D 40 00 8B C3 E8 }
        $code5 = { FA 04 7C 0A 8B CA 81 C9 02 00 00 80 89 08 03 C2 83 20 FE C3 }
        $code6 = { F3 A6 59 74 0B 83 C3 04 40 3B 42 18 72 E9 EB 20 D1 E0 03 42 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE23G023_Agent : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 23 in Malware2023 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { CC 31 00 01 D7 0F 7F 73 A6 F9 7B 43 8C 20 22 B8 79 F1 B4 04 }
        $code2 = { 86 F8 2C 08 26 47 8B 00 97 DD 17 66 F6 C5 2A 4F AD 33 99 66 }
        $code3 = { 28 4C FF 01 00 5D FB 33 35 18 FF 1C F8 01 04 98 FE FD 00 68 }
        $code4 = { FF 1B 22 00 2A 46 30 FF 04 E0 FE FB EF 20 FF FD FE 40 FF 0B }
        $code5 = { 04 00 54 FF 24 FF 1C 35 05 00 16 F4 FF 21 0F FC 02 19 78 FF }
        $code6 = { 00 0D FD 16 10 00 58 FF FC 02 31 68 FF 00 0E F4 01 04 68 FF }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE252G027_Picsys : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 27 in Malware2025_2 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 09 C0 74 3C 8B 5F 04 8D 84 30 F0 21 06 00 01 F3 50 83 C7 08 }
        $code2 = { ED 68 44 06 6C 6A 00 A8 8B C8 85 C9 75 05 33 C0 5E 64 A1 D8 }
        $code3 = { 03 2B AD 76 36 BC C0 61 E1 48 3B 3D 14 70 75 2C CE 7A 98 50 }
        $code4 = { BF 99 ED 94 5A 48 51 A8 36 39 D0 73 6B 80 BC 06 1C 0E 05 E4 }
        $code5 = { 35 AE CA 7B C3 51 83 91 0D 5F 50 53 97 6B EC B7 8E 20 21 BC }
        $code6 = { 4A 0B B8 36 CC 00 EF 33 C2 05 D0 6A 1E 68 BA 7E 58 8C 98 C9 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE252G031_TinyBanker : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 31 in Malware2025_2 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 89 55 B8 E8 1C FC FF FF 8B 4D B8 39 C8 74 1F 8B 45 F4 25 00 }
        $code2 = { 80 01 F0 89 45 BC 66 C7 45 A2 36 60 B0 00 8D 4D A1 8B 55 CC }
        $data3 = { F4 5C B2 8F D3 49 B3 00 AE EB B4 1B 5B AA A7 A5 E5 61 E9 9B }
        $code4 = { 66 89 55 D2 0F B7 01 8B 4D A4 39 C8 75 68 8B 45 C0 8B 40 3C }
        $code5 = { 55 B0 2B 4D E4 C7 45 88 9D 60 00 00 8B 75 94 8B 7D B8 8A 5D }
        $code6 = { 5F 5B 5D C2 04 00 0F 1F 44 00 00 55 89 E5 53 57 56 81 EC F4 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE23G027_Msilperseus : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 27 in Malware2023 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { E8 DB 70 20 24 EE CE BD C1 AF 0F 7C F5 2A C6 87 47 13 46 30 }
        $code2 = { 47 42 00 74 75 76 64 41 4A 49 68 46 69 59 71 37 31 66 30 65 }
        $data3 = { 00 00 30 20 30 0C 06 08 2A 86 48 86 F7 0D 02 00 05 00 04 10 }
        $code4 = { EB BB 59 8E 1A 38 F1 AF 8A E4 F0 5F 95 A2 BF F3 B5 85 47 C8 }
        $code5 = { 9A E3 C2 72 C4 D6 1D 8E 61 33 D0 95 58 43 C0 AF 21 37 32 CE }
        $code6 = { 67 66 35 37 36 33 52 38 64 45 4A 62 53 00 41 75 74 6F 53 63 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE252G033_Lmir : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 33 in Malware2025_2 with 5 separated byte fragments shared by reviewed files"
    strings:
        $code1 = { 74 6D 31 DB 64 8B 1B 53 50 52 51 8B 54 24 28 83 48 04 02 56 }
        $code2 = { 85 C0 75 0F 8B C7 BA E0 93 40 00 E8 90 B2 FF FF 43 EB 30 8A }
        $code3 = { 5D C2 08 00 90 55 8B EC 53 56 84 D2 74 08 83 C4 F0 E8 17 73 }
        $code4 = { 55 68 E0 75 41 00 64 FF 30 64 89 20 8D 45 FC 8B D7 E8 26 D5 }
        $code5 = { 04 8B 48 08 81 F9 00 10 00 00 7F 38 3B C2 75 17 85 C9 79 03 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE252G035_Barys : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 35 in Malware2025_2 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 6F 6D 70 61 63 74 32 00 85 84 F4 58 FD 10 41 1A 53 8E 1D D0 }
        $code2 = { 7B 92 06 9C 4B 93 AA 10 F4 62 4D A4 36 8C 05 84 C2 ED C6 7E }
        $code3 = { 0D 32 53 05 0C 93 AF 13 AE AA C6 49 BF 6F F3 F2 79 A4 9E 4C }
        $code4 = { 9E 7C 66 99 A0 6D F3 29 A3 AB 0B C9 3E 2B 50 05 59 C5 E1 9B }
        $code5 = { 88 AC E7 FD 2E 67 A7 D4 9B 77 01 B0 93 C9 7C 68 12 BA EB 65 }
        $code6 = { DC 10 85 43 CA AE 98 DF 28 2D CE D6 76 26 3B 52 E1 5F 0D 33 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE252G036_Agent : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 36 in Malware2025_2 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 08 BA 1E 50 40 00 59 E8 57 25 00 00 74 04 31 C0 EB 05 B8 01 }
        $code2 = { 53 FF 15 54 52 40 00 8B F0 EB 63 83 FE 02 75 1D 6A 00 68 80 }
        $data3 = { 41 00 00 57 61 69 74 46 6F 72 53 69 6E 67 6C 65 4F 62 6A 65 }
        $code4 = { 44 50 FF 15 74 52 40 00 85 C0 74 1C 8B 45 5C 09 75 08 8D 7D }
        $code5 = { 18 8B 11 0F AF D6 03 51 1C 83 3A 00 74 04 8B C2 89 37 FF 41 }
        $code6 = { 8B 44 24 1C 50 E8 44 0C 00 00 21 C0 74 04 31 C0 EB 05 B8 01 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE251G032_Agent : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 32 in Malware2025_1 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 85 C0 75 02 89 31 83 C1 20 42 81 F9 80 E0 40 00 7C CE 5F 33 }
        $code2 = { 00 59 89 7D FC 8B 03 F6 44 30 04 01 74 0E FF 75 08 E8 CB FE }
        $data3 = { 6E 6F 70 71 72 73 74 75 76 77 78 79 7A 7B 7C 7D 7E 7F 00 06 }
        $code4 = { 88 02 42 89 55 0C 8A 1E 0F B6 C3 50 46 E8 68 4A 00 00 59 85 }
        $code5 = { 43 1C 56 50 E8 5D 0A 00 00 8B 4D E4 83 C4 0C 6B C9 30 89 75 }
        $code6 = { 8D C0 FA 40 00 83 E6 1F C1 E6 06 89 04 0E 8B C3 5F 5E 5B C9 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE23G029_Mira : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 29 in Malware2023 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { A8 C0 54 5A 8B 7C F1 F5 69 48 89 B0 57 20 3E 66 F7 17 C3 AA }
        $code2 = { D6 66 51 0D 7B 75 AD 81 00 0E 52 83 99 1E 4A 1A 79 9D FC AE }
        $code3 = { 5D 19 25 54 5B 2B 59 93 16 FE 77 47 C0 90 09 AE A8 1C 55 F0 }
        $code4 = { 73 9E BB D0 54 7B B0 D3 65 1A 29 9D 76 EE 4B 42 A6 6F 27 8B }
        $code5 = { F8 9E 7B E3 53 0A D5 AB C9 BC CB 27 10 6E B3 A3 ED 12 6B CC }
        $code6 = { 77 0D 43 0A A9 22 32 20 12 91 53 F0 59 5F DE F7 3E 38 C6 61 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE24G035_Agent : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 35 in Malware2024 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 79 20 25 73 00 52 BA 8E 24 3B 9C AC 0A C0 74 14 32 D0 B0 08 }
        $code2 = { E9 8A D3 17 09 F3 20 86 8E ED 23 C5 5C 2E 16 1B D5 2B 9B 60 }
        $data3 = { 4D 15 E2 64 5D F4 ED FF AE 75 C8 48 A8 5F 50 90 81 0A 10 86 }
        $code4 = { 25 D5 08 5E C7 A6 88 39 89 76 51 2A 6B D2 1C 32 49 1F 7D 1B }
        $code5 = { 88 8F 2E 85 47 E4 B1 AA 5D FF 4C BE 5C 69 B4 98 FE BF DD 1A }
        $code6 = { 60 A3 F1 EF 78 D2 AF 0B EE B5 4B A2 C5 37 49 97 9B 7B E3 4F }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE24G039_Generic : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 39 in Malware2024 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 2D F7 D9 83 E1 03 74 08 2B D1 88 07 47 49 75 FA 8B C8 C1 E0 }
        $code2 = { 45 08 83 E0 1F 8D 34 C0 8B 03 C1 E6 02 F6 44 30 04 20 74 0E }
        $data3 = { 69 74 6F 72 49 6E 66 6F 41 00 45 6E 75 6D 44 69 73 70 6C 61 }
        $code4 = { 75 0C 33 C0 5D 5F 5E 5B 83 C4 04 C2 20 00 53 6A 40 FF 15 80 }
        $code5 = { C9 75 2E FF 76 1C FF 15 B0 3F 49 00 8D 48 01 51 8B 4C 24 0C }
        $code6 = { 5E C2 04 00 B8 2A 8A 43 00 E8 5D EE FC FF 51 56 8B F1 57 89 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE23G036_Mira : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 36 in Malware2023 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { EF C9 C3 55 89 E5 57 56 53 81 EC 6C 01 00 00 C7 85 CC FE FF }
        $code2 = { 78 0D 0F B7 11 66 85 D2 79 E1 83 C8 01 EB DC 47 83 FF 60 7F }
        $data3 = { 7E AA 51 43 6F C6 DF 8C E9 80 C9 47 BA 93 A8 41 BF 3C D5 A6 }
        $code4 = { E9 8F FB FF FF 8B 55 94 80 7A 10 00 74 09 38 42 25 0F 84 F3 }
        $code5 = { 8B 95 F0 FE FF FF A1 40 FD 43 00 29 D0 83 F8 01 73 13 C7 04 }
        $code6 = { 74 10 42 39 DA 73 0B 0F B6 02 0F B7 04 41 85 C6 75 F0 2B 95 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE24G041_Avlj : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 41 in Malware2024 with 5 separated byte fragments shared by reviewed files"
    strings:
        $code1 = { FE F5 17 D1 77 47 BF C6 EF F4 37 E3 2F 8A BB 7E 93 DF F1 D7 }
        $code2 = { B7 E0 7F D7 FC EF 1F F2 63 A0 C9 3F F7 63 33 82 F3 2F D2 BF }
        $code3 = { 3F 58 6B 6C 28 4E 00 00 0A B7 13 04 08 07 11 04 93 6F 4F 00 }
        $code4 = { 04 9A 0C 2B 3A 04 02 28 1D 00 00 0A 10 01 04 06 18 9A 6F 1E }
        $code5 = { 28 4E 00 00 0A B7 13 04 08 07 11 04 93 6F 4F 00 00 0A 26 09 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE24G042_Fareit : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 42 in Malware2024 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 55 8B EC 83 C4 F0 B8 48 FE 46 00 E8 AC 63 F9 FF A1 08 24 47 }
        $code2 = { 04 B2 01 A1 BC 5F 41 00 E8 6F ED FD FF 89 46 08 8B 0D 38 09 }
        $data3 = { BF 33 29 36 7B D2 11 B2 0E 00 C0 4F 98 3E 60 F8 FD 45 00 18 }
        $code4 = { A0 10 01 00 50 E8 A2 65 FD FF 89 45 F8 33 D2 55 68 5F 08 43 }
        $code5 = { 3B FA FF EB E8 5F 5E 5B 8B E5 5D C3 81 BF 33 29 36 7B D2 11 }
        $code6 = { 8D 44 24 08 52 51 50 E8 28 DA FF FF 83 F8 00 59 5A 58 74 70 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE252G045_Changeup : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 45 in Malware2025_2 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 00 15 2D DB E2 EA CD 6E 4D BA 3A 09 31 4B 2A 95 8D D8 91 75 }
        $code2 = { 4B 2A 95 8D D8 91 75 48 3E E9 9C 44 BF 5C D1 7A F5 18 D4 4E }
        $code3 = { 81 81 84 BE C0 C2 CA D1 D3 D8 7E CB 94 9C 30 34 B2 B7 E8 E6 }
        $code4 = { 73 70 69 68 BA CF D0 D0 CD CA B5 B2 A8 B0 A7 5F 53 52 4E 05 }
        $code5 = { A1 A8 56 41 00 0B C0 74 02 FF E0 68 84 2B 40 00 B8 A0 10 40 }
        $code6 = { A1 D0 56 41 00 0B C0 74 02 FF E0 68 7C 4B 40 00 B8 A0 10 40 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE24G043_Dinwod : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 43 in Malware2024 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 60 FE FF 57 89 E5 8D 9C 24 80 C1 FF FF 31 C0 50 39 DC 75 FB }
        $code2 = { 1B 33 89 E0 72 D1 FF 16 BC EA 13 64 0B D5 8D FA 7A 78 F4 1A }
        $data3 = { 45 52 4E 45 4C 33 32 2E 44 4C 4C 00 4D 53 56 43 52 54 2E 64 }
        $code4 = { 2A 3D FA C8 B5 21 DC 7F 3C 8E 55 17 65 39 8F 82 1B 0D 78 32 }
        $code5 = { 3E 24 5A 76 3D 42 5F C9 EE 10 C3 D8 73 C8 A0 0C 92 48 A6 05 }
        $code6 = { 2D 5E 45 87 B6 90 49 0A 4B 9C 95 84 EE 21 E4 35 72 29 61 18 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE252G048_Bymqszfb : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 48 in Malware2025_2 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { BD DC CB 11 58 74 0B FF E3 F7 03 FA 1A 56 7E 6D 61 B5 AD C9 }
        $code2 = { E8 1F E9 3A 39 BC 72 7A FC 3E E1 28 10 A1 19 32 5F B8 2C 62 }
        $code3 = { F9 F4 00 05 5E 73 C6 E5 A8 69 89 B9 68 93 EB 44 27 C9 E8 D4 }
        $code4 = { 67 EB 6A 55 C1 0C DB A1 B9 FF 07 AE CE DF 64 9B 00 70 47 D7 }
        $code5 = { DB 01 63 7E 6B 1E F7 0D DE 40 94 42 27 82 DF 69 8B 92 F5 00 }
        $code6 = { 6C 34 15 A0 CE 66 96 AD F1 10 99 37 20 AC DB DD 8B C7 5C 70 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE252G049_Urelas : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 49 in Malware2025_2 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { DF 8D 78 FB 33 F6 6A FC 5A EB 64 8A 04 2E 24 FE 3C E8 74 0D }
        $code2 = { E0 75 62 ED C8 4D FF D3 44 A2 AF 94 16 B0 A5 51 C2 0B 36 20 }
        $code3 = { 62 FB A3 77 51 39 AE ED 56 DC 24 AA 4B 1F 28 8F 0F 49 89 B9 }
        $code4 = { CA 82 27 9C E6 29 3B D5 34 74 2F 23 8C FC C7 77 F7 12 16 E0 }
        $code5 = { 05 2E D4 66 38 0A 1C 41 A7 49 86 22 DD BA 5B 5F 1F 8B 42 9A }
        $code6 = { BE 2D F4 1D 38 7E 7A 85 8B D2 7F 07 0E 26 98 5B 2A 3B BD A2 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE252G051_Ulise : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 51 in Malware2025_2 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { FA 23 F9 0B DF 03 58 08 8B 7D F8 8D BC 3B DB 70 20 24 C1 CF }
        $code2 = { 75 C8 33 C0 40 5F 5E 5B C9 C3 55 8B EC 51 83 65 FC 00 8D 45 }
        $data3 = { 4F 98 3E 60 85 F4 50 30 B5 98 CF 11 BB 82 00 AA 00 BD CE 0B }
        $code4 = { 8D 4D FC 51 53 56 68 98 9F 41 00 50 E8 6D FB FF FF 83 C4 14 }
        $code5 = { 50 FF 51 48 85 C0 7C 3B 8B 45 FC 8B 08 8D 55 F8 52 68 E8 E1 }
        $code6 = { C3 8B 44 24 04 68 80 F0 40 00 E8 69 B9 FF FF 85 C0 59 75 01 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE23G048_Urelas : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 48 in Malware2023 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 5F AC 93 F6 DA 0E 49 B8 88 70 B9 7F 02 E4 D4 E7 A3 09 EC C0 }
        $code2 = { A2 64 ED F2 C8 1C 3C 4A 5C F8 BA 16 23 1D E7 E5 0B 78 46 BF }
        $code3 = { 01 70 9B B3 E5 18 78 46 17 EF 23 2B 5B D0 11 07 7C 2F 53 83 }
        $code4 = { B7 55 E5 28 17 03 71 F9 89 04 DE F7 83 AF 90 0B 2E 09 AA ED }
        $code5 = { E1 3D 5A B4 EA 7A 60 A5 0B C5 8D DC 37 79 83 FE 64 E2 CC 63 }
        $code6 = { 72 AF 14 9B 43 EF 76 9D CE 83 52 45 C8 F3 BD A0 E1 92 1C 3A }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE23G051_Urelas : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 51 in Malware2023 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { C9 3B 04 CD 50 20 42 00 74 13 41 83 F9 2D 72 F1 8D 48 ED 83 }
        $code2 = { 3D 2D 66 B6 90 41 DC 76 06 71 DB 01 BC 20 D2 98 2A 10 D5 EF }
        $code3 = { DF E9 62 2D 17 E4 9D D3 34 69 9A 4D 43 37 D7 D2 B4 EF C9 BA }
        $code4 = { FA 84 5E 2C 7B 21 55 66 8F 33 34 EB 38 D5 9E 1D CA 2D 72 01 }
        $code5 = { 64 5F 5B B3 2B FE 1C 93 ED 92 7F 08 0C 79 D6 BD 13 65 01 F0 }
        $code6 = { E1 A6 28 0D BA 80 75 3E E5 CD 30 56 44 B3 88 BC 26 D1 34 3C }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE23G052_Msilkrypt : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 52 in Malware2023 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 00 00 00 EF BB BF 3C 3F 78 6D 6C 20 76 65 72 73 69 6F 6E 3D }
        $code2 = { 00 41 73 73 65 6D 62 6C 79 43 6F 6E 66 69 67 75 72 61 74 69 }
        $code3 = { 06 8E 69 17 59 2E 0E 11 04 72 61 00 00 70 28 32 00 00 0A 13 }
        $code4 = { 37 2F 53 65 72 76 65 72 2E 4D 6F 64 65 6C 73 04 20 01 02 08 }
        $code5 = { 6C 41 64 64 72 65 73 73 00 47 65 74 50 68 79 73 69 63 61 6C }
        $code6 = { B3 01 F5 01 E0 01 33 02 46 02 D1 00 0B 01 D2 01 E3 01 03 00 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE251G045_Acnu : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 45 in Malware2025_1 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 0F 26 F8 E6 50 A0 EF 6F 90 4F 42 B3 95 94 CA B6 21 05 5A 17 }
        $code2 = { 14 42 91 A1 B1 C1 09 23 33 52 F0 15 62 72 D1 0A 16 24 34 E1 }
        $code3 = { C9 F8 92 BE 37 2B E2 4C 74 F0 D8 9C 46 41 39 4E 96 06 8C E5 }
        $code4 = { B0 CC 72 BC 3D 64 D3 5C F1 F6 8E 0E 9D E0 95 AA 28 A2 A0 FE }
        $code5 = { 4F 87 6C 97 09 E2 FF 00 19 C5 11 66 FB 32 B7 93 0B 80 27 61 }
        $code6 = { C4 70 5A 46 35 C0 78 CF F6 4B D5 7C 5D F1 B0 FC 4E 9F C7 42 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE23G054_Unruy : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 54 in Malware2023 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 89 55 DC 0F B6 C3 F6 44 41 01 80 74 19 8D 45 EC 50 FF 75 08 }
        $code2 = { 61 40 00 90 23 D1 8A 06 88 07 46 C1 E9 02 47 83 F9 08 72 8C }
        $data3 = { FD 56 FC AE A7 25 1D CD 28 45 10 39 4F CE BD 46 22 E7 4B F6 }
        $code4 = { D7 21 7C B0 44 FE 09 75 2B 8B 4D 08 21 39 EB 24 83 C1 E0 BF }
        $code5 = { 44 FE 0F 75 38 8B 5D 08 8B 4D EC 21 0B EB 31 8D 4F E0 BB 00 }
        $code6 = { 06 85 C0 74 02 FF D0 83 C6 04 EB ED 5E C3 55 8B EC 53 FF 75 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE23G055_Padodor : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 55 in Malware2023 with 5 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 76 8B 5D F0 EB 54 89 DF 31 C0 F9 19 C9 F2 AE F7 D9 8D 41 FE }
        $code2 = { 31 C0 40 8B 4C 24 04 F7 41 04 06 00 00 00 74 0F 8B 44 24 08 }
        $code3 = { 8B 04 24 66 81 0C 24 00 03 EB E0 00 00 FF 25 C4 40 00 10 90 }
        $code4 = { 08 8D 0C 76 8B 34 8F E9 62 FF FF FF 31 C0 EB 19 55 8D 6B 10 }
        $code5 = { E3 89 85 DC FE FF FF 89 C3 31 C0 40 E9 DE 00 00 00 89 D8 31 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE252G055_Agent : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 55 in Malware2025_2 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 08 BA 1E 50 40 00 59 E8 57 25 00 00 74 04 31 C0 EB 05 B8 01 }
        $code2 = { BB 11 75 E4 41 0A 1B C0 83 D8 FF 60 08 FE DB 86 58 13 CD 33 }
        $data3 = { 46 6F 72 53 69 6E 67 6C 65 4F 62 6A 65 63 74 00 00 00 45 6E }
        $code4 = { E9 DD 5A 73 EC 7C 20 F4 58 42 B0 25 2F AC 57 50 51 3F 04 76 }
        $code5 = { 18 6E 56 CA 33 C1 F6 B6 05 8C 49 10 74 AF FF A0 01 CD 40 65 }
        $code6 = { 13 EB 0E 9B 31 16 03 E1 77 C6 00 8D C3 CC 0F AC 06 82 1B 83 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE251G048_Zusy : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 48 in Malware2025_1 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 6A 00 8B 45 F8 50 FF 15 20 83 41 00 83 C4 0C 3B F4 E8 D6 FC }
        $code2 = { 13 8B 06 85 C0 74 02 FF D0 83 C6 04 81 FE 08 67 41 00 72 ED }
        $data3 = { 52 53 44 53 EA 12 A7 3A 3D 0D 72 4D 80 01 D0 15 95 AD 95 20 }
        $code4 = { 6A 1C 8D 45 BC 50 33 C9 4E 56 66 89 0A FF 15 EC 81 41 00 85 }
        $code5 = { 83 EC 24 53 56 57 A1 2C 70 41 00 31 45 F8 33 C5 50 8D 45 F0 }
        $code6 = { EC 8B 4D F8 8D 54 01 01 52 8B 45 B0 50 E8 22 F6 FF FF 83 C4 }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_PE252G057_Changeup : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE group 57 in Malware2025_2 with 6 separated byte fragments shared by reviewed files"
    strings:
        $entry1 = { 00 5C C4 FE 10 27 D5 F6 46 93 73 86 13 9A 58 D8 22 00 00 00 }
        $code2 = { 8A EB E1 B9 FA 64 85 53 26 50 04 5A 4A 8C 2A 86 C9 F0 03 BB }
        $code3 = { 08 00 4C 00 9E 46 30 FF 5D FB 33 1D 4B 0C 04 D0 FE F5 09 00 }
        $code4 = { 2F 30 FF 35 1C FF 00 13 3A 44 FF 66 01 F5 B7 02 00 00 07 08 }
        $code5 = { 52 04 0C 00 4D 24 FF 03 40 FC 8F 44 FF 02 00 F4 00 2B 4A FF }
        $code6 = { 07 08 00 04 00 52 00 09 FD F4 9B 01 19 78 FF 00 10 63 54 FF }
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_ELF252G058_Mixed : feedback_candidate elf heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "ELF group 58 in Malware2025_2 with 6 separated byte fragments shared by reviewed files"
    strings:
        $body1 = { 47 FE D5 50 F3 73 04 A3 10 74 00 45 60 FF DB 16 BA BB E4 5B }
        $body2 = { A2 82 98 15 12 52 0B 2C E3 38 4C 28 CC 2B 87 AF 97 1A 60 6F }
        $body3 = { 8A 9B 41 06 1C C8 30 AF B5 5A 02 3A 96 13 B4 EF B3 F3 B2 DE }
        $body4 = { B4 01 58 34 73 EC 4F A7 54 27 4B C0 02 D7 C1 C5 AF CD 37 E7 }
        $body5 = { 03 5B 75 5E DF 44 DB 65 58 B5 B6 11 FD BB A4 C3 CF 04 0F 74 }
        $body6 = { 13 6F 83 88 EF 6A 60 04 DC AE 1B AF A2 DB 24 40 31 10 BE F3 }
    condition:
        filesize >= 256 and filesize <= 48MB and uint32(0) == 0x464c457f and all of them
}

rule Archive_Feature_ELF23G060_Dakkatoni : feedback_candidate elf heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "ELF group 60 in Malware2023 with 6 separated byte fragments shared by reviewed files"
    strings:
        $body1 = { 37 8F 44 2F 17 FB 07 9A 1D 9B 5F 47 02 AE 82 03 97 3F B6 84 }
        $body2 = { AF 69 9A A6 DA DB DC DD DE 47 2D 61 49 75 0B DF A7 63 71 FE }
        $body3 = { 43 C1 50 30 56 BF 25 27 0B 62 B8 84 C0 3B D3 9F 9A A6 69 BA }
        $body4 = { 00 40 88 90 0B 64 59 6F CA A8 A0 61 EA 99 A7 B8 33 DE F7 AF }
        $body5 = { 58 06 11 D1 00 17 4F 02 4E 37 49 5B F9 8D AA 48 B3 09 10 42 }
        $body6 = { D3 54 5F 15 DA D5 81 D7 2F 26 47 7F 52 B1 F0 1E 87 BF FB C8 }
    condition:
        filesize >= 256 and filesize <= 48MB and uint32(0) == 0x464c457f and all of them
}

rule Archive_Feature_LNK24G051_LNKAgent : feedback_candidate lnk heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "LNK group 51 in Malware2024 with 6 separated byte fragments shared by reviewed files"
    strings:
        $body1 = { 40 E1 7A 46 8E 78 81 22 A1 63 4B F6 DC 3A 71 DA D3 EE EB 11 }
        $body2 = { 57 69 6E 64 6F 77 73 00 40 00 09 00 04 00 EF BE 87 4F 77 48 }
        $body3 = { 00 3D DB A6 0D 69 6B 75 4F AD B3 93 D6 70 04 CA 96 00 00 00 }
        $body4 = { 77 73 5C 53 79 73 74 65 6D 33 32 5C 6D 73 69 65 78 65 63 2E }
        $body5 = { 00 31 53 50 53 30 F1 25 B7 EF 47 1A 10 A5 F1 02 60 8C 9E EB }
        $body6 = { 62 00 32 00 00 10 01 00 87 4F 37 49 20 00 6D 73 69 65 78 65 }
    condition:
        filesize >= 256 and filesize <= 48MB and uint32(0) == 0x4c and uint32(4) == 0x00021401 and all of them
}

rule Archive_Feature_ELF251G053_Mixed : feedback_candidate elf heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "ELF group 53 in Malware2025_1 with 6 separated byte fragments shared by reviewed files"
    strings:
        $body1 = { 08 EB 6D 48 89 D8 4A 8D 54 35 00 4C 29 F0 49 83 CE 01 48 89 }
        $body2 = { 61 10 49 89 C0 49 83 E0 FE A8 01 4A 8D 34 01 4C 8B 5E 08 75 }
        $body3 = { 83 FA 04 7E 9B 48 85 F6 B8 01 00 00 00 74 09 41 0F C8 44 89 }
        $body4 = { C1 F8 02 48 8D 04 80 8D 04 01 89 42 FC 8B 47 FC 41 B8 05 00 }
        $body5 = { D2 74 0B 40 88 31 48 FF C1 48 FF CA 75 F5 48 89 F8 C3 66 66 }
        $body6 = { E8 44 0C 00 00 E9 E6 00 00 00 48 8B 5D 08 48 8B 55 18 48 83 }
    condition:
        filesize >= 256 and filesize <= 48MB and uint32(0) == 0x464c457f and all of them
}

rule Archive_Feature_ELF24G052_Mirai : feedback_candidate elf heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "ELF group 52 in Malware2024 with 6 separated byte fragments shared by reviewed files"
    strings:
        $body1 = { 51 13 64 23 65 15 D1 0B 41 09 00 E9 52 01 72 29 1E E3 62 F8 }
        $body2 = { EC 31 1F 51 23 64 33 65 13 66 1E E7 14 D1 0B 41 09 00 08 20 }
        $body3 = { 18 21 F4 8F FF 71 73 60 1F C9 03 61 02 A0 09 41 32 22 04 72 }
        $body4 = { E6 2F 22 4F 14 93 F3 6E 33 60 10 C3 82 E1 16 30 03 63 06 8F }
        $body5 = { 78 0F 8F 11 49 37 D0 0B 40 50 E4 08 20 E7 8D 03 6C 00 E1 12 }
        $body6 = { F0 E1 23 60 19 20 05 CB 02 23 E3 61 D0 71 1F 53 32 62 4D 91 }
    condition:
        filesize >= 256 and filesize <= 48MB and uint32(0) == 0x464c457f and all of them
}

rule Archive_Feature_ELF251G056_Mirai : feedback_candidate elf heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "ELF group 56 in Malware2025_1 with 6 separated byte fragments shared by reviewed files"
    strings:
        $body1 = { 30 20 28 63 6F 6D 70 61 74 69 62 6C 65 3B 20 4D 53 49 45 20 }
        $body2 = { 2F 35 33 37 2E 33 36 20 28 4B 48 54 4D 4C 2C 20 6C 69 6B 65 }
        $body3 = { 4E 54 20 36 2E 31 3B 20 72 76 3A 32 2E 32 29 20 47 65 63 6B }
        $body4 = { 4E 6F 20 6C 6F 63 6B 73 20 61 76 61 69 6C 61 62 6C 65 00 46 }
        $body5 = { 20 62 79 20 70 72 6F 74 6F 63 6F 6C 00 41 64 64 72 65 73 73 }
        $body6 = { 66 67 65 74 73 2E 63 00 66 66 6C 75 73 68 5F 75 6E 6C 6F 63 }
    condition:
        filesize >= 256 and filesize <= 48MB and uint32(0) == 0x464c457f and all of them
}

rule Archive_Feature_ELF24G053_Mirai : feedback_candidate elf heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "ELF group 53 in Malware2024 with 6 separated byte fragments shared by reviewed files"
    strings:
        $body1 = { FF FF 39 C3 7F 11 48 63 44 24 0C 49 63 D6 8B 54 94 40 41 89 }
        $body2 = { 1F EB 54 89 F8 89 F2 29 F0 F7 DA FF C6 48 98 48 03 44 24 18 }
        $body3 = { D8 5B C3 90 55 53 89 FB 48 81 EC 48 01 00 00 48 83 FE FF 0F }
        $body4 = { 48 63 D0 0F B6 45 09 83 C1 04 49 8D 14 14 88 02 8B 45 08 88 }
        $body5 = { 38 36 5F 36 34 2F 73 74 72 70 62 72 6B 2E 53 00 6C 69 62 63 }
        $body6 = { 85 78 EF FF FF C9 C3 55 48 89 E5 48 83 EC 20 48 89 7D E8 C7 }
    condition:
        filesize >= 256 and filesize <= 48MB and uint32(0) == 0x464c457f and all of them
}

rule Archive_Feature_ELF251G057_Mixed : feedback_candidate elf heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "ELF group 57 in Malware2025_1 with 6 separated byte fragments shared by reviewed files"
    strings:
        $body1 = { 20 4D 53 49 45 20 39 2E 30 3B 20 57 69 6E 64 6F 77 73 20 4E }
        $body2 = { 54 4D 4C 2C 20 6C 69 6B 65 20 47 65 63 6B 6F 29 20 43 68 72 }
        $body3 = { 4B 69 74 2F 36 30 30 2E 31 2E 34 20 28 4B 48 54 4D 4C 2C 20 }
        $body4 = { 6F 6F 20 6D 61 6E 79 20 6C 69 6E 6B 73 00 42 72 6F 6B 65 6E }
        $body5 = { 65 64 20 62 79 20 70 72 6F 74 6F 63 6F 6C 00 41 64 64 72 65 }
        $body6 = { 63 61 74 69 6F 6E 20 65 72 72 6F 72 20 6F 6E 20 73 65 6E 64 }
    condition:
        filesize >= 256 and filesize <= 48MB and uint32(0) == 0x464c457f and all of them
}

rule Archive_Feature_ELF251G058_Mixed : feedback_candidate elf heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "ELF group 58 in Malware2025_1 with 6 separated byte fragments shared by reviewed files"
    strings:
        $body1 = { 6E EC 38 20 E2 03 A0 00 E3 08 41 8C 31 32 21 FF 72 11 42 F9 }
        $body2 = { FF 88 83 62 F5 8F 08 42 0D D1 12 61 18 21 01 89 0B 41 09 00 }
        $body3 = { A0 01 28 2C 91 18 23 03 89 16 D0 17 D4 0B 40 09 00 82 52 83 }
        $body4 = { 0C 31 13 64 03 E5 36 D1 0B 41 09 00 5E 91 5B 92 EC 32 2C 31 }
        $body5 = { 01 8B 4B A1 09 00 0D 91 EC 31 1F 51 06 71 11 61 1D 61 13 64 }
        $body6 = { 2F 22 4F 14 93 F3 6E 33 60 12 C3 82 E1 16 30 03 63 06 8F 03 }
    condition:
        filesize >= 256 and filesize <= 48MB and uint32(0) == 0x464c457f and all of them
}

rule Archive_Feature_ELF251G061_Mixed : feedback_candidate elf heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "ELF group 61 in Malware2025_1 with 6 separated byte fragments shared by reviewed files"
    strings:
        $body1 = { 07 24 09 F8 20 03 01 00 31 26 10 00 BC 8F F5 FF 32 16 04 00 }
        $body2 = { 20 02 11 00 06 24 FF FF 07 34 09 F8 20 03 21 A0 40 00 18 00 }
        $body3 = { A3 8F FF 00 04 3C 24 28 04 02 40 21 03 00 C0 18 03 00 23 20 }
        $body4 = { 21 30 A0 02 21 38 80 02 09 F8 20 03 10 00 40 A6 20 00 A3 8F }
        $body5 = { 07 00 06 24 FF FF 07 34 09 F8 20 03 21 A8 40 00 18 00 BC 8F }
        $body6 = { C0 10 21 10 D1 00 1C 00 44 80 3A 00 03 24 F2 FF 83 14 3E 00 }
    condition:
        filesize >= 256 and filesize <= 48MB and uint32(0) == 0x464c457f and all of them
}
