rule Archive_Feature_ElfWatchdogFetch : feedback_candidate elf heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "ELF with two watchdog paths, network process discovery, BusyBox download and forced permission changes"
    strings:
        $s1_dev_misc_watchdog = "/dev/misc/watchdog" ascii wide nocase
        $s2_dev_watchdog = "/dev/watchdog" ascii wide nocase
        $s3_proc_net_tcp = "/proc/net/tcp" ascii wide nocase
        $s4_busybox_wget = "busybox wget" ascii wide nocase
        $s5_chmod_777 = "chmod 777" ascii wide nocase
        $s6_killall = "killall" ascii wide nocase
        $s7_curl = "curl -" ascii wide nocase
        $s8_wget_http = "wget http" ascii wide nocase
        $s9_bin_busybox = "/bin/busybox" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and uint32(0) == 0x464c457f and all of them
}

rule Archive_Feature_ElfBotCommandFetch : feedback_candidate elf heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "ELF bot command dispatcher with bot suppression, credential fields and download strings"
    strings:
        $s1_botkiller = "BotKiller" ascii wide nocase
        $s2_mutex = "Mutex" ascii wide nocase
        $s3_botnet = "botnet" ascii wide nocase
        $s4_processcmd = "ProcessCmd" ascii wide nocase
        $s5_passwords = "Passwords" ascii wide nocase
        $s6_chmod_777 = "chmod 777" ascii wide nocase
        $s7_proc_cpuinfo = "/proc/cpuinfo" ascii wide nocase
        $s8_wget_http = "wget http" ascii wide nocase
        $s9_bin_sh = "/bin/sh" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and uint32(0) == 0x464c457f and all of them
}

rule Archive_Feature_MultiStoreGrabLoader : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "File and token collection with wallet, FTP site, browser storage and RunPE references"
    strings:
        $s1_filegrabber = "FileGrabber" ascii wide nocase
        $s2_gettokens = "GetTokens" ascii wide nocase
        $s3_wallets = "Wallets" ascii wide nocase
        $s4_filezilla = "FileZilla" ascii wide nocase
        $s5_discord_local_storage = "Discord\\Local Storage" ascii wide nocase
        $s6_encrypted_key = "encrypted_key" ascii wide nocase
        $s7_runpe = "RunPE" ascii wide nocase
        $s8_copyfromscreen = "CopyFromScreen" ascii wide nocase
        $s9_downloadandexecute = "DownloadAndExecute" ascii wide nocase
        $s10_shadowcopy = "shadowcopy" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_HookBotReport : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Form grabber reports with keyboard hooks, webcam capture, bot suppression and flood references"
    strings:
        $s1_form_grabber = "FORM_GRABBER" ascii wide nocase
        $s2_passwords_report = "PASSWORDS_REPORT" ascii wide nocase
        $s3_setwindowshookex = "SETWINDOWSHOOKEX" ascii wide nocase
        $s4_getasynckeystate = "GETASYNCKEYSTATE" ascii wide nocase
        $s5_webcamcapture = "WEBCAMCAPTURE" ascii wide nocase
        $s6_botkiller = "BOTKILLER" ascii wide nocase
        $s7_ddos = "DDOS" ascii wide nocase
        $s8_multipart_form_data = "MULTIPART/FORM-DATA" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_RansomTaskPolicy : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Ransomware label with file encryption, Task Manager restriction and shell references"
    strings:
        $s1_ransomware = "Ransomware" ascii wide nocase
        $s2_fileencrypt = "FileEncrypt" ascii wide nocase
        $s3_encryptfile = "EncryptFile" ascii wide nocase
        $s4_createencryptor = "CreateEncryptor" ascii wide nocase
        $s5_rijndaelmanaged = "RijndaelManaged" ascii wide nocase
        $s6_disabletaskmgr = "DisableTaskMgr" ascii wide nocase
        $s7_currentversion_policies = "CurrentVersion\\Policies" ascii wide nocase
        $s8_explorer_exe = "explorer.exe" ascii wide nocase
        $s9_corexemain = "_CorExeMain" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_WalletClipUpload : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Wallet and browser data with clipboard manipulation, decryption, screen capture and upload"
    strings:
        $s1_clipper = "Clipper" ascii wide nocase
        $s2_stealer = "stealer" ascii wide nocase
        $s3_wallet_dat = "wallet.dat" ascii wide nocase
        $s4_cryptunprotectdata = "CryptUnprotectData" ascii wide nocase
        $s5_copyfromscreen = "CopyFromScreen" ascii wide nocase
        $s6_login_data = "Login Data" ascii wide nocase
        $s7_setclipboard = "SetClipboard" ascii wide nocase
        $s8_uploadfile = "UploadFile" ascii wide nocase
        $s9_recentservers_xml = "recentservers.xml" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_RatAnalysisTask : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "RAT client marker with anti-analysis, scan interface, logon task and socket references"
    strings:
        $s1_dcrat = "DcRat" ascii wide nocase
        $s2_antianalysis = "AntiAnalysis" ascii wide nocase
        $s3_antiprocess = "AntiProcess" ascii wide nocase
        $s4_amsiscanbuffer = "AmsiScanBuffer" ascii wide nocase
        $s5_sc_onlogon = "/sc onlogon" ascii wide nocase
        $s6_clientsocket = "ClientSocket" ascii wide nocase
        $s7_networkstream = "NetworkStream" ascii wide nocase
        $s8_currentversion_run = "CurrentVersion\\Run" ascii wide nocase
        $s9_createnowindow = "CreateNoWindow" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_ShadowCatalogRansom : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Encrypted files notice with directory encryption, shadow removal and recovery suppression"
    strings:
        $s1_your_files_have_been_encrypted = "your files have been encrypted" ascii wide nocase
        $s2_encryptdirectory = "EncryptDirectory" ascii wide nocase
        $s3_createencryptor = "CreateEncryptor" ascii wide nocase
        $s4_vssadmin_delete_shadows = "vssadmin delete shadows" ascii wide nocase
        $s5_wmic_shadowcopy_delete = "wmic shadowcopy delete" ascii wide nocase
        $s6_recoveryenabled_no = "recoveryenabled no" ascii wide nocase
        $s7_ignoreallfailures = "ignoreallfailures" ascii wide nocase
        $s8_wbadmin_delete = "wbadmin delete" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_LogHookPasswordBot : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Log upload, browser credential fields, key hooks and bot functions"
    strings:
        $s1_sendlogs = "SENDLOGS" ascii wide nocase
        $s2_password_value = "PASSWORD_VALUE" ascii wide nocase
        $s3_cryptunprotectdata = "CRYPTUNPROTECTDATA" ascii wide nocase
        $s4_setwindowshookex = "SETWINDOWSHOOKEX" ascii wide nocase
        $s5_keylogger = "KEYLOGGER" ascii wide nocase
        $s6_botkiller = "BOTKILLER" ascii wide nocase
        $s7_runpe = "RUNPE" ascii wide nocase
        $s8_antivm = "ANTIVM" ascii wide nocase
        $s9_uploadstring = "UPLOADSTRING" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_WebhookBrowserDumps : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Browser login store and encryption key with password and cookie dump files and multipart webhook"
    strings:
        $s1_passwords_txt = "passwords.txt" ascii wide nocase
        $s2_cookies_txt = "cookies.txt" ascii wide nocase
        $s3_login_data = "Login Data" ascii wide nocase
        $s4_encrypted_key = "encrypted_key" ascii wide nocase
        $s5_local_storage_leveldb = "Local Storage\\leveldb" ascii wide nocase
        $s6_discord_com_api_webhooks = "discord.com/api/webhooks/" ascii wide nocase
        $s7_multipart_form_data = "multipart/form-data" ascii wide nocase
        $s8_copyfromscreen = "CopyFromScreen" ascii wide nocase
        $s9_grabber = "Grabber" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_StealerProtectionTask : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Stealer executable marker with chat token, upload, anti-VM and multiple Defender suppression commands"
    strings:
        $s1_stealer_exe = "Stealer.exe" ascii wide nocase
        $s2_discordtoken = "discordtoken" ascii wide nocase
        $s3_antivm = "AntiVM" ascii wide nocase
        $s4_uploadfile = "UploadFile" ascii wide nocase
        $s5_copyfromscreen = "CopyFromScreen" ascii wide nocase
        $s6_set_mppreference_disablerealtime = "Set-MpPreference -DisableRealtimeMonitoring $true" ascii wide nocase
        $s7_set_mppreference_disablebehavior = "Set-MpPreference -DisableBehaviorMonitoring" ascii wide nocase
        $s8_add_mppreference_exclusionpath = "Add-MpPreference -ExclusionPath" ascii wide nocase
        $s9_tamperprotection = "TamperProtection" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_HookCaptureTransfer : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Keystroke logger with FTP transfer, DDoS marker, Task Manager suppression and remote memory operations"
    strings:
        $s1_keylogger = "Keylogger" ascii wide nocase
        $s2_ftpupload = "FtpUpload" ascii wide nocase
        $s3_ddos = "DDoS" ascii wide nocase
        $s4_disabletaskmgr = "DisableTaskMgr" ascii wide nocase
        $s5_createremotethread = "CreateRemoteThread" ascii wide nocase
        $s6_writeprocessmemory = "WriteProcessMemory" ascii wide nocase
        $s7_ntunmapviewofsection = "NtUnmapViewOfSection" ascii wide nocase
        $s8_uploadfile = "UploadFile" ascii wide nocase
        $s9_grabber = "Grabber" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_ClipperCookieHook : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Clipper and cookie collection with screenshot, browser termination markers, ZIP and webhook"
    strings:
        $s1_clipper = "Clipper" ascii wide nocase
        $s2_getcookies = "GetCookies" ascii wide nocase
        $s3_copyfromscreen = "CopyFromScreen" ascii wide nocase
        $s4_webhookurl = "WebhookURL" ascii wide nocase
        $s5_taskkill = "taskkill" ascii wide nocase
        $s6_f_im = "/F /IM" ascii wide nocase
        $s7_firefox_exe = "Firefox.exe" ascii wide nocase
        $s8_chrome_exe = "Chrome.exe" ascii wide nocase
        $s9_ziparchive = "ZipArchive" ascii wide nocase
        $s10_socks5 = "socks5" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_ReflectiveRemoteCapture : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Orcus and reflective loader markers with suspended process memory replacement, keyboard hook and screenshot upload"
    strings:
        $s1_orcus = "Orcus" ascii wide nocase
        $s2_reflectiveloader = "ReflectiveLoader" ascii wide nocase
        $s3_create_suspended = "CREATE_SUSPENDED" ascii wide nocase
        $s4_ntunmapviewofsection = "NtUnmapViewOfSection" ascii wide nocase
        $s5_ntwritevirtualmemory = "NtWriteVirtualMemory" ascii wide nocase
        $s6_setthreadcontext = "SetThreadContext" ascii wide nocase
        $s7_getasynckeystate = "GetAsyncKeyState" ascii wide nocase
        $s8_setwindowshookex = "SetWindowsHookEx" ascii wide nocase
        $s9_copyfromscreen = "CopyFromScreen" ascii wide nocase
        $s10_uploadfile = "UploadFile" ascii wide nocase
        $s11_sedebugprivilege = "SeDebugPrivilege" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_RemoteCardSandbox : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Remote client and sandbox checks with browser payment data, desktop capture and remote thread markers"
    strings:
        $s1_remoteclient = "RemoteClient" ascii wide nocase
        $s2_issandbox = "IsSandbox" ascii wide nocase
        $s3_getchrome = "GetChrome" ascii wide nocase
        $s4_credit_cards = "credit cards" ascii wide nocase
        $s5_browserdata = "browserdata" ascii wide nocase
        $s6_takescreenshot = "TakeScreenshot" ascii wide nocase
        $s7_document_open = "Document_Open" ascii wide nocase
        $s8_rtlcreateuserthread = "RtlCreateUserThread" ascii wide nocase
        $s9_writeprocessmemory = "WriteProcessMemory" ascii wide nocase
        $s10_ntunmapviewofsection = "NtUnmapViewOfSection" ascii wide nocase
        $s11_desktopcapture = "DesktopCapture" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_VaultStealerUpload : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Stealer marker with vault enumeration, credential retrieval, screenshot and upload methods"
    strings:
        $s1_stealer_exe = "Stealer.exe" ascii wide nocase
        $s2_copyfromscreen = "CopyFromScreen" ascii wide nocase
        $s3_credenumerate = "CredEnumerate" ascii wide nocase
        $s4_vaultenumeratevaults = "VaultEnumerateVaults" ascii wide nocase
        $s5_vaultgetitem = "VaultGetItem" ascii wide nocase
        $s6_uploaddata = "UploadData" ascii wide nocase
        $s7_uploadfile = "UploadFile" ascii wide nocase
        $s8_autofill = "autofill" ascii wide nocase
        $s9_checkremotedebuggerpresent = "CheckRemoteDebuggerPresent" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_VaultHookExclusions : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Keyboard logger, cookie access, vault enumeration and remote writing with Defender exclusion and stealer markers"
    strings:
        $s1_keylogger = "Keylogger" ascii wide nocase
        $s2_stealer = "stealer" ascii wide nocase
        $s3_onion = ".onion" ascii wide nocase
        $s4_credenumerate = "CredEnumerate" ascii wide nocase
        $s5_from_cookies = "FROM cookies" ascii wide nocase
        $s6_cryptunprotectdata = "CryptUnprotectData" ascii wide nocase
        $s7_filezilla = "FileZilla" ascii wide nocase
        $s8_add_mppreference_exclusionpath = "Add-MpPreference -ExclusionPath" ascii wide nocase
        $s9_createremotethread = "CreateRemoteThread" ascii wide nocase
        $s10_writeprocessmemory = "WriteProcessMemory" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_ChromeShellMail : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Chrome data paths, password collector, shellcode and mail upload with debug privileges and autorun"
    strings:
        $s1_getchrome = "GETCHROME" ascii wide nocase
        $s2_chrome_user_data = "CHROME\\USER DATA" ascii wide nocase
        $s3_local_state = "LOCAL STATE" ascii wide nocase
        $s4_passwords = "PASSWORDS" ascii wide nocase
        $s5_shellcode = "SHELLCODE" ascii wide nocase
        $s6_sendmail = "SENDMAIL" ascii wide nocase
        $s7_fileupload = "FILEUPLOAD" ascii wide nocase
        $s8_multipart_form_data = "MULTIPART/FORM-DATA" ascii wide nocase
        $s9_sedebugprivilege = "SEDEBUGPRIVILEGE" ascii wide nocase
        $s10_currentversion_run = "CURRENTVERSION\\RUN" ascii wide nocase
        $s11_hidefile = "HIDEFILE" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_BrowserMailAttachment : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Firefox and Chrome password stores with two decryption APIs, screenshot and mail attachment"
    strings:
        $s1_moz_logins = "moz_logins" ascii wide nocase
        $s2_password_value = "password_value" ascii wide nocase
        $s3_pk11sdr_decrypt = "PK11SDR_Decrypt" ascii wide nocase
        $s4_cryptunprotectdata = "CryptUnprotectData" ascii wide nocase
        $s5_login_data = "Login Data" ascii wide nocase
        $s6_screenshot = "Screenshot" ascii wide nocase
        $s7_smtpclient = "SmtpClient" ascii wide nocase
        $s8_mailmessage = "MailMessage" ascii wide nocase
        $s9_networkcredential = "NetworkCredential" ascii wide nocase
        $s10_attachment = "Attachment" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_BrowserKeyWebhook : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Password database field, multiple browser paths and protected data with debugger check and screenshot webhook"
    strings:
        $s1_password_value = "PASSWORD_VALUE" ascii wide nocase
        $s2_webhookurl = "WEBHOOKURL" ascii wide nocase
        $s3_copyfromscreen = "COPYFROMSCREEN" ascii wide nocase
        $s4_checkremotedebuggerpresent = "CHECKREMOTEDEBUGGERPRESENT" ascii wide nocase
        $s5_local_state = "LOCAL STATE" ascii wide nocase
        $s6_login_data = "LOGIN DATA" ascii wide nocase
        $s7_protecteddata = "PROTECTEDDATA" ascii wide nocase
        $s8_yandexbrowser = "YANDEXBROWSER" ascii wide nocase
        $s9_bravesoftware = "BRAVESOFTWARE" ascii wide nocase
        $s10_chrome_user_data = "CHROME\\USER DATA" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_DualDecryptRemoteLog : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Keylogger and onion markers with Firefox and Windows decryption, desktop capture and remote thread manipulation"
    strings:
        $s1_keylogger = "Keylogger" ascii wide nocase
        $s2_onion = ".onion" ascii wide nocase
        $s3_bitblt = "BitBlt" ascii wide nocase
        $s4_pk11sdr_decrypt = "PK11SDR_Decrypt" ascii wide nocase
        $s5_cryptunprotectdata = "CryptUnprotectData" ascii wide nocase
        $s6_nss_init = "NSS_Init" ascii wide nocase
        $s7_ntwritevirtualmemory = "NtWriteVirtualMemory" ascii wide nocase
        $s8_rtlcreateuserthread = "RtlCreateUserThread" ascii wide nocase
        $s9_createremotethread = "CreateRemoteThread" ascii wide nocase
        $s10_chrome_user_data = "Chrome\\user data" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_HollowingShellContext : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Process replacement project with command shell references and remote thread context operations"
    strings:
        $s1_processhollowing_pdb = "ProcessHollowing.pdb" ascii wide nocase
        $s2_comspec = "comspec" ascii wide nocase
        $s3_cmd_exe = "cmd.exe" ascii wide nocase
        $s4_isdebuggerpresent = "IsDebuggerPresent" ascii wide nocase
        $s5_createprocessa = "CreateProcessA" ascii wide nocase
        $s6_readprocessmemory = "ReadProcessMemory" ascii wide nocase
        $s7_ntunmapviewofsection = "NtUnmapViewOfSection" ascii wide nocase
        $s8_virtualallocex = "VirtualAllocEx" ascii wide nocase
        $s9_writeprocessmemory = "WriteProcessMemory" ascii wide nocase
        $s10_setthreadcontext = "SetThreadContext" ascii wide nocase
        $s11_getthreadcontext = "GetThreadContext" ascii wide nocase
        $s12_resumethread = "ResumeThread" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_TokenWalletFlood : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Token and wallet collector with FTP, browser stores, DDoS and keyboard state markers"
    strings:
        $s1_gettokens = "GetTokens" ascii wide nocase
        $s2_filegrabber = "FileGrabber" ascii wide nocase
        $s3_filezilla = "FileZilla" ascii wide nocase
        $s4_wallets = "Wallets" ascii wide nocase
        $s5_ddos = "DDoS" ascii wide nocase
        $s6_discord_local_storage = "Discord\\Local Storage" ascii wide nocase
        $s7_cookies_sqlite = "Cookies.sqlite" ascii wide nocase
        $s8_downloadandexecute = "DownloadAndExecute" ascii wide nocase
        $s9_getkeyboardstate = "GetKeyboardState" ascii wide nocase
        $s10_getclipboarddata = "GetClipboardData" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}
