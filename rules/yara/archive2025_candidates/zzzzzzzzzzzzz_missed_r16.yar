rule Archive_Feature_WalletDocumentUpload : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Wallet, browser key database and Discord storage references with DPAPI and document upload"
    strings:
        $wallet = "wallet.dat" ascii wide nocase
        $firefox = "key4.db" ascii wide nocase
        $chat = "Discord\\Local Storage" ascii wide nocase
        $decrypt = "CryptUnprotectData" ascii wide nocase
        $api = "/sendDocument" ascii wide nocase
        $upload = "UploadData" ascii wide nocase
        $screen = "CopyFromScreen" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_BrowserPasswordStaging : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Explicit password theft marker with Chromium login store, password dump, screen capture and multipart content"
    strings:
        $steal = "StealPasswords" ascii wide nocase
        $db = "Login Data" ascii wide nocase
        $state = "Local State" ascii wide nocase
        $output = "passwords.txt" ascii wide nocase
        $screen = "CopyFromScreen" ascii wide nocase
        $form = "Content-Disposition" ascii wide nocase
        $service = "discordapp.com/api/v" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_DualBrowserGrabHook : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Chrome and Firefox grabber names with decryption, keylogger, FTP client and remote thread markers"
    strings:
        $chrome = "GrabChrome" ascii wide nocase
        $firefox = "GrabFirefox" ascii wide nocase
        $decrypt = "CryptUnprotectData" ascii wide nocase
        $keys = "Keylogger" ascii wide nocase
        $ftp = "FileZilla" ascii wide nocase
        $thread = "CreateRemoteThread" ascii wide nocase
        $state = "GetAsyncKeyState" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_TokenCardCollector : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Discord token and browser password fields with card, keylogger and upload markers"
    strings:
        $token = "DiscordTokens" ascii wide nocase
        $chat = "Discord\\Local Storage" ascii wide nocase
        $db = "password_value" ascii wide nocase
        $cards = "credit cards" ascii wide nocase
        $keys = "Keylogger" ascii wide nocase
        $upload = "UploadFile" ascii wide nocase
        $screen = "Screenshot" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_RemoteKeylogRansom : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Keylogger controls, desktop capture, ransomware and boot configuration references with TCP and autorun"
    strings:
        $start = "StartKeylogger" ascii wide nocase
        $stop = "StopKeylogger" ascii wide nocase
        $screen = "CopyFromScreen" ascii wide nocase
        $remote = "RemoteDesktop" ascii wide nocase
        $ransom = "Ransomware" ascii wide nocase
        $boot = "BCDEdit" ascii wide nocase
        $socket = "TcpClient" ascii wide nocase
        $autorun = "CurrentVersion\\Run" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_MailHookCapture : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Keylogger and keyboard hook references with desktop capture, SMTP credentials and attachments"
    strings:
        $keys = "Keylogger" ascii wide nocase
        $hook = "SetWindowsHookEx" ascii wide nocase
        $event = "KeyDown" ascii wide nocase
        $screen = "CopyFromScreen" ascii wide nocase
        $mail = "SmtpClient" ascii wide nocase
        $auth = "NetworkCredential" ascii wide nocase
        $file = "Attachment" ascii wide nocase
        $message = "MailMessage" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_BrowserWebhookCapture : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Chromium and Firefox data paths with screen capture and Discord multipart webhook markers"
    strings:
        $db = "Login Data" ascii wide nocase
        $browser = "Chrome\\user data" ascii wide nocase
        $firefox = "Mozilla\\Firefox" ascii wide nocase
        $level = "Local Storage\\leveldb" ascii wide nocase
        $screen = "CopyFromScreen" ascii wide nocase
        $service = "discord.com/api/webhooks/" ascii wide nocase
        $form = "multipart/form-data" ascii wide nocase
        $field = "Content-Disposition" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_TaskDdosClient : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "DDoS start marker with scheduled logon, background process and download code"
    strings:
        $attack = "StartDDos" ascii wide nocase
        $task = "schtasks" ascii wide nocase
        $trigger = "/sc onlogon" ascii wide nocase
        $taskname = "/TN " ascii wide nocase
        $fetch = "DownloadString" ascii wide nocase
        $download = "DownloadFile" ascii wide nocase
        $hidden = "CreateNoWindow" ascii wide nocase
        $process = "ProcessStartInfo" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_HollowingDebugProject : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "ProcessHollowing debug artifact with anti-debug marker and process replacement API sequence components"
    strings:
        $project = "ProcessHollowing.pdb" ascii wide nocase
        $guard = "AntiDebug" ascii wide nocase
        $debug = "IsDebuggerPresent" ascii wide nocase
        $create = "CreateProcessA" ascii wide nocase
        $remove = "NtUnmapViewOfSection" ascii wide nocase
        $alloc = "VirtualAllocEx" ascii wide nocase
        $write = "WriteProcessMemory" ascii wide nocase
        $context = "SetThreadContext" ascii wide nocase
        $resume = "ResumeThread" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 48MB and pe.is_pe and all of them
}

rule Archive_Feature_VbaAutoRemoteThread : feedback_candidate script heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "VBA auto entry with native declarations for remote allocation, memory write and thread creation"
    strings:
        $entry = "Sub Auto_Open" ascii wide nocase
        $sub = "End Sub" ascii wide nocase
        $vba = "#If VBA7" ascii wide nocase
        $declare = "Declare PtrSafe" ascii wide nocase
        $lib = "Lib \"kernel32\"" ascii wide nocase
        $process = "CreateProcessA" ascii wide nocase
        $alloc = "VirtualAllocEx" ascii wide nocase
        $write = "WriteProcessMemory" ascii wide nocase
        $thread = "CreateRemoteThread" ascii wide nocase
        $document = "ThisDocument" ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 128KB and uint16(0) != 0x5a4d and uint32(0) != 0x46445025 and all of them
}

rule Archive_Feature_TokenBillingWebhook : feedback_candidate script heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Token collection routine with browser LevelDB, Discord account and billing endpoints and a webhook"
    strings:
        $function = "gettokens(" ascii wide nocase
        $store = "Local Storage" ascii wide nocase
        $db = "leveldb" ascii wide nocase
        $browser = "BraveSoftware" ascii wide nocase
        $auth = "Authorization" ascii wide nocase
        $me = "users/@me" ascii wide nocase
        $billing = "billing/payment-sources" ascii wide nocase
        $hook = "discord.com/api/webhooks/" ascii wide nocase
        $label = "grabber" ascii wide nocase
        $language = "import " ascii wide nocase
    condition:
        filesize >= 256 and filesize <= 128KB and uint16(0) != 0x5a4d and uint32(0) != 0x46445025 and all of them
}
