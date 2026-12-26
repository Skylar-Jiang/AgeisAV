rule Archive_Feature_VoidWininitDownload : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE containing a VOID debug path, a Wininit startup task and an executable Discord attachment"
    strings:
        $project = "\\VOID\\VOID\\obj\\Debug\\VOID.pdb" ascii wide
        $task = "schtasks.exe /Create /TN wininit /ru SYSTEM /SC ONSTART /TR" ascii wide
        $cdn = "https://cdn.discordapp.com/attachments/" ascii wide
        $file = "/Swirly.exe" ascii wide
        $download = "DownloadFile" ascii wide
    condition:
        filesize >= 256 and filesize <= 48MB and uint16(0) == 0x5a4d and all of them
}

rule Archive_Feature_ReflectiveKeyLogLoader : feedback_candidate pe heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PE with distinctive reflective project, keylog marker and loader command template"
    strings:
        $project = "Reflective  Dll Injection_dll" ascii wide
        $log = "KeyLog" ascii wide
        $stage = "LdrLoadShellcode" ascii wide
        $host = "rundll32.exe" ascii wide
        $arg = "BypassUAC %s" ascii wide
    condition:
        filesize >= 256 and filesize <= 48MB and uint16(0) == 0x5a4d and all of them
}

rule Archive_Feature_WifiGrabMailTemplate : feedback_candidate script heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "PowerShell saved wireless password report and credentialed email template"
    strings:
        $subject = "Wifi Password Grabber - " ascii
        $body = "All the wifi passwords that are saved to " ascii
        $comment = "Get all saved wifi password" ascii
        $mailer = "-UseSsl -Credential" ascii
        $type = "System.Management.Automation.PSCred" ascii
    condition:
        filesize >= 256 and filesize <= 48MB and all of them
}

rule Archive_Feature_DiscordMessageWebhookTemplate : feedback_candidate script heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Script combining account relationships, message API, machine UUID and external webhook markers"
    strings:
        $friends = "discordapp.com/api/v6/users/@me/relationships" ascii
        $channels = "discordapp.com/api/v6/users/@me/channels" ascii
        $message = "discordapp.com/api/v6/channels/{chat_id}/messages" ascii
        $hook = "WEBHOOK_URL = " ascii
        $api = "discord.com/api/webhooks/" ascii
        $uuid = "wmic csproduct get uuid" ascii
        $request = "urlopen(Request(" ascii
    condition:
        filesize >= 256 and filesize <= 48MB and all of them
}

rule Archive_Feature_EncodedMailboxTimer : feedback_candidate script heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Escaped mailbox settings title, password field and encoded countdown layout"
    strings:
        $title = "%3Ctitle%3E%u7535%u5B50%u90AE%u4EF6%u8BBE%u7F6E" ascii
        $timer = "%3Cdiv%20id%3D%22hms%22%3E" ascii
        $field = "name%3D%22password%22%20type%3D%22password%22" ascii
        $decode = "document.write(unescape(" ascii
    condition:
        filesize >= 256 and filesize <= 48MB and all of them and
        #decode >= 3
}

rule Archive_Feature_ShippingDocumentLogin : feedback_candidate script heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Shipment document lure with branded tracking icon and scripted email password modal"
    strings:
        $icon = "maersk.com/tracking/img/fav-icons/maeu.ico" ascii
        $brand = "assets.maerskline.com/integrated-global-nav/" ascii
        $lure = "Your Shipment documents is ready for download" ascii
        $email = "Enter Email Password" ascii
        $field = "type=\"password\" id=\"fname\" name=\"passwd\"" ascii
        $dialog = "document.write(unescape('<form class=\"modal-content animate\"" ascii
    condition:
        filesize >= 256 and filesize <= 48MB and all of them
}

rule Archive_Feature_PdfGameGeneratorCluster : feedback_candidate pdf heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Repeated gaming-generator app URL with numerous game-themed document links"
    strings:
        $target = "://gaminggenerator.org/app/431946152/" ascii
        $link = "/Subtype /Link" ascii
        $action = "/S /URI" ascii
        $doc = "/images/" ascii
        $term = "robux" ascii
        $suffix = ".pdf)" ascii
    condition:
        filesize >= 256 and filesize <= 48MB and uint32(0) == 0x46445025 and uint8(4) == 0x2d and all of them and
        #target >= 2 and #link >= 15 and #action >= 15 and #doc >= 8 and #term >= 4 and #suffix >= 8
}
