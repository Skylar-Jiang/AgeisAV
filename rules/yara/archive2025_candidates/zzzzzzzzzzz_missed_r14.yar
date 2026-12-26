rule Archive_Feature_PdfPbwMirrorLinks : feedback_candidate pdf heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Pbw tracking URL with numerous PDF actions and links to multiple document mirrors"
    strings:
        $link = "/Subtype /Link" ascii
        $action = "/S /URI" ascii
        $uri = "/URI (http" ascii
        $image = "/Subtype /Image" ascii
        $route0 = ".ru/pbw?utm_term=" ascii
        $mirror0 = ".pbworks.com/" ascii
        $mirror1 = ".weebly.com/uploads/" ascii
        $mirror2 = "uploads.strikinglycdn.com/files/" ascii
        $mirror3 = "cdn-cms.f-static.net/uploads/" ascii
        $mirror4 = ".filesusr.com/ugd/" ascii
        $mirror5 = "cdn.sqhk.co/" ascii
    condition:
        filesize >= 256 and filesize <= 48MB and
        uint32(0) == 0x46445025 and uint8(4) == 0x2d and
        #link >= 10 and #action >= 10 and #uri >= 10 and
        $image and
        1 of ($route*) and
        2 of ($mirror*)
}

rule Archive_Feature_PdfNumericMirrorLinks : feedback_candidate pdf heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Numeric or AWS tracking route and multi-host PDF link cluster"
    strings:
        $link = "/Subtype /Link" ascii
        $action = "/S /URI" ascii
        $uri = "/URI (http" ascii
        $image = "/Subtype /Image" ascii
        $route0 = ".ru/123?utm_term=" ascii
        $route1 = ".ru/aws?utm_term=" ascii
        $mirror0 = ".pbworks.com/" ascii
        $mirror1 = ".weebly.com/uploads/" ascii
        $mirror2 = "uploads.strikinglycdn.com/files/" ascii
        $mirror3 = "cdn-cms.f-static.net/uploads/" ascii
        $mirror4 = ".filesusr.com/ugd/" ascii
        $mirror5 = "cdn.sqhk.co/" ascii
    condition:
        filesize >= 256 and filesize <= 48MB and
        uint32(0) == 0x46445025 and uint8(4) == 0x2d and
        #link >= 10 and #action >= 10 and #uri >= 10 and
        $image and
        1 of ($route*) and
        2 of ($mirror*)
}

rule Archive_Feature_PdfAwardMirrorLinks : feedback_candidate pdf heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.1.0"
        description = "Award or Wix keyword route with a multi-host PDF link cluster"
    strings:
        $link = "/Subtype /Link" ascii
        $action = "/S /URI" ascii
        $uri = "/URI (http" ascii
        $image = "/Subtype /Image" ascii
        $route0 = ".ru/award?keyword=" ascii
        $route1 = ".ru/wix?keyword=" ascii
        $storage = "/URI (https://s3.amazonaws.com/" ascii
        $mirror0 = ".pbworks.com/" ascii
        $mirror1 = ".weebly.com/uploads/" ascii
        $mirror2 = "uploads.strikinglycdn.com/files/" ascii
        $mirror3 = "cdn-cms.f-static.net/uploads/" ascii
        $mirror4 = ".filesusr.com/ugd/" ascii
        $mirror5 = "cdn.sqhk.co/" ascii
    condition:
        filesize >= 256 and filesize <= 48MB and
        uint32(0) == 0x46445025 and uint8(4) == 0x2d and
        #link >= 10 and #action >= 10 and #uri >= 10 and
        $image and
        1 of ($route*) and
        (2 of ($mirror*) or ($route1 and $mirror1 and #storage >= 3))
}

rule Archive_Feature_PdfGameRewardLinks : feedback_candidate pdf heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.1.0"
        description = "Repeated NetCDN app links with multiple distinct game-specific document suffixes"
    strings:
        $link = "/Subtype /Link" ascii
        $action = "/S /URI" ascii
        $uri = "/URI (http" ascii
        $app0 = "/URI (https://netcdn.tw/app/" ascii
        $app1 = "/URI (https://netcdn.xyz/app/" ascii
        $app2 = "/URI (https://netcdn.co/app/" ascii
        $app3 = "/URI (https://netcdn.online/app/" ascii
        $app4 = "/URI (http://netcdn.tw/app/" ascii
        $app5 = "/URI (http://netcdn.xyz/app/" ascii
        $app6 = "/URI (http://netcdn.co/app/" ascii
        $app7 = "/URI (http://netcdn.online/app/" ascii
        $game0 = "_GM431946152.pdf" ascii
        $game1 = "_GM406889139.pdf" ascii
        $game2 = "_GM479516143.pdf" ascii
    condition:
        filesize >= 256 and filesize <= 48MB and
        uint32(0) == 0x46445025 and uint8(4) == 0x2d and
        #link >= 10 and #action >= 10 and #uri >= 10 and
        (#app0 >= 2 or #app1 >= 2 or #app2 >= 2 or #app3 >= 2 or
         #app4 >= 2 or #app5 >= 2 or #app6 >= 2 or #app7 >= 2) and
        2 of ($game*)
}

rule Archive_Feature_DiscordAccountWebhookScript : feedback_candidate script heuristic
{
    meta:
        author = "AegisAV course integration"
        version = "1.0.0"
        description = "Script literals combine Discord payment and relationship queries, token headers, a machine identifier and webhook submission"
    strings:
        $billing = "discordapp.com/api/v6/users/@me/billing/payment-sources" ascii
        $contacts = "discordapp.com/api/v6/users/@me/relationships" ascii
        $hook = "discord.com/api/webhooks/" ascii
        $headers = "headers=getheaders(token)" ascii
        $uuid = "wmic csproduct get uuid" ascii
        $request = "urlopen(Request(" ascii
    condition:
        filesize >= 256 and filesize <= 48MB and
        all of them
}
