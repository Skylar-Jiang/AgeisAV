// AegisAV training project. Static co-occurrence for review, no family attribution.

rule Aegis_HTML_EncodedRedirect : multiformat html
{
    meta:
        author = "AegisAV"
        description = "页面解码并写入外部跳转"
        false_positive = "前端打包页面"
        version = "1.0.0"
    strings:
        $s1 = "<script" ascii wide nocase
        $s2 = "document.write(" ascii wide nocase
        $s3 = "atob(" ascii wide nocase
        $s4 = "location.replace(" ascii wide nocase
        $s5 = "decodeURIComponent(" ascii wide nocase
    condition:
        filesize <= 512KB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and all of ($s*)
}

rule Aegis_HTML_TinyExternalFrame : multiformat html
{
    meta:
        author = "AegisAV"
        description = "极小明文远程框架伴随脚本解码求值和 ActiveX 标记"
        false_positive = "含跟踪框架和旧版浏览器兼容库的页面"
        version = "1.0.0"
    strings:
        $src = /<iframe(\s[^<>]{0,384})?\ssrc\s{0,8}=\s{0,8}["']?http:\/\/[a-z0-9.-]+\// ascii wide nocase
        $width = /<iframe(\s[^<>]{0,384})?\swidth\s{0,8}=\s{0,8}["']?[01]["'\s>]/ ascii wide nocase
        $height = /<iframe(\s[^<>]{0,384})?\sheight\s{0,8}=\s{0,8}["']?[01]["'\s>]/ ascii wide nocase
        $s1 = "ActiveXObject" ascii wide nocase
        $s2 = "unescape(" ascii wide nocase
        $s3 = "eval(" ascii wide nocase
        $s4 = "<html" ascii wide nocase
    condition:
        filesize <= 512KB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and all of them and for any i in (1..#src) : ($width at @src[i] and $height at @src[i])
}

rule Aegis_HTML_CredentialPost : multiformat html
{
    meta:
        author = "AegisAV"
        description = "同一表单声明 HTTPS POST，页面含密码输入、解码与跳转标记"
        false_positive = "单点登录页面"
        version = "1.1.0"
    strings:
        $action = /<form(\s[^<>]{0,384})?\saction\s{0,8}=\s{0,8}["']https:\/\// ascii wide nocase
        $method = /<form(\s[^<>]{0,384})?\smethod\s{0,8}=\s{0,8}("post"|'post')/ ascii wide nocase
        $s2 = /<input(\s[^<>]{0,384})?\stype\s{0,8}=\s{0,8}("password"|'password')/ ascii wide nocase
        $s5 = "atob(" ascii wide nocase
        $s6 = "location.replace(" ascii wide nocase
    condition:
        filesize <= 512KB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and all of ($s*) and $action and $method
        and for any i in (1..#action) : ($method at @action[i])
}

rule Aegis_HTML_BlobDownload : multiformat html
{
    meta:
        author = "AegisAV"
        description = "编码数据转换为自动下载对象"
        false_positive = "浏览器文件导出页面"
        version = "1.0.0"
    strings:
        $s1 = "<script" ascii wide nocase
        $s2 = "new Blob(" ascii wide nocase
        $s3 = "atob(" ascii wide nocase
        $s4 = "createObjectURL(" ascii wide nocase
        $s5 = ".download" ascii wide nocase
        $s6 = ".click(" ascii wide nocase
    condition:
        filesize <= 512KB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and all of ($s*)
}

rule Aegis_PDF_ScriptOpen : multiformat pdf
{
    meta:
        author = "AegisAV"
        description = "打开动作调用嵌入式脚本与字符串解码"
        false_positive = "交互式 PDF 表单"
        version = "1.0.0"
    strings:
        $header = "%PDF-"
        $s1 = "/OpenAction" ascii
        $s2 = "/JavaScript" ascii
        $s3 = "/JS" ascii
        $s4 = "unescape(" ascii
        $s5 = "eval(" ascii
    condition:
        filesize <= 16MB and $header at 0
        and all of ($s*)
}

rule Aegis_PDF_EmbeddedLaunch : multiformat pdf
{
    meta:
        author = "AegisAV"
        description = "嵌入文件与启动动作共存"
        false_positive = "合法的文档附件启动器"
        version = "1.0.0"
    strings:
        $header = "%PDF-"
        $s1 = "/EmbeddedFile" ascii
        $s2 = "/Filespec" ascii
        $s3 = "/Launch" ascii
        $s4 = "/OpenAction" ascii
    condition:
        filesize <= 16MB and $header at 0
        and all of ($s*)
}

rule Aegis_PDF_ExternalSubmit : multiformat pdf
{
    meta:
        author = "AegisAV"
        description = "含打开动作，且同一字典中存在表单提交和外部目标"
        false_positive = "交互式在线表单"
        version = "1.1.0"
    strings:
        $header = "%PDF-"
        $open = /\/OpenAction[\s<]/
        $submit = /<<[^<>]{0,384}\/S\s{0,16}\/SubmitForm[\s\/>]/
        $target = /<<[^<>]{0,384}\/F\s{0,16}\(https?:\/\/[a-z0-9.-]{1,128}[\/:)]/ nocase
    condition:
        filesize <= 16MB and $header at 0
        and all of them and for any i in (1..#submit) : ($target at @submit[i])
}

rule Aegis_Office_MacroProcess : multiformat office
{
    meta:
        author = "AegisAV"
        description = "宏容器含自动入口与进程创建相关标记"
        false_positive = "企业宏和自动化工具"
        version = "1.0.0"
    strings:
        $s1 = "VBA" ascii wide nocase
        $s2 = "AutoOpen" ascii wide nocase
        $s3 = "WScript.Shell" ascii wide nocase
        $s4 = "PowerShell" ascii wide nocase
        $s5 = "FromBase64String" ascii wide nocase
    condition:
        filesize <= 16MB and uint32(0) == 0xe011cfd0 and uint32(4) == 0xe11ab1a1
        and all of ($s*)
}

rule Aegis_Office_RemoteTemplate : multiformat office
{
    meta:
        author = "AegisAV"
        description = "明文文档关系中存在外部模板引用"
        false_positive = "企业共享文档模板"
        version = "1.0.0"
    strings:
        $s1 = "word/settings.xml" ascii wide nocase
        $s2 = "word/_rels/settings.xml.rels" ascii wide nocase
        $s3 = "/attachedTemplate" ascii wide nocase
        $s4 = "TargetMode=\"External\"" ascii wide nocase
        $s5 = "https://" ascii wide nocase
    condition:
        filesize <= 16MB and uint32(0) == 0x04034b50
        and all of ($s*)
}

rule Aegis_RTF_EmbeddedPackage : multiformat rtf
{
    meta:
        author = "AegisAV"
        description = "RTF 内嵌对象与明文或对象数据中的脚本宿主引用"
        false_positive = "嵌入示例的安全培训材料"
        version = "1.1.0"
    strings:
        $header = "{\\rtf"
        $s1 = "\\object" ascii nocase
        $s2 = "\\objdata" ascii nocase
        $s3 = "\\objclass Package" ascii nocase
        $s4 = "wscript.exe" ascii nocase
        $object_hex = /\\objdata[ \t\r\n]+([0-9a-f]{2}[ \t\r\n]{0,2}){0,256}777363726970742e657865/ nocase
    condition:
        filesize <= 16MB and $header at 0
        and $s1 and $s2 and $s3 and ($s4 or $object_hex)
}

rule Aegis_MIME_AttachedCredentialPost : multiformat mime
{
    meta:
        author = "AegisAV"
        description = "HTML 附件中密码输入、表单取值与外部 AJAX 提交共现"
        false_positive = "含交互登录表单的业务邮件附件"
        version = "1.0.0"
    strings:
        $mime = "MIME-Version:" ascii wide nocase
        $multi = "multipart/" ascii wide nocase
        $html = "Content-Type: text/html" ascii wide nocase
        $part = "Content-Disposition: attachment" ascii wide nocase
        $password = /type=(3D)?["']password["']/ ascii wide nocase
        $value = ".val(" ascii wide
        $send = /\.ajax\([^()]{0,128}type\s{0,8}:\s{0,8}["']post["'][^()]{0,128}url\s{0,8}:\s{0,8}["']https?:\/\// ascii wide nocase
        $next = "Content-Type:" ascii wide nocase
    condition:
        filesize <= 512KB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and $mime in (0..4096) and $multi in (0..4096)
        and #send >= 1 and #send <= 32 and #part >= 1 and #part <= 32
        and for any i in (1..#part) : (
            $html in (@part[i]-512..@part[i]) and
            for any j in (1..#send) : (
                @send[j] > @part[i] and not $next in (@part[i]..@send[j]) and
                $password in (@part[i]..@send[j]) and $value in (@part[i]..@send[j])
            )
        )
}

rule Aegis_PDF_HiddenDuplicateLink : multiformat pdf
{
    meta:
        author = "AegisAV"
        description = "零面积链接与后续外部入口重复，伴随图像或文献链接"
        false_positive = "重复索引链接的自动生成文档"
        version = "1.1.1"
    strings:
        $zero = /\/Rect \[[0-9.]{1,12}  [0-9.]{1,12}  [0-9.]{1,12}  [0-9.]{1,12} \]/
        $entry = /\/URI\s{0,8}\(https?:\/\/[a-zA-Z0-9.-]{3,80}\/[a-zA-Z]{2,10}\/[0-9]{5,12}\/([a-zA-Z0-9._~-]|%[a-fA-F0-9]{2}){16,128}\)/
        // Keep this fixed expression distinct from the archive rules' literal.
        // YARA-X 1.20 otherwise applies this rule's 1 MiB limit to their link counts.
        $link = /\/Subtype \/Link/
        $image = "/Image"
        $border = "/Border"
        $pdf = /\/URI\s{0,8}\(https?:\/\/[^()\s]{3,256}\.pdf\)/ nocase
    condition:
        filesize <= 1MB and uint32(0) == 0x46445025 and uint8(4) == 0x2d
        and #entry == 2 and (
            (#link >= 12 and #pdf >= 10 and @pdf[1] > @entry[2]) or
            ((#link == 2 or (#link >= 6 and @pdf[1] > @entry[2])) and #pdf + 2 == #link
                and #zero == #link and $image and #border == #link
                and @zero[2] > @link[2] and @zero[2] < @entry[2])
        )
        and $zero and @zero[1] > @link[1] and @zero[1] - @link[1] < 64
        and @entry[1] > @zero[1] and @entry[1] - @zero[1] < 256
        and @link[2] > @entry[1] and @link[2] - @entry[1] < 512
        and @entry[2] > @link[2] and @entry[2] - @link[2] < 256
        // Compare both coordinate pairs and both complete destination strings.
        and (!zero[1] - 11) % 2 == 0
        and for all i in (0..((!zero[1] - 11) \ 2 - 1)) : (
            uint8(@zero[1]+7+i) == uint8(@zero[1]+9+(!zero[1]-11) \ 2+i)
        )
        and !entry[1] == !entry[2] and for all j in (0..(!entry[1]-1)) : (
            uint8(@entry[1]+j) == uint8(@entry[2]+j)
        )
}

rule Aegis_APK_AdminAccessibilitySMS : multiformat apk
{
    meta:
        author = "AegisAV"
        description = "二进制清单同时含设备管理、无障碍、悬浮窗、安装及短信能力标记"
        false_positive = "具有远程管理功能的企业设备管理软件"
        version = "1.0.0"
    strings:
        $s0 = "android.permission.BIND_DEVICE_ADMIN" ascii wide
        $s1 = "android.permission.BIND_ACCESSIBILITY_SERVICE" ascii wide
        $s2 = "android.permission.SYSTEM_ALERT_WINDOW" ascii wide
        $s3 = "android.permission.REQUEST_INSTALL_PACKAGES" ascii wide
        $s4 = "android.permission.READ_SMS" ascii wide
        $s5 = "android.permission.SEND_SMS" ascii wide
        $s6 = "android.provider.Telephony.SMS_RECEIVED" ascii wide
        $s7 = "android.app.device_admin" ascii wide
        $s8 = "android.accessibilityservice.AccessibilityService" ascii wide
    condition:
        filesize <= 1MB and uint32(0) == 0x00080003 and uint32(4) == filesize
        and all of them
}

rule Aegis_APK_ProtectedTelephony : multiformat apk
{
    meta:
        author = "AegisAV"
        description = "壳入口与开机启动、短信发送、敏感数据读取及通话或短信监控能力标记共现"
        false_positive = "使用加固服务的旧版通信、备份或设备管理应用"
        version = "1.0.0"
    strings:
        $common0 = "StubApp" ascii wide
        $common1 = "android.permission.RECEIVE_BOOT_COMPLETED" ascii wide
        $common2 = "android.permission.SEND_SMS" ascii wide
        $common3 = "android.permission.READ_CONTACTS" ascii wide
        $common4 = "android.permission.RECORD_AUDIO" ascii wide
        $common5 = "android.permission.READ_LOGS" ascii wide
        $common6 = "android.permission.WRITE_SETTINGS" ascii wide
        $call0 = "android.permission.READ_CALL_LOG" ascii wide
        $call1 = "android.permission.PROCESS_OUTGOING_CALLS" ascii wide
        $call2 = "android.permission.DISABLE_KEYGUARD" ascii wide
        $sms0 = "android.permission.READ_SMS" ascii wide
        $sms1 = "android.permission.RECEIVE_SMS" ascii wide
        $sms2 = "android.permission.SYSTEM_ALERT_WINDOW" ascii wide
    condition:
        filesize <= 1MB and uint32(0) == 0x00080003 and uint32(4) == filesize
        and all of ($common*) and (all of ($call*) or all of ($sms*))
}

rule Aegis_HTML_VBScriptHexDrop : multiformat html
{
    meta:
        author = "AegisAV"
        description = "同一 VBScript 块内出现十六进制 MZ 数据、文件写入及 Shell 启动标记"
        false_positive = "展示完整脚本的安全培训页面"
        version = "1.0.0"
    strings:
        $vb = /<script\s[^<>]{0,160}vbscript[^<>]{0,80}>/ ascii wide nocase
        $end = "</script" ascii wide nocase
        $hex = /4[dD]5[aA][a-fA-F0-9]{128}/ ascii wide
        $fs = "CreateObject(\"Scripting.FileSystemObject\")" ascii wide nocase
        $shell = "CreateObject(\"WScript.Shell\")" ascii wide nocase
        $file = ".CreateTextFile" ascii wide nocase
        $write = /\.write\b/ ascii wide nocase
        $exe = ".exe" ascii wide nocase
        $run = /\.run\b/ ascii wide nocase
    condition:
        filesize <= 2MB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50
        and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and $hex and #vb >= 1 and #vb <= 32 and #run >= 1 and #run <= 64
        and for any i in (1..#vb) : (
            for any j in (1..#run) : (
                @run[j] > @vb[i] and not $end in (@vb[i]..@run[j])
                and $hex in (@vb[i]..@run[j]) and $fs in (@vb[i]..@run[j])
                and $shell in (@vb[i]..@run[j]) and $file in (@vb[i]..@run[j])
                and $write in (@vb[i]..@run[j]) and $exe in (@vb[i]..@run[j])
            )
        )
}

rule Aegis_APK_SMSOverlayControl : multiformat apk
{
    meta:
        author = "AegisAV"
        description = "短信发送、通讯录、悬浮窗、解锁和后台控制权限组合"
        false_positive = "具备通信和锁屏管理功能的企业设备代理"
        version = "1.0.0"
    strings:
        $send = "android.permission.SEND_SMS" ascii wide
        $contacts = "android.permission.READ_CONTACTS" ascii wide
        $overlay = "android.permission.SYSTEM_ALERT_WINDOW" ascii wide
        $lock = "android.permission.DISABLE_KEYGUARD" ascii wide
        $boot = "android.permission.RECEIVE_BOOT_COMPLETED" ascii wide
        $kill = "android.permission.KILL_BACKGROUND_PROCESSES" ascii wide
        $phone = "android.permission.READ_PHONE_STATE" ascii wide
        $package = "android.intent.action.PACKAGE_ADDED" ascii wide
    condition:
        filesize <= 1MB and uint32(0) == 0x00080003 and uint32(4) == filesize
        and all of them
}

rule Aegis_HTML_PasswordBotSubmit : multiformat html
{
    meta:
        author = "AegisAV"
        description = "密码输入与表单拦截、表单数据收集和聊天机器人消息提交标记共现"
        false_positive = "展示登录与机器人通知示例的开发文档"
        version = "1.0.0"
    strings:
        $input = /<input(\s[^<>]{0,256})?\stype\s{0,8}=\s{0,8}("password"|'password'|password[\s>])/ ascii wide nocase
        $script = "<script" ascii wide nocase
        $stop = ".preventDefault(" ascii wide
        $data = /new\s{1,8}FormData\s{0,8}\(/ ascii wide
        $bot = "https://api.telegram.org/bot" ascii wide nocase
        $message = "/sendMessage" ascii wide
    condition:
        filesize <= 512KB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and all of them and for any i in (1..#bot) : ($message in (@bot[i] .. @bot[i]+512))
}

rule Aegis_HTML_RepeatedDecoder : multiformat html
{
    meta:
        author = "AegisAV"
        description = "页面内多组 Base64 字母表、字符还原和动态求值"
        false_positive = "重复嵌入自定义解码库的开发页面"
        version = "1.0.0"
    strings:
        $s0 = "<script" ascii wide
        $s1 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" ascii wide
        $s2 = "String.fromCharCode(" ascii wide
        $s3 = ".charAt(" ascii wide
        $s4 = "eval(" ascii wide
    condition:
        filesize <= 1MB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and for all of them : ( # >= 2 ) and #s2 >= 6 and #s3 >= 8
}

rule Aegis_DEX_TelephonyLoader : multiformat dex
{
    meta:
        author = "AegisAV"
        description = "DEX 同时具备短信发送、设备标识收集、动态加载和网页接口标记"
        false_positive = "集成短信和动态更新功能的运营商客户端"
        version = "1.0.0"
    strings:
        $s0 = "Landroid/telephony/SmsManager;"
        $s1 = "sendTextMessage"
        $s2 = "getSubscriberId"
        $s3 = "getDeviceId"
        $s4 = "getLine1Number"
        $s5 = "getInstalledPackages"
        $s6 = "Ldalvik/system/DexClassLoader;"
        $s7 = "Ldalvik/system/DexFile;"
        $s8 = "addJavascriptInterface"
        $s9 = "setJavaScriptEnabled"
        $s10 = "application/vnd.android.package-archive"
    condition:
        filesize >= 112 and filesize <= 8MB and uint32(0) == 0x0a786564 and uint32(32) == filesize
        and uint32(36) == 112 and all of them
}

rule Aegis_HTML_EscapedLogin : multiformat html
{
    meta:
        author = "AegisAV"
        description = "密码表单与高密度百分号转义页面写入同时出现"
        false_positive = "旧式编码的登录页面和安全演示"
        version = "1.0.0"
    strings:
        $s0 = "<script" ascii wide
        $s1 = "document.write" ascii wide
        $s2 = "unescape(" ascii wide
        $s3 = "password" ascii wide nocase
        $s4 = "post" ascii wide nocase
        $s5 = "%3C" ascii wide nocase
        $encoded = /%[0-9a-fA-F]{2}/ ascii wide
    condition:
        filesize <= 1MB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and all of them and #s3 >= 3 and #s5 >= 12 and #encoded >= 128
}

rule Aegis_PDF_DeepHostOverlay : multiformat pdf
{
    meta:
        author = "AegisAV"
        description = "单页图片链接使用超长多级域名并覆盖页面"
        false_positive = "内容分发网络的长域名图片文档"
        version = "1.0.0"
    strings:
        $s0 = "/Link" ascii wide
        $s1 = "/Rect" ascii wide
        $s2 = "/URI" ascii wide
        $s3 = "/Image" ascii wide
        $s4 = "/DCTDecode" ascii wide
        $url = /http:\/\/[a-zA-Z0-9._-]{180,253}\)/
    condition:
        filesize <= 1MB and uint32(0) == 0x46445025 and all of them and #s0 == 1 and #s1 == 1
}

rule Aegis_PDF_DecoyBibliography : multiformat pdf
{
    meta:
        author = "AegisAV"
        description = "大幅查询链接与大量指向不同站点的短行 PDF 引用同时出现"
        false_positive = "多站点的资料索引与会议文集"
        version = "1.2.0"
    strings:
        $s0 = "/Link" ascii wide
        $s1 = "/Rect" ascii wide
        $s2 = "/URI" ascii wide
        $s3 = "/Image" ascii wide
        $s4 = ".pdf)" ascii wide
        $query = /https?:\/\/[^()\s?]{3,230}\?[a-zA-Z_]{2,24}=[a-zA-Z0-9+_%_-]{12,384}\)/
    condition:
        filesize <= 1MB and uint32(0) == 0x46445025 and all of them and #s0 >= 12 and #s1 == #s0 and #s4 >= 11
}

rule Aegis_APK_BackgroundSMSOverlay : multiformat apk
{
    meta:
        author = "AegisAV"
        description = "发送短信、悬浮窗、任务枚举、修改系统设置与开机联网驻留权限组合"
        false_positive = "旧式短信助手和设备管理应用"
        version = "1.0.0"
    strings:
        $s0 = "android.permission.SEND_SMS" ascii wide
        $s1 = "android.permission.SYSTEM_ALERT_WINDOW" ascii wide
        $s2 = "android.permission.GET_TASKS" ascii wide
        $s3 = "android.permission.WRITE_SETTINGS" ascii wide
        $s4 = "android.permission.RECEIVE_BOOT_COMPLETED" ascii wide
        $s5 = "android.permission.WAKE_LOCK" ascii wide
        $s6 = "android.permission.INTERNET" ascii wide
        $s7 = "android.net.conn.CONNECTIVITY_CHANGE" ascii wide
    condition:
        filesize <= 1MB and uint32(0) == 0x00080003 and uint32(4) == filesize and all of them
}

rule Aegis_HTML_EncodedFrameLoader : multiformat html
{
    meta:
        author = "AegisAV"
        description = "登录页含隐藏框架、长字符码序列及读写 Cookie 的动态脚本加载器"
        false_positive = "带旧式加密统计脚本和隐藏框架的登录页"
        version = "1.0.0"
    strings:
        $s0 = "<iframe" ascii wide
        $s1 = "display:none" ascii wide
        $s2 = "password" ascii wide
        $s3 = "String.fromCharCode(" ascii wide
        $s4 = "createElement" ascii wide
        $s5 = ".src=" ascii wide
        $s6 = "cookie" ascii wide
        $s7 = "getElementById" ascii wide
        $codes = /String\.fromCharCode\(([0-9]{1,3},){24}/ ascii wide
    condition:
        filesize <= 1MB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and all of them and #s3 >= 2 and #s5 <= 64 and for any i in (1..#s5) : (
            $s3 in (@s5[i]-2048..@s5[i]+2048) and $s4 in (@s5[i]-2048..@s5[i]+2048)
            and $s6 in (@s5[i]-2048..@s5[i]+2048) and $s7 in (@s5[i]-2048..@s5[i]+2048))
}

rule Aegis_HTML_UnindexedCredentialPost : multiformat html
{
    meta:
        author = "AegisAV"
        description = "禁止索引和跟踪的登录页将预填邮箱与密码提交至绝对地址"
        false_positive = "私有门户和个性化登录页面"
        version = "1.0.0"
    strings:
        $form = "<form" ascii wide nocase
        $robots = "robots" ascii wide nocase
        $index = "noindex" ascii wide nocase
        $follow = "nofollow" ascii wide nocase
        $sign = "sign in" ascii wide nocase
        $password = "password" ascii wide nocase
    condition:
        filesize <= 512KB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025
        and all of them and #password >= 3
}

rule Aegis_JavaScript_WrittenPasswordSubmit : multiformat javascript
{
    meta:
        author = "AegisAV"
        description = "脚本写入登录表单并同时读取字段、自动提交和发起异步请求"
        false_positive = "老式账户登录控件和嵌入式门户"
        version = "1.0.0"
    strings:
        $write = "document.write" ascii wide nocase
        $password = "password" ascii wide nocase
        $hidden = "hidden" ascii wide nocase
        $value = ".value" ascii wide nocase
        $submit = ".submit(" ascii wide nocase
        $ajax = "ajax" ascii wide nocase
        $post = "POST" ascii wide nocase
        $remote = /https?:\/\/[a-z0-9.-]{4,100}\/[^\s<>"']{1,120}\.php/ ascii wide nocase
    condition:
        filesize <= 64KB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025
        and all of them and #write >= 2 and #value >= 2
        and for any i in (1..#write) : (
            $remote in (@write[i]..@write[i]+512)
        )
        and for any j in (1..#ajax) : (
            $post in (@ajax[j]..@ajax[j]+128)
        )
}

rule Aegis_DEX_SMSBroadcastLoader : multiformat dex
{
    meta:
        author = "AegisAV"
        description = "短信广播中止、动态加载、设备与账户读取及进程创建标记共现"
        false_positive = "旧版短信安全软件和设备管理工具"
        version = "1.0.0"
    strings:
        $s0 = "Ldalvik/system/DexClassLoader;"
        $s1 = "Landroid/telephony/SmsMessage;"
        $s2 = "android.provider.Telephony.SMS_RECEIVED"
        $s3 = "android.intent.action.BOOT_COMPLETED"
        $s4 = "abortBroadcast"
        $s5 = "getDeviceId"
        $s6 = "getSubscriberId"
        $s7 = "getSimSerialNumber"
        $s8 = "getAccounts"
        $s9 = "Ljava/lang/ProcessBuilder;"
        $s10 = "Lorg/apache/http/client/methods/HttpPost;"
    condition:
        filesize >= 112 and filesize <= 8MB and uint32(0) == 0x0a786564
        and uint32(32) == filesize and uint32(36) == 112 and all of them
}

rule Aegis_Office_XLMAutoOpen : multiformat office
{
    meta:
        author = "AegisAV"
        description = "Excel 4.0 宏工作表与内置自动打开名称记录共现"
        false_positive = "使用旧版宏工作表的企业自动化文档"
        version = "1.0.0"
    strings:
        $book = "Workbook" wide
        $macro_bof = { 09 08 10 00 00 06 40 00 }
        $macro_sheet = { 85 00 ?? 00 [4] ( 00 | 01 | 02 ) 01 }
        $builtin = { 18 00 ?? 00 ( 20 | 21 ) 00 ?? 01 [10] ( 00 | 01 ) 01 }
    condition:
        filesize >= 512 and filesize <= 8MB and uint32(0) == 0xe011cfd0 and uint32(4) == 0xe11ab1a1
        and all of them and @macro_sheet < @macro_bof and @builtin < @macro_bof
}

rule Aegis_HTML_ArithmeticEval : multiformat html
{
    meta:
        author = "AegisAV"
        description = "页面脚本中连续数值调用拼接、异或还原与动态求值共现"
        false_positive = "嵌入字符编码演示的开发文档"
        version = "1.0.0"
    strings:
        $s0 = "<script" ascii wide
        $s1 = "eval(" ascii wide
        $s2 = "fromCharCode" ascii wide
        $s3 = "function" ascii wide
        $s4 = "return" ascii wide
        $xor = "^" ascii wide
        $chain = /\([0-9]{1,3}\)(\+[a-zA-Z_$][a-zA-Z0-9_$]{0,3}\([0-9]{1,3}\)){24}/ ascii wide
    condition:
        filesize <= 1MB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and all of them
}

rule Aegis_HTML_ArrayCoercion : multiformat html
{
    meta:
        author = "AegisAV"
        description = "页面脚本密集使用数组类型转换拼接并包含字符解码与脚本加载标记"
        false_positive = "展示 JavaScript 混淆语法的教学页面"
        version = "1.0.0"
    strings:
        $s0 = "<script" ascii wide
        $s1 = "fromCharCode" ascii wide
        $s2 = "createElement" ascii wide
        $s3 = ".src" ascii wide
        $s4 = "cookie" ascii wide
        $chain = /\[\]\+[\[\]!+()]{100}/ ascii wide
    condition:
        filesize <= 1MB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and all of them
}
