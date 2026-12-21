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
