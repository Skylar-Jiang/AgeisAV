// AegisAV training project. Static co-occurrence for review, no family attribution.

rule Aegis_PowerShell_EncodedAssembly : multiformat powershell
{
    meta:
        author = "AegisAV"
        description = "编码数据与程序集反射加载"
        false_positive = "运维部署脚本"
        version = "1.0.0"
    strings:
        $s1 = "[System.Reflection.Assembly]" ascii wide nocase
        $s2 = "::Load(" ascii wide nocase
        $s3 = "FromBase64String(" ascii wide nocase
        $s4 = "GetMethod(" ascii wide nocase
    condition:
        filesize <= 512KB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and all of ($s*)
}

rule Aegis_PowerShell_CompressedEval : multiformat powershell
{
    meta:
        author = "AegisAV"
        description = "压缩流解码与动态求值"
        false_positive = "受信打包器"
        version = "1.0.0"
    strings:
        $s1 = "IO.Compression.GZipStream" ascii wide nocase
        $s2 = "FromBase64String(" ascii wide nocase
        $s3 = "Invoke-Expression" ascii wide nocase
        $s4 = "StreamReader" ascii wide nocase
    condition:
        filesize <= 512KB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and all of ($s*)
}

rule Aegis_PowerShell_HiddenFetch : multiformat powershell
{
    meta:
        author = "AegisAV"
        description = "隐藏窗口与网络内容求值"
        false_positive = "自动化安装程序"
        version = "1.0.0"
    strings:
        $s1 = "-WindowStyle Hidden" ascii wide nocase
        $s2 = "Net.WebClient" ascii wide nocase
        $s3 = "DownloadString(" ascii wide nocase
        $s4 = "Invoke-Expression" ascii wide nocase
    condition:
        filesize <= 512KB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and all of ($s*)
}

rule Aegis_JavaScript_StreamLaunch : multiformat javascript
{
    meta:
        author = "AegisAV"
        description = "脚本对象保存外部内容并调用外壳"
        false_positive = "旧版部署程序"
        version = "1.0.0"
    strings:
        $s1 = "ActiveXObject(" ascii wide
        $s2 = "ADODB.Stream" ascii wide
        $s3 = "XMLHTTP" ascii wide
        $s4 = "SaveToFile" ascii wide
        $s5 = "WScript.Shell" ascii wide
    condition:
        filesize <= 512KB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and all of ($s*)
}

rule Aegis_JavaScript_EncodedEval : multiformat javascript
{
    meta:
        author = "AegisAV"
        description = "独立 eval 调用标记与字符编码转换"
        false_positive = "混淆的前端库"
        version = "1.2.0"
    strings:
        $s1 = /String\.fromCharCode\s{0,8}\(/ ascii wide
        $s2 = /\.charCodeAt\s{0,8}\(/ ascii wide
        $s3 = /\beval\s{0,8}\(/ ascii wide
        $s4 = /\bunescape\s{0,8}\(/ ascii wide
        // Count literal CommonJS lookups separately from dynamic evaluation.
        $lookup = /\beval\s{0,8}\(\s{0,8}["']require(\.resolve\([a-zA-Z_$][a-zA-Z0-9_$]{0,63}\))?["']\s{0,8}\)/ ascii wide
    condition:
        filesize <= 512KB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and all of ($s*) and #s3 > #lookup
}

rule Aegis_JavaScript_ScriptPersistence : multiformat javascript
{
    meta:
        author = "AegisAV"
        description = "脚本宿主、启动项与持久化写入"
        false_positive = "登录自动化脚本"
        version = "1.0.0"
    strings:
        $s1 = "ActiveXObject(" ascii wide
        $s2 = "WScript.Shell" ascii wide
        $s3 = ".RegWrite(" ascii wide
        $s4 = "\\CurrentVersion\\Run" ascii wide
        $s5 = "WScript.ScriptFullName" ascii wide
    condition:
        filesize <= 512KB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and all of ($s*)
}

rule Aegis_VBScript_StreamLaunch : multiformat vbscript
{
    meta:
        author = "AegisAV"
        description = "脚本宿主与外部流保存和启动"
        false_positive = "旧式自动安装脚本"
        version = "1.0.0"
    strings:
        $s1 = "CreateObject(" ascii wide nocase
        $s2 = "ADODB.Stream" ascii wide nocase
        $s3 = "XMLHTTP" ascii wide nocase
        $s4 = "SaveToFile" ascii wide nocase
        $s5 = /WScript\.Shell/ ascii wide nocase
        $s6 = ".Run " ascii wide nocase
    condition:
        filesize <= 512KB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and all of ($s*)
}

rule Aegis_VBScript_DynamicDecode : multiformat vbscript
{
    meta:
        author = "AegisAV"
        description = "脚本解码与动态语句"
        false_positive = "脚本保护工具"
        version = "1.0.0"
    strings:
        $s1 = "ExecuteGlobal " ascii wide nocase
        $s2 = "ChrW(" ascii wide nocase
        $s3 = "Mid(" ascii wide nocase
        $s4 = "WScript." ascii wide nocase
        $s5 = "Replace(" ascii wide nocase
    condition:
        filesize <= 512KB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and all of ($s*)
}

rule Aegis_VBScript_StartupCopy : multiformat vbscript
{
    meta:
        author = "AegisAV"
        description = "脚本复制与启动目录引用"
        false_positive = "受信登录配置脚本"
        version = "1.0.0"
    strings:
        $s1 = "CreateObject(" ascii wide nocase
        $s2 = "FileSystemObject" ascii wide nocase
        $s3 = "SpecialFolders(" ascii wide nocase
        $s4 = "Startup" ascii wide nocase
        $s5 = "WScript.ScriptFullName" ascii wide nocase
        $s6 = "CopyFile" ascii wide nocase
    condition:
        filesize <= 512KB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and all of ($s*)
}

rule Aegis_Batch_RecoveryChanges : multiformat batch
{
    meta:
        author = "AegisAV"
        description = "批处理涉及多项恢复配置修改"
        false_positive = "磁盘维护工具"
        version = "1.0.0"
    strings:
        $s1 = "@echo off" ascii wide nocase
        $s2 = "vssadmin" ascii wide nocase
        $s3 = "shadow" ascii wide nocase
        $s4 = "bcdedit" ascii wide nocase
        $s5 = "recoveryenabled" ascii wide nocase
        $s6 = "wbadmin" ascii wide nocase
    condition:
        filesize <= 512KB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and all of ($s*)
}

rule Aegis_Batch_TransferLaunch : multiformat batch
{
    meta:
        author = "AegisAV"
        description = "批处理同时涉及传输、解码和脚本宿主"
        false_positive = "企业安装工具"
        version = "1.0.0"
    strings:
        $s1 = "@echo off" ascii wide nocase
        $s2 = "certutil" ascii wide nocase
        $s3 = "-decode" ascii wide nocase
        $s4 = "bitsadmin" ascii wide nocase
        $s5 = "wscript.exe" ascii wide nocase
    condition:
        filesize <= 512KB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and all of ($s*)
}

rule Aegis_Python_PackedExec : multiformat python
{
    meta:
        author = "AegisAV"
        description = "压缩封装的 Python 动态代码"
        false_positive = "打包器和教学示例"
        version = "1.0.0"
    strings:
        $s1 = "import marshal" ascii wide
        $s2 = "marshal.loads(" ascii wide
        $s3 = "zlib.decompress(" ascii wide
        $s4 = "b64decode(" ascii wide
        $s5 = "exec(" ascii wide
    condition:
        filesize <= 512KB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and all of ($s*)
}

rule Aegis_Python_BrowserSecrets : multiformat python
{
    meta:
        author = "AegisAV"
        description = "浏览器凭据数据库与本地密钥访问"
        false_positive = "密码迁移工具"
        version = "1.0.0"
    strings:
        $s1 = "import sqlite3" ascii wide
        $s2 = "Login Data" ascii wide
        $s3 = "CryptUnprotectData" ascii wide
        $s4 = "password_value" ascii wide
        $s5 = "Local State" ascii wide
    condition:
        filesize <= 512KB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and all of ($s*)
}

rule Aegis_Python_SocketShell : multiformat python
{
    meta:
        author = "AegisAV"
        description = "网络套接字、文件描述符复制与终端调用"
        false_positive = "远程运维工具"
        version = "1.0.0"
    strings:
        $s1 = "import socket" ascii wide
        $s2 = "os.dup2(" ascii wide
        $s3 = ".fileno()" ascii wide
        $s4 = "pty.spawn(" ascii wide
    condition:
        filesize <= 512KB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and all of ($s*)
}

rule Aegis_Shell_EncodedPipe : multiformat shell
{
    meta:
        author = "AegisAV"
        description = "脚本涉及编码数据流和解释器管道"
        false_positive = "自动化初始化脚本"
        version = "1.0.0"
    strings:
        $s1 = "#!/bin/" ascii wide
        $s2 = "base64" ascii wide
        $s3 = "-d" ascii wide
        $s4 = "| sh" ascii wide
        $s5 = "curl " ascii wide
    condition:
        filesize <= 512KB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and all of ($s*)
}

rule Aegis_JavaScript_ObfuscatedRedirect : multiformat javascript
{
    meta:
        author = "AegisAV"
        description = "密集转义和短函数与 Cookie 访问、字符转换、跳转共现"
        false_positive = "经过混淆的登录跳转或反机器人脚本"
        version = "1.0.0"
    strings:
        $wrapper = "function(){return" ascii wide
        $escape = /\\x[0-9a-fA-F]{2}/ ascii wide
        $cookie = ".cookie" ascii wide
        $convert = "charCodeAt(" ascii wide
        $redirect = "location.replace(" ascii wide
        $window = "window." ascii wide
    condition:
        filesize <= 64KB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and all of them and #wrapper >= 12 and #escape >= 24
}

rule Aegis_JavaScript_HexRequestTail : multiformat javascript
{
    meta:
        author = "AegisAV"
        description = "脚本末尾集中出现十六进制索引数值解码和网络请求"
        false_positive = "受保护的前端通信库"
        version = "1.0.0"
    strings:
        $s0 = "XMLHttpRequest" ascii wide
        $s1 = "function(" ascii wide
        $decode = /parseInt\([^)]{0,60}0x[0-9a-fA-F]+/ ascii wide
    condition:
        filesize <= 1MB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and filesize >= 4096 and $s0 in (filesize-4096..filesize) and #s1 in (filesize-4096..filesize) >= 4
        and #decode in (filesize-4096..filesize) >= 8
}

rule Aegis_JavaScript_CookieExecutableRedirect : multiformat javascript
{
    meta:
        author = "AegisAV"
        description = "脚本末尾同时读写 Cookie、请求远程响应并跳转到可执行文件相关地址"
        false_positive = "带 Cookie 和下载统计的安装程序页面"
        version = "1.0.0"
    strings:
        $s0 = "document.cookie" ascii wide
        $s1 = "XMLHttpRequest" ascii wide nocase
        $s2 = "responseText" ascii wide
        $s3 = "location.href" ascii wide
        $s4 = "decodeURIComponent(" ascii wide
        $s5 = "https://" ascii wide
        $s6 = ".php?" ascii wide
        $exe = /\.exe\b/ ascii wide nocase
    condition:
        filesize <= 1MB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and filesize >= 2048 and $s0 in (filesize-2048..filesize)
        and $s1 in (filesize-2048..filesize)
        and $s2 in (filesize-2048..filesize)
        and $s4 in (filesize-2048..filesize)
        and $s5 in (filesize-2048..filesize)
        and $s6 in (filesize-2048..filesize)
        and $exe in (filesize-2048..filesize)
        and #s3 in (filesize-2048..filesize) >= 2
}

rule Aegis_JavaScript_XorEvalLoop : multiformat javascript
{
    meta:
        author = "AegisAV"
        description = "短脚本中多次动态求值、异或、十六进制转义与字符码还原并存"
        false_positive = "压缩的脚本保护器和编码练习"
        version = "1.0.0"
    strings:
        $s0 = "eval(" ascii wide
        $s1 = "charCodeAt(" ascii wide
        $s2 = "String.fromCharCode(" ascii wide
        $s3 = "for(" ascii wide
        $s4 = "^" ascii wide
        $s5 = "0x" ascii wide
        $hex = /\\x[0-9a-fA-F]{2}/ ascii wide
    condition:
        filesize <= 1MB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and filesize <= 8KB and all of them and #s0 >= 3 and #s3 >= 2 and #s4 >= 3 and #s5 >= 4 and #hex >= 12
}

rule Aegis_JavaScript_EscapedRedirect : multiformat javascript
{
    meta:
        author = "AegisAV"
        description = "含大量转义、动态求值、Cookie 访问、远程 PHP 链接和多次跳转的脚本"
        false_positive = "带旧版浏览器兼容层的广告与跟踪脚本"
        version = "1.0.0"
    strings:
        $s0 = "location.replace(" ascii wide nocase
        $s1 = "document.cookie" ascii wide nocase
        $s2 = "eval(" ascii wide nocase
        $s3 = "decodeURIComponent(" ascii wide nocase
        $s4 = "<iframe" ascii wide
        $s5 = ".reverse(" ascii wide
        $s6 = "navigator." ascii wide
        $hex = /\\x[0-9a-f]{2}/ ascii wide nocase
        $url = /https?:\/\/[a-z0-9._\/-]{3,180}\.php\?/ ascii wide nocase
    condition:
        filesize <= 1MB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and all of them and #s0 >= 2 and #s2 >= 3 and #hex >= 32
}

rule Aegis_JavaScript_OpaquePhpJump : multiformat javascript
{
    meta:
        author = "AegisAV"
        description = "短脚本中重复或定时跳转至转义的外部 PHP 地址并携带无键名令牌"
        false_positive = "使用短期令牌和脚本跳转的认证服务"
        version = "1.0.0"
    strings:
        $s0 = "function" ascii wide
        $jump = /location\.replace\(["']https:\\\/\\\/[a-zA-Z0-9.-]+\.[a-zA-Z]{2,15}\\\/[a-zA-Z0-9_.\/\\-]{1,96}\.php\?[a-zA-Z0-9_-]{8,128}["']/ ascii wide
        $timer = "setTimeout(" ascii wide
    condition:
        filesize <= 2KB and uint16(0) != 0x5a4d and uint32(0) != 0x04034b50 and uint32(0) != 0x46445025 and uint32(0) != 0xe011cfd0
        and $s0 and (#jump >= 2 or ($jump and $timer))
}
