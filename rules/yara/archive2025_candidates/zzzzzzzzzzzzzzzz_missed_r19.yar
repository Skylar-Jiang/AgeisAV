rule Archive_Feature_JsSplitArrayEval {
    strings:
        $array = "= new Array();" ascii
        $assign = "\"]=\"" ascii
        $join = "\"]+" ascii
        $run = "eval(" ascii
    condition:
        filesize < 1MB and #assign >= 60 and #join >= 60 and $array and $run
}

rule Archive_Feature_JsPrototypeAppendAfter {
    strings:
        $hook = ".prototype.appendAfter = function(" ascii
        $insert = ".parentNode.insertBefore(this, " ascii
        $start = "}, false;(function() {" ascii
        $decode = "String.fromCharCode(" ascii
    condition:
        filesize < 4MB and all of them
}

rule Archive_Feature_JsRollingByteEval {
    strings:
        $read = ".charCodeAt(" ascii
        $rotate = "&0xff)|(" ascii
        $mask = ")&0xff;}" ascii
        $alias = "=eval;" ascii
        $decode = "=String.fromCharCode(" ascii
        $stage = "\";eval(" ascii
    condition:
        filesize < 256KB and all of them
}

rule Archive_Feature_JsSymbolCharCodeLoader {
    strings:
        $table = "$=String.fromCharCode(118,82,61,109,46,59,10,40,120,39,103,41,33,45,49," ascii
        $coerce = "([![]]+{})" ascii
    condition:
        filesize < 4MB and all of them
}

rule Archive_Feature_JsFormCookieSkimmer {
    strings:
        $table = "[\"; \",\"cookie\",\"=\",\"split\",\"length\"" ascii
        $store = "\"currentdatas=\"" ascii
        $form = "\"form\"" ascii
        $input = "\"input\"" ascii
        $select = "\"select\"" ascii
    condition:
        filesize < 4MB and all of them
}

rule Archive_Feature_JsEncodedScriptWriter {
    strings:
        $write = "document.write(unescape(" ascii
        $script = "%3C%73%63%72%69%70%74%3E" ascii
        $state = "%6F%75%74%3D%22%22%3B" ascii
        $body = "%73%74%72%3D%22%36%30%21" ascii
    condition:
        filesize < 4MB and all of them
}

rule Archive_Feature_MetasploitModuleSource {
    strings:
        $base = "< Msf::Exploit::Remote" ascii
        $info = "super(update_info(info" ascii
        $payload = "'Payload'" ascii
        $target = "'Targets'" ascii
    condition:
        filesize < 1MB and all of them
}
