// AegisAV generic raw-byte review candidates. Not family signatures.
// The stable PE pack is unchanged. Enable only in a separately verified profile.
rule PDF_Content_ActiveJavaScript {
    meta:
        description = "Raw PDF active-action and JavaScript token combination"
        version = "1"
    strings:
        $header = "%PDF-"
        $action1 = "/OpenAction"
        $action2 = "/AA"
        $js1 = "/JavaScript"
        $js2 = "/JS"
    condition:
        $header in (0..1023) and 1 of ($action*) and all of ($js*)
}
rule PDF_Content_ActiveLaunch {
    meta:
        description = "Raw PDF active-action and launch token combination"
        version = "1"
    strings:
        $header = "%PDF-"
        $action1 = "/OpenAction"
        $action2 = "/AA"
        $launch = "/Launch"
    condition:
        $header in (0..1023) and 1 of ($action*) and $launch
}
rule PDF_Content_EmbeddedLaunch {
    meta:
        description = "Raw PDF embedded file and launch names, review only"
        version = "1"
    strings:
        $header = "%PDF-"
        $embedded = "/EmbeddedFile"
        $launch = "/Launch"
    condition:
        $header in (0..1023) and $embedded and $launch
}
rule HTML_Content_HiddenFrame {
    meta:
        description = "HTML iframe with remote source and hidden style, review only"
        version = "1"
    strings:
        $head1 = "<html" nocase
        $head2 = "<!doctype html" nocase
        $frame = "<iframe" nocase
        $src1 = "src=\"http://" nocase
        $src2 = "src=\"https://" nocase
        $hidden1 = "display:none" nocase
        $hidden2 = "visibility:hidden" nocase
    condition:
        1 of ($head*) and $frame and 1 of ($src*) and 1 of ($hidden*)
}
rule Script_Content_EncodedEvaluation {
    meta:
        description = "Script-like text with encoded content and dynamic evaluation tokens"
        version = "1"
    strings:
        $head1 = "#!"
        $head2 = "param(" nocase ascii wide
        $encoded1 = "FromBase64String(" nocase ascii wide
        $encoded2 = "atob(" nocase ascii wide
        $eval1 = "Invoke-Expression " nocase ascii wide
        $eval2 = "eval(" nocase ascii wide
    condition:
        1 of ($head*) and 1 of ($encoded*) and 1 of ($eval*)
}
