// Documents that try to run something. All of these are hints: some companies
// use macros that start programs, and an old document can be strange.

rule malyx_macro_runs_a_program {
    meta:
        description = "Macro that starts by itself, and that downloads something or runs a hidden command"
        description_fr = "Macro qui démarre toute seule, et qui télécharge quelque chose ou lance une commande cachée"
        strength = "hint"
        reference = "https://attack.mitre.org/techniques/T1204/002/"
        license = "Apache-2.0"
    strings:
        $macro = "Attribute VB_Name" nocase
        $start1 = "Sub AutoOpen" nocase
        $start2 = "Sub Auto_Open" nocase
        $start3 = "Sub AutoExec" nocase
        $start4 = "Sub AutoClose" nocase
        $start5 = "Sub Auto_Close" nocase
        $start6 = "Sub AutoExit" nocase
        $start7 = "Sub AutoNew" nocase
        $start8 = "Sub Document_Open" nocase
        $start9 = "Sub DocumentOpen" nocase
        $start10 = "Sub Document_Close" nocase
        $start11 = "Sub Document_New" nocase
        $start12 = "Sub DocumentBeforeClose" nocase
        $start13 = "Sub Workbook_Open" nocase
        $start14 = "Sub WorkbookOpen" nocase
        $start15 = "Sub Workbook_Activate" nocase
        $start16 = "Sub Workbook_BeforeClose" nocase
        // Events of a picture or of another object of the page.
        $event1 = "_Layout(" nocase
        $event2 = "_GotFocus(" nocase
        $event3 = "_Painted(" nocase
        $event4 = "_MouseMove(" nocase
        $event5 = "_MouseEnter(" nocase
        $event6 = "_MouseHover(" nocase
        // Not in a comment, which starts with an apostrophe.
        $run1 = /[\r\n][^'\r\n]{0,200}\bshell[$]?\s{0,5}[( ]/ nocase
        $run2 = "WScript.Shell" nocase
        $run3 = "Shell.Application" nocase
        $run4 = "ShellExecute" nocase
        $run5 = "Win32_Process" nocase
        $run6 = "CreateProcess" nocase
        $run7 = "WinExec" nocase
        $run8 = "MacScript" nocase
        $bad1 = "URLDownloadToFile" nocase
        $bad2 = "XMLHTTP" nocase
        $bad3 = "WinHttpRequest" nocase
        $bad4 = "powershell" nocase
        $bad5 = "bitsadmin" nocase
        $bad6 = "certutil" nocase
        $bad7 = "mshta" nocase
        $bad8 = "regsvr32" nocase
        $bad9 = "ADODB.Stream" nocase
        $bad10 = "FromBase64" nocase
        $bad11 = "StrReverse" nocase
    condition:
        $macro and (any of ($start*) or any of ($event*)) and any of ($run*) and any of ($bad*)
}

rule malyx_macro_hides_its_text {
    meta:
        description = "Macro that starts by itself, and that builds its texts letter by letter to hide them"
        description_fr = "Macro qui démarre toute seule, et qui fabrique ses textes lettre par lettre pour les cacher"
        strength = "hint"
        reference = "https://attack.mitre.org/techniques/T1027/"
        license = "Apache-2.0"
    strings:
        $macro = "Attribute VB_Name" nocase
        $start1 = "Sub AutoOpen" nocase
        $start2 = "Sub Auto_Open" nocase
        $start3 = "Sub AutoExec" nocase
        $start4 = "Sub AutoClose" nocase
        $start5 = "Sub Auto_Close" nocase
        $start6 = "Sub AutoExit" nocase
        $start7 = "Sub AutoNew" nocase
        $start8 = "Sub Document_Open" nocase
        $start9 = "Sub DocumentOpen" nocase
        $start10 = "Sub Document_Close" nocase
        $start11 = "Sub Document_New" nocase
        $start12 = "Sub DocumentBeforeClose" nocase
        $start13 = "Sub Workbook_Open" nocase
        $start14 = "Sub WorkbookOpen" nocase
        $start15 = "Sub Workbook_Activate" nocase
        $start16 = "Sub Workbook_BeforeClose" nocase
        $object = /\b(createobject|getobject|callbyname|shell)[$]?\s{0,5}[( ]/ nocase
        $letter1 = "Chr(" nocase
        $letter2 = "Chr$(" nocase
        $letter3 = "ChrW(" nocase
        $piece = "\" & \""
    condition:
        $macro and any of ($start*) and $object
        and (#letter1 + #letter2 + #letter3 > 60 or #piece > 60)
}

rule malyx_excel_macro_runs_a_program {
    meta:
        description = "Excel 4.0 macro, an old kind of macro that attackers still use, that calls the system"
        description_fr = "Macro Excel 4.0, un vieux type de macro encore utilisé par les attaquants, qui appelle le système"
        strength = "hint"
        reference = "https://attack.mitre.org/techniques/T1059/005/"
        license = "Apache-2.0"
    strings:
        $sheet = /<([a-z]{1,5}:)?macrosheet\b/ nocase
        $call = /<f[^>]{0,60}>[^<]{0,300}\b(EXEC|CALL|REGISTER)\(/ nocase
    condition:
        $sheet and $call
}

rule malyx_document_command_field {
    meta:
        description = "Document whose text runs a command when it is updated"
        description_fr = "Document dont le texte lance une commande quand il est mis à jour"
        strength = "hint"
        reference = "https://attack.mitre.org/techniques/T1559/002/"
        license = "Apache-2.0"
    strings:
        // The same field in the three formats of Word.
        $new = /instrText[^>]{0,60}>[^<]{0,20}\bDDE(AUTO)?\s[^\r\n]{0,400}\b(cmd|powershell|mshta|wscript|cscript|rundll32|regsvr32)\b/ nocase
        $rtf = /\\fldinst[^\r\n]{0,60}\bDDE(AUTO)?\s[^\r\n]{0,400}\b(cmd|powershell|mshta|wscript|cscript|rundll32|regsvr32)\b/ nocase
        $old = /(\x13DDE|\x13 DDE)(AUTO)?\s[^\r\n]{0,400}\b(cmd|powershell|mshta|wscript|cscript|rundll32|regsvr32)\b/ nocase ascii wide
        $excel = /ddeService="(cmd|powershell|mshta|wscript|cscript|rundll32|regsvr32)/ nocase
    condition:
        any of them
}

rule malyx_document_loads_a_remote_program {
    meta:
        description = "Document that loads something from the Internet in a way known to run programs"
        description_fr = "Document qui charge quelque chose depuis Internet d'une façon connue pour lancer des programmes"
        strength = "hint"
        reference = "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-30190"
        license = "Apache-2.0"
    strings:
        $relation = "schemas.openxmlformats.org/package/2006/relationships" nocase
        $object = /relationships\/(oleObject|attachedTemplate|frame|externalLink)"[^>]{0,20}\sTarget="(mhtml:|script:|[^">]{0,300}(!x-usc:|\.html?!)|https?:\/\/[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}[:\/])/ nocase
        $reverse = /Target="(mhtml:|script:|[^">]{0,300}(!x-usc:|\.html?!)|https?:\/\/[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}[:\/])[^>]{0,400}relationships\/(oleObject|attachedTemplate|frame|externalLink)"/ nocase
    condition:
        $relation and any of ($object, $reverse)
}

// The old Equation Editor of Word copies the name of a font in a place of 40
// bytes, without looking at its length.
rule malyx_equation_exploit {
    meta:
        description = "Equation made to take control of Word through a known flaw of its old Equation Editor"
        description_fr = "Équation faite pour prendre le contrôle de Word grâce à une faille connue de son ancien éditeur d'équations"
        strength = "hint"
        reference = "https://nvd.nist.gov/vuln/detail/CVE-2017-11882"
        license = "Apache-2.0"
    strings:
        $font = /\x08[\x00-\xFF]{2}[^\x00]{40}/
    condition:
        uint16(0) == 0x1C and uint32(2) == 0x00020000
        and uint8(28) <= 3
        and $font in (33..48)
}

rule malyx_pdf_runs_a_program {
    meta:
        description = "PDF that asks to run a command or its attached file when it is opened"
        description_fr = "PDF qui demande à lancer une commande ou son fichier joint à l'ouverture"
        strength = "hint"
        reference = "https://attack.mitre.org/techniques/T1204/002/"
        license = "Apache-2.0"
    strings:
        $launch = /\/S\s{0,3}\/Launch\b[^\r\n]{0,400}\((cmd|[^)\r\n]{0,200}(cmd\.exe|powershell|mshta|wscript|cscript|rundll32|regsvr32|\.exe|\.js|\.vbs|\.bat|\.hta|\.lnk|\.scr))\b/ nocase
        $reverse = /\((cmd|[^)\r\n]{0,200}(cmd\.exe|powershell|mshta|wscript|cscript|rundll32|regsvr32|\.exe|\.js|\.vbs|\.bat|\.hta|\.lnk|\.scr))\)[^\r\n]{0,400}\/S\s{0,3}\/Launch\b/ nocase
        $attached = /exportDataObject\s{0,5}\([^)]{0,200}nLaunch["']?\s{0,5}:\s{0,5}["']?[12]/
    condition:
        any of them
}

rule malyx_shellcode_in_script {
    meta:
        description = "Script that writes machine code in memory, as attacks on old readers and browsers do"
        description_fr = "Script qui écrit du code machine en mémoire, comme les attaques contre les anciens lecteurs et navigateurs"
        strength = "hint"
        reference = "https://attack.mitre.org/techniques/T1203/"
        license = "Apache-2.0"
    strings:
        $code = /unescape\s{0,3}\(\s{0,3}["'](%u[0-9a-f]{4}){8}/ nocase
    condition:
        $code
}
