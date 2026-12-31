// Commands and scripts that hide what they do. All of these are hints: an
// administrator can have a good reason to write them.

rule malyx_hidden_powershell {
    meta:
        description = "Runs PowerShell in a hidden window, with a command that is encoded or downloaded"
        description_fr = "Lance PowerShell dans une fenêtre cachée, avec une commande encodée ou téléchargée"
        strength = "hint"
        license = "Apache-2.0"
    strings:
        $a = /powershell[^\r\n]{0,300}\s-w[a-z]{0,10}\s{1,5}['"]?hidden[^\r\n]{0,300}(downloadstring|downloadfile|downloaddata|invoke-webrequest|frombase64string|\s-e[a-z]{0,14}\s{1,5}['"]?[a-z0-9+\/]{40})/ nocase ascii wide
        $b = /powershell[^\r\n]{0,300}(downloadstring|downloadfile|downloaddata|invoke-webrequest|frombase64string|\s-e[a-z]{0,14}\s{1,5}['"]?[a-z0-9+\/]{40})[^\r\n]{0,300}\s-w[a-z]{0,10}\s{1,5}['"]?hidden/ nocase ascii wide
    condition:
        any of them
}

rule malyx_script_dropper {
    meta:
        description = "Script that downloads a file, saves it and runs it"
        description_fr = "Script qui télécharge un fichier, l'enregistre et le lance"
        strength = "hint"
        license = "Apache-2.0"
    strings:
        $shell1 = "WScript.Shell" nocase ascii wide
        $shell2 = "Shell.Application" nocase ascii wide
        $web1 = "MSXML2.XMLHTTP" nocase ascii wide
        $web2 = "MSXML2.ServerXMLHTTP" nocase ascii wide
        $web3 = "Microsoft.XMLHTTP" nocase ascii wide
        $web4 = "WinHttp.WinHttpRequest" nocase ascii wide
        $stream = "ADODB.Stream" nocase ascii wide
        $save = "SaveToFile" nocase ascii wide
        $run = /\.(run|exec|shellexecute)\b/ nocase ascii wide
    condition:
        filesize < 1MB
        and uint16(0) != 0x5A4D
        and any of ($shell*) and any of ($web*) and $stream and $save and $run
}

rule malyx_deletes_backups {
    meta:
        description = "Holds several commands that delete backups, as ransomware does before encrypting files"
        description_fr = "Contient plusieurs commandes qui suppriment les sauvegardes, comme le font les rançongiciels avant de chiffrer les fichiers"
        strength = "hint"
        reference = "https://attack.mitre.org/techniques/T1490/"
        license = "Apache-2.0"
    strings:
        $a = /vssadmin(\.exe)?"?\s{1,5}delete\s{1,5}shadows/ nocase ascii wide
        $b = /wmic(\.exe)?"?\s{1,5}shadowcopy\s{1,5}(\/nointeractive\s{1,5})?delete/ nocase ascii wide
        $c = /wbadmin(\.exe)?"?\s{1,5}delete\s{1,5}(catalog|systemstatebackup|backup)/ nocase ascii wide
        $d = /recoveryenabled\s{1,5}no\b/ nocase ascii wide
        $e = /bootstatuspolicy\s{1,5}ignoreallfailures/ nocase ascii wide
        $f = /win32_shadowcopy[^\r\n]{0,100}\.?delete/ nocase ascii wide
    condition:
        any of ($a, $b, $c, $f) and 2 of them
}

rule malyx_reverse_shell {
    meta:
        description = "Small script that gives control of this computer to another one"
        description_fr = "Petit script qui donne le contrôle de cet ordinateur à un autre"
        strength = "hint"
        reference = "https://attack.mitre.org/techniques/T1059/004/"
        license = "Apache-2.0"
    strings:
        $bash = /\b(ba)?sh\s{1,5}-i\s{0,5}(>|&>|>&)\s{0,5}\/dev\/(tcp|udp)\/[a-z0-9.\-$\{\}]{1,100}\/[0-9$]/ nocase
        $netcat = /\b(nc|ncat|netcat)(\.exe)?\s[^\r\n]{0,80}-[a-z]{0,5}e\s{1,5}(\/bin\/(ba)?sh|cmd|powershell)/ nocase
        $python1 = ".fileno(),0)"
        $python2 = ".fileno(),1)"
        $python3 = /\.connect\(\(['"]/
        $python4 = "/bin/sh"
        $python5 = "/bin/bash"
    condition:
        filesize < 100KB
        and ($bash or $netcat or (all of ($python1, $python2, $python3) and any of ($python4, $python5)))
}

rule malyx_web_shell {
    meta:
        description = "Web page that runs any command sent by a visitor"
        description_fr = "Page web qui exécute n'importe quelle commande envoyée par un visiteur"
        strength = "hint"
        reference = "https://attack.mitre.org/techniques/T1505/003/"
        license = "Apache-2.0"
    strings:
        $php = /<\?(php|=)?[^?]{0,500}\b(eval|assert|system|passthru|shell_exec|popen)\s{0,5}\(\s{0,5}(base64_decode\s{0,5}\(\s{0,5})?\$_(post|get|request|cookie)\b/ nocase
        $asp = /<%[^%]{0,200}\beval\s{0,5}\(?\s{0,5}request\b/ nocase
    condition:
        filesize < 1MB and any of them
}

// The Python version called "ransomware" any file with the word "decrypt".
rule malyx_ransom_note {
    meta:
        description = "Says that your files were encrypted and asks for money, as a ransom note does"
        description_fr = "Dit que vos fichiers ont été chiffrés et demande de l'argent, comme une demande de rançon"
        strength = "hint"
        license = "Apache-2.0"
    strings:
        $threat1 = /your\s{1,3}[a-z ,]{0,60}(files|documents|data|network)[^.!\r\n]{0,80}\b(have been|has been|are|were|was)\s[a-z ]{0,20}(encrypted|locked)/ nocase ascii wide
        $threat2 = /vos\s{1,3}[a-z ,]{0,60}(fichiers|documents|donn.{1,2}es)[^.!\r\n]{0,80}\b(sont|ont .{1,2}t.{1,2})\s[a-z ]{0,20}(chiffr|crypt|verrouill)/ nocase ascii wide
        $money1 = "bitcoin" nocase ascii wide
        $money2 = "monero" nocase ascii wide
        $money3 = ".onion" nocase ascii wide
        $money4 = "tor browser" nocase ascii wide
        $back1 = /\b(decrypt|recover|restore|d.{1,2}chiffrer|r.{1,2}cup.{1,2}rer)/ nocase ascii wide
        $pay1 = /\b(pay|payment|price|ransom|payer|paiement|ran.{1,2}on)\b/ nocase ascii wide
    condition:
        (filesize < 200KB or uint16(0) == 0x5A4D or uint32(0) == 0x464C457F)
        and any of ($threat*) and any of ($money*) and $back1 and $pay1
}

// The rules below read scripts as they are written, and once more when what
// they hide was decoded.

rule malyx_packed_powershell {
    meta:
        description = "PowerShell script that unpacks or decrypts another script and runs it, without writing it to the disk"
        description_fr = "Script PowerShell qui déballe ou déchiffre un autre script et le lance, sans l'écrire sur le disque"
        strength = "hint"
        reference = "https://attack.mitre.org/techniques/T1027/"
        license = "Apache-2.0"
    strings:
        $data = "FromBase64String" nocase ascii wide
        $unpack1 = "IO.Compression.GzipStream" nocase ascii wide
        $unpack2 = "IO.Compression.DeflateStream" nocase ascii wide
        $unpack3 = ".CreateDecryptor(" nocase ascii wide
        $unpack4 = /-bxor\b/ nocase ascii wide
        $run1 = /\b(iex|invoke-expression)\b/ nocase ascii wide
        $run2 = /\[scriptblock\]::create\(/ nocase ascii wide
    condition:
        filesize < 5MB
        and uint16(0) != 0x5A4D
        and $data and any of ($unpack*) and any of ($run*)
}

rule malyx_script_loads_a_program {
    meta:
        description = "PowerShell script that runs a program without writing it to the disk"
        description_fr = "Script PowerShell qui lance un programme sans l'écrire sur le disque"
        strength = "hint"
        reference = "https://attack.mitre.org/techniques/T1620/"
        license = "Apache-2.0"
    strings:
        // With a text between quotes, it only loads a part of Windows by its name.
        $load = /reflection\.assembly\]::load\(\s{0,3}[^\s'"]/ nocase ascii wide
        $data1 = "FromBase64String" nocase ascii wide
        $data2 = ".DownloadData(" nocase ascii wide
        $data3 = "IO.Compression." nocase ascii wide
        $copy = /interopservices\.marshal\]::copy\(/ nocase ascii wide
        $memory = "VirtualAlloc" nocase ascii wide
        $start1 = "CreateThread" nocase ascii wide
        $start2 = "GetDelegateForFunctionPointer" nocase ascii wide
    condition:
        uint16(0) != 0x5A4D
        and (($load and any of ($data*)) or ($copy and $memory and any of ($start*)))
}

rule malyx_turns_off_protection {
    meta:
        description = "Commands that turn off the antivirus of Windows"
        description_fr = "Commandes qui désactivent l'antivirus de Windows"
        strength = "hint"
        reference = "https://attack.mitre.org/techniques/T1562/001/"
        license = "Apache-2.0"
    strings:
        // The part of Windows that shows scripts to the antivirus.
        $amsi1 = "amsiInitFailed" nocase ascii wide
        $amsi2 = "AmsiScanBuffer" nocase ascii wide
        $change1 = /\.setvalue\(/ nocase ascii wide
        $change2 = "VirtualProtect" nocase ascii wide
        // Libraries for programmers list all the functions of Windows too.
        $script = /\b(add-type|dllimport|interopservices\.marshal\])/ nocase ascii wide
        $defender1 = /set-mppreference\s[^\r\n]{0,200}-disablerealtimemonitoring[:\s]{1,5}(\$true|1)\b/ nocase ascii wide
        $defender2 = /add-mppreference\s[^\r\n]{0,200}-exclusionpath\s{1,5}['"]?([a-z]:\\?|\$env:systemdrive\\?)['"]?\s{0,5}(["'\r\n;|]|-[a-z]|$)/ nocase ascii wide
        $defender3 = /add-mppreference\s[^\r\n]{0,200}-exclusionextension\s{1,5}['"]?\.?exe\b/ nocase ascii wide
        $defender4 = /\bsc(\.exe)?\s{1,5}(stop|delete)\s{1,5}windefend\b/ nocase ascii wide
        $defender5 = /\breg(\.exe)?\s{1,5}add\s[^\r\n]{0,200}disableantispyware[^\r\n]{0,60}\/d\s{1,5}"?(0x)?1\b/ nocase ascii wide
    condition:
        filesize < 5MB
        and uint16(0) != 0x5A4D
        and (($amsi1 and $change1) or ($amsi2 and $change2 and $script) or any of ($defender*))
}

rule malyx_download_by_a_windows_tool {
    meta:
        description = "Uses a tool of Windows to run or download something from Internet, so that nothing else has to be installed"
        description_fr = "Utilise un outil de Windows pour lancer ou télécharger quelque chose depuis Internet, sans rien avoir à installer"
        strength = "hint"
        reference = "https://attack.mitre.org/techniques/T1218/"
        license = "Apache-2.0"
    strings:
        $certutil = /\bcertutil(\.exe)?["']?\s[^\r\n]{0,60}[\/-]urlcache\s[^\r\n]{0,80}https?:\/\// nocase ascii wide
        $bitsadmin = /\bbitsadmin(\.exe)?["']?\s[^\r\n]{0,60}\/transfer\s[^\r\n]{0,80}https?:\/\// nocase ascii wide
        $mshta = /\bmshta(\.exe)?["']?\s{1,5}["']?(https?:\/\/|javascript:|vbscript:)/ nocase ascii wide
        $regsvr32 = /\bregsvr32(\.exe)?["']?\s[^\r\n]{0,60}\/i:["']?https?:\/\// nocase ascii wide
        $rundll32 = /\brundll32(\.exe)?["']?\s{1,5}["']?javascript:/ nocase ascii wide
    condition:
        filesize < 1MB
        and uint16(0) != 0x5A4D
        and any of them
}

rule malyx_scrambled_script {
    meta:
        description = "Script made unreadable on purpose, and that can start programs"
        description_fr = "Script rendu illisible exprès, et qui peut lancer des programmes"
        strength = "hint"
        reference = "https://attack.mitre.org/techniques/T1027/010/"
        license = "Apache-2.0"
    strings:
        // Names given by the most common tool that scrambles JavaScript.
        $name = /\b_0x[0-9a-f]{4,6}\b/
        $run1 = "child_process" ascii wide
        $run2 = "ActiveXObject" ascii wide
        $run3 = "WScript" ascii wide
        $run4 = /\brequire\s{0,3}\(\s{0,3}_0x[0-9a-f]{4,6}\b/
        // The name of the object that is created comes out of a scrambled text.
        $object = /\b(new\s{1,5}activexobject|createobject)\s{0,3}\(\s{0,3}[a-z_][a-z0-9_]{0,60}\s{0,3}\(\s{0,3}['"]/ nocase ascii wide
        // One letter of a variable at a time, in a batch file.
        $letter = /%[^%\s:]{1,40}:~-?[0-9]{1,4},1%/
        // Marks that Windows ignores inside a command.
        $caret = /\b(p(\^o\^?w|o\^w|ow\^)\^?e\^?r\^?s\^?h\^?e\^?l\^?l|m\^s\^?h\^?t\^?a)\b/ nocase
    condition:
        filesize < 5MB
        and uint16(0) != 0x5A4D
        and ((#name > 50 and any of ($run*)) or $object or #letter > 40 or $caret)
}
