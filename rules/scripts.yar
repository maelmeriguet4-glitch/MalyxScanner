// Commands and scripts that hide what they do. All of these are hints: an
// administrator can have a good reason to write them.

rule malyx_hidden_powershell {
    meta:
        description = "Runs PowerShell in a hidden window, with a command that is encoded or downloaded"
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
