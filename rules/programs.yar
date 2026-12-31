// Programs whose abilities are often those of malware. All of these are hints:
// each one also exists in some legitimate software.

import "lnk"
import "math"
import "pe"

// The Python version accused any program that reserves memory. This needs the
// complete set of functions, in a program whose code is hidden.
rule malyx_hidden_code_injector {
    meta:
        description = "Its code is compressed or encrypted, and it can write its own code into other programs"
        description_fr = "Son code est compressé ou chiffré, et il peut écrire son propre code dans d'autres programmes"
        strength = "hint"
        reference = "https://attack.mitre.org/techniques/T1055/"
        license = "Apache-2.0"
    condition:
        pe.is_pe
        and pe.imports("kernel32.dll", "WriteProcessMemory")
        and pe.imports("kernel32.dll", "VirtualAllocEx")
        and (
            pe.imports("kernel32.dll", "CreateRemoteThread")
            or pe.imports("kernel32.dll", "SetThreadContext")
            or pe.imports("kernel32.dll", "QueueUserAPC")
        )
        and for any section in pe.sections : (
            section.characteristics & pe.SECTION_MEM_EXECUTE != 0
            and section.raw_data_size > 4096
            and math.entropy(section.raw_data_offset, section.raw_data_size) > 7.2
        )
}

rule malyx_password_thief {
    meta:
        description = "Reads the passwords kept by several browsers, and the data of other applications"
        description_fr = "Lit les mots de passe gardés par plusieurs navigateurs, et les données d'autres applications"
        strength = "hint"
        reference = "https://attack.mitre.org/techniques/T1555/003/"
        license = "Apache-2.0"
    strings:
        $chrome = /select\s[^\r\n]{0,80}password_value[^\r\n]{0,40}\sfrom\s{1,3}logins/ nocase ascii wide
        $firefox1 = "encryptedPassword" ascii wide
        $firefox2 = "key4.db" ascii wide
        $other1 = "wallet.dat" nocase ascii wide
        $other2 = "\\Telegram Desktop\\tdata" nocase ascii wide
        $other3 = "\\discord\\Local Storage" nocase ascii wide
        $other4 = "\\Ethereum\\keystore" nocase ascii wide
        $other5 = "\\FileZilla\\recentservers.xml" nocase ascii wide
    condition:
        uint16(0) == 0x5A4D and $chrome and any of ($firefox*) and any of ($other*)
}

rule malyx_cryptocurrency_miner {
    meta:
        description = "Uses the computer to produce cryptocurrency. Normal only if you installed it yourself"
        description_fr = "Utilise l'ordinateur pour produire de la cryptomonnaie. Normal seulement si vous l'avez installé vous-même"
        strength = "hint"
        reference = "https://attack.mitre.org/techniques/T1496/"
        license = "Apache-2.0"
    strings:
        $pool1 = "stratum+tcp://"
        $pool2 = "stratum+ssl://"
        $miner1 = "donate-level"
        $miner2 = "cryptonight" nocase
        $miner3 = "randomx" nocase
        $miner4 = "xmrig" nocase
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F)
        and any of ($pool*) and 2 of ($miner*)
}

rule malyx_mimikatz {
    meta:
        description = "Mimikatz, a tool that extracts Windows passwords. Normal only during a security audit"
        description_fr = "Mimikatz, un outil qui extrait les mots de passe de Windows. Normal seulement pendant un audit de sécurité"
        strength = "hint"
        reference = "https://github.com/gentilkiwi/mimikatz"
        license = "Apache-2.0"
    strings:
        $a = "sekurlsa" ascii wide
        $b = "lsadump" ascii wide
        $c = "gentilkiwi" ascii wide
        $d = "mimikatz" nocase ascii wide
    condition:
        uint16(0) == 0x5A4D and 3 of them
}

rule malyx_shortcut_runs_a_command {
    meta:
        description = "Shortcut that runs a hidden or downloaded command instead of opening a document"
        description_fr = "Raccourci qui lance une commande cachée ou téléchargée au lieu d'ouvrir un document"
        strength = "hint"
        reference = "https://attack.mitre.org/techniques/T1204/002/"
        license = "Apache-2.0"
    strings:
        $runner = /(powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin)(\.exe)?/ nocase ascii wide
    condition:
        lnk.is_lnk
        and $runner
        and lnk.cmd_line_args matches /https?:\/\/|\\\\[^\\ ]+@|hidden|frombase64string|\s-e[a-z]{0,14}\s+[a-z0-9+\/=]{40}/i
}
