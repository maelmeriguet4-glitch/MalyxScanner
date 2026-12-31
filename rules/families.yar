// Known malware, recognised by texts that no other program contains.
// These are proofs: each rule needs several texts together, so that an article
// or a security tool that quotes one of them is not accused.

rule malyx_wannacry {
    meta:
        description = "WannaCry, a ransomware that encrypts files and spreads through the network"
        description_fr = "WannaCry, un rançongiciel qui chiffre les fichiers et se propage par le réseau"
        strength = "proof"
        reference = "https://www.cisa.gov/news-events/alerts/2017/05/12/indicators-associated-wannacry-ransomware"
        license = "Apache-2.0"
    strings:
        $domain = "iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com"
        $password = "WNcry@2ol7"
        $mutex = "Global\\MsWinZonesCacheCounterMutexA"
        $key = "WanaCrypt0r" ascii wide
        $service = "mssecsvc.exe"
        $dropped = "tasksche.exe"
        $rights = "icacls . /grant Everyone:F /T /C /Q"
    condition:
        uint16(0) == 0x5A4D and 3 of them
}

rule malyx_notpetya {
    meta:
        description = "NotPetya, a destructive program disguised as ransomware"
        description_fr = "NotPetya, un programme destructeur déguisé en rançongiciel"
        strength = "proof"
        reference = "https://www.cisa.gov/news-events/alerts/2017/07/01/petya-ransomware"
        license = "Apache-2.0"
    strings:
        $wallet = "1Mz7153HMuxXTuR2R1t78mGSdzaAtNbBWX" ascii wide
        $mail = "wowsmith123456@posteo.net" ascii wide
    condition:
        uint16(0) == 0x5A4D and all of them
}

// Mirai hides its texts by combining every byte with the same number. The
// original uses 0x22, its many copies use others. A program that does not hide
// them (a security tool, for instance) does not match.
rule malyx_mirai {
    meta:
        description = "Mirai, which takes control of cameras, routers and other connected devices"
        description_fr = "Mirai, qui prend le contrôle de caméras, de routeurs et d'autres objets connectés"
        strength = "proof"
        reference = "https://github.com/jgamblin/Mirai-Source-Code/blob/master/mirai/bot/table.c"
        license = "Apache-2.0"
    strings:
        $started = "listening tun0" xor(0x01-0xff)
        $rival1 = "REPORT %s:%s" xor(0x01-0xff)
        $rival2 = "HTTPFLOOD" xor(0x01-0xff)
        $rival3 = "LOLNOGTFO" xor(0x01-0xff)
        $attack = "TSource Engine Query" xor(0x01-0xff)
        $kill = "/bin/busybox kill -9 " xor(0x01-0xff)
    condition:
        uint32(0) == 0x464C457F and 3 of them
}
