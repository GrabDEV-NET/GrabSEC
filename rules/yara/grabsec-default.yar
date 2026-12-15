/*
 * GrabSEC built-in heuristic rules.
 *
 * These rules use only the YARA subset supported by GrabSEC's built-in
 * engine (no modules). They are deliberately broad heuristics to show the
 * mechanism and catch common commodity tooling; they are NOT a replacement
 * for maintained signature sets. Add your own with `--rules <dir|file>`.
 *
 * meta.severity: info|low|medium|high|critical (default: high)
 */

rule GrabSEC_EICAR_Test_File : test
{
    meta:
        description = "EICAR anti-virus test file (harmless)"
        severity = "high"
    strings:
        $a = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
        $b = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
    condition:
        $a and $b and filesize < 256
}

rule GrabSEC_Linux_Reverse_Shell_Oneliner : linux shell
{
    meta:
        description = "Reverse shell one-liner (bash /dev/tcp, nc -e, python/perl socket)"
        severity = "high"
    strings:
        $bash = /(ba|z)?sh\s+-i\s*>&\s*\/dev\/tcp\/[0-9a-zA-Z.\-]+\/[0-9]+/
        $devtcp = /\/dev\/tcp\/[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\/[0-9]+/
        $nc = /\bnc(at)?\s+(-[a-z]*\s+)*-e\s+\/bin\/(ba)?sh/
        $mkfifo = /mkfifo\s+\/tmp\/[a-z]+;\s*(cat|nc)/
        $py = "socket.socket(socket.AF_INET,socket.SOCK_STREAM)" nocase
        $pydup = "os.dup2(s.fileno()" nocase
    condition:
        any of ($bash, $devtcp, $nc, $mkfifo) or ($py and $pydup)
}

rule GrabSEC_PHP_Webshell_Generic : webshell php
{
    meta:
        description = "PHP webshell patterns (eval of request data / base64 payload)"
        severity = "high"
    strings:
        $php = "<?php" nocase
        $e1 = /eval\s*\(\s*(base64_decode|gzinflate|str_rot13|gzuncompress)\s*\(/ nocase
        $e2 = /(eval|assert|system|passthru|shell_exec)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)\s*\[/ nocase
        $e3 = /preg_replace\s*\(\s*['"]\/[^'"]*\/e['"]/ nocase
        $c99 = "c99shell" nocase
        $r57 = "r57shell" nocase
    condition:
        $php and (any of ($e*) or $c99 or $r57)
}

rule GrabSEC_Cryptominer_Strings : miner
{
    meta:
        description = "Cryptocurrency miner configuration or binary strings (XMRig & co.)"
        severity = "medium"
    strings:
        $s1 = "stratum+tcp://" nocase
        $s2 = "stratum+ssl://" nocase
        $s3 = "xmrig" nocase fullword
        $s4 = "\"donate-level\""
        $s5 = "randomx" nocase fullword
        $s6 = "cryptonight" nocase
        $s7 = "--coin=monero" nocase
    condition:
        2 of them
}

rule GrabSEC_Mimikatz_Strings : windows credential_theft
{
    meta:
        description = "Mimikatz / credential dumping tool strings"
        severity = "critical"
        note = "strings are \\x-escaped so this rule file and grabsec binaries are not flagged by AV themselves"
    strings:
        $a = "s\x65kurlsa::logonpasswords" nocase
        $b = "g\x65ntilkiwi" nocase
        $c = "lsa\x64ump::sam" nocase
        $d = "privil\x65ge::debug" nocase
        $e = "k\x65rberos::golden" nocase
        $w = "s\x65kurlsa" wide nocase
    condition:
        2 of them
}

rule GrabSEC_PowerShell_Download_Cradle : windows powershell
{
    meta:
        description = "PowerShell download-and-execute cradle or encoded command"
        severity = "high"
    strings:
        $iex1 = /IEX\s*\(\s*\(?\s*New-Object\s+(System\.)?Net\.WebClient\s*\)?\s*\.\s*Download(String|Data)/ nocase
        $iex2 = /Invoke-Expression\s*\(?\s*\(?\s*(New-Object\s+Net\.WebClient|Invoke-WebRequest|iwr|irm)/ nocase
        $enc = /powershell(\.exe)?\s+(-[a-z]+\s+)*-(e|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+\/=]{40,}/ nocase
        $bypass = /-ExecutionPolicy\s+Bypass\s+.*-(w|WindowStyle)\s+hidden/ nocase
    condition:
        any of them
}

rule GrabSEC_Linux_Miner_Dropper_Script : linux dropper
{
    meta:
        description = "Shell dropper typical for Linux miners/botnets (kills competitors, disables security, downloads payload)"
        severity = "high"
    strings:
        $dl1 = /(curl|wget)\s+[^|;]*\|\s*(ba)?sh/
        $chattr = /chattr\s+[-+]i\s+/
        $kill1 = "pkill -9 kdevtmpfsi"
        $kill2 = "kinsing" nocase
        $sel = /setenforce\s+0/
        $ufw = /ufw\s+disable/
        $hist = /history\s+-c/
        $nmi = "kernel.nmi_watchdog=0"
    condition:
        $dl1 and 2 of ($chattr, $kill1, $kill2, $sel, $ufw, $hist, $nmi)
}

rule GrabSEC_ELF_UPX_Packed_In_Unusual_Place : linux packer
{
    meta:
        description = "UPX-packed ELF binary (common for IoT malware; legitimate use is rare on servers)"
        severity = "low"
    strings:
        $upx1 = "UPX!"
        $upx2 = "$Info: This file is packed with the UPX"
    condition:
        uint32(0) == 0x464C457F and ($upx1 or $upx2)
}
