/*
 * Win-Arch Default YARA Signature Pack
 * Covers packers, protectors, runtimes, crypto constants, anti-debug APIs, and binary markers.
 */

rule Packer_UPX : packer {
    meta:
        description = "UPX packed executable markers"
        category = "packer"
    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx2 = "UPX!" ascii
    condition:
        2 of them
}

rule Protector_VMProtect : protector {
    meta:
        description = "VMProtect section or marker heuristics"
        category = "protector"
    strings:
        $vmp0 = ".vmp0" ascii
        $vmp1 = ".vmp1" ascii
        $vmp2 = ".vmp2" ascii
    condition:
        any of them
}

rule Protector_Themida_WinLicense : protector {
    meta:
        description = "Themida / WinLicense protector markers"
        category = "protector"
    strings:
        $s1 = ".themida" ascii nocase
        $s2 = ".winlice" ascii nocase
        $s3 = "Themida" ascii
        $s4 = "Oreans Technologies" ascii
    condition:
        any of them
}

rule Runtime_PyInstaller : runtime python {
    meta:
        description = "PyInstaller bundled Python executable"
        category = "runtime"
    strings:
        $cookie = { 4D 45 49 0C 0B 0A 0B 0E }
        $pyi = "PYZ-00.pyz" ascii
    condition:
        any of them
}

rule Runtime_Nuitka : runtime python {
    meta:
        description = "Nuitka compiled Python binary"
        category = "runtime"
    strings:
        $s1 = "__nuitka_version__" ascii
        $s2 = "NUITKA_ONEFILE_PARENT" ascii
        $s3 = "nuitka_onefile" ascii nocase
    condition:
        any of them
}

rule Runtime_DotNet_CLR : runtime dotnet {
    meta:
        description = ".NET CLR executable metadata"
        category = "runtime"
    strings:
        $bsjb = "BSJB" ascii
        $mscoree = "mscoree.dll" ascii nocase
        $cor = "_CorExeMain" ascii
        $cordll = "_CorDllMain" ascii
    condition:
        $bsjb and ($mscoree or $cor or $cordll)
}

rule Runtime_Go_Binary : runtime golang {
    meta:
        description = "Go compiled binary buildinfo / pclntab"
        category = "runtime"
    strings:
        $go1 = "Go buildinf:" ascii
        $go2 = "runtime.main" ascii
        $go3 = "go.buildid" ascii
    condition:
        2 of them
}

rule Runtime_Rust_Binary : runtime rust {
    meta:
        description = "Rust compiled binary panic and allocator markers"
        category = "runtime"
    strings:
        $r1 = "rust_panic" ascii
        $r2 = "rustc/" ascii
        $r3 = "cargo\\registry\\src" ascii
        $r4 = "cargo/registry/src" ascii
    condition:
        any of them
}

rule Runtime_Electron_Chromium : runtime electron {
    meta:
        description = "Electron / Chromium framework binary"
        category = "runtime"
    strings:
        $e1 = "electron.asar" ascii
        $e2 = "app.asar" ascii
        $e3 = "Electron/" ascii
        $c1 = "Chrome/" ascii
    condition:
        ($e1 or $e2) and ($e3 or $c1)
}

rule Crypto_AES_SBox : crypto {
    meta:
        description = "Standard AES Rijndael forward S-box constants"
        category = "crypto"
    strings:
        $sbox = { 63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76 }
        $inv_sbox = { 52 09 6A D5 30 36 A5 38 BF 40 A3 9E 81 F3 D7 FB }
    condition:
        any of them
}

rule Crypto_SHA256_Constants : crypto {
    meta:
        description = "SHA-256 initial hash / round constants"
        category = "crypto"
    strings:
        $k_le = { 98 2F 8A 42 91 44 37 71 CF FB C0 B5 A5 DB B5 E9 }
        $k_be = { 42 8A 2F 98 71 37 44 91 B5 C0 FB CF E9 B5 DB A5 }
    condition:
        any of them
}

rule AntiDebug_Windows_APIs : antidebug {
    meta:
        description = "Common Windows anti-debugging API imports/strings"
        category = "anti_analysis"
    strings:
        $a1 = "IsDebuggerPresent" ascii
        $a2 = "CheckRemoteDebuggerPresent" ascii
        $a3 = "NtQueryInformationProcess" ascii
        $a4 = "OutputDebugStringA" ascii
        $a5 = "ZwSetInformationThread" ascii
    condition:
        3 of them
}

rule Android_APK_Container : android {
    meta:
        description = "Android APK ZIP archive with DEX and Manifest"
        category = "mobile"
    strings:
        $pk = { 50 4B 03 04 }
        $manifest = "AndroidManifest.xml" ascii
        $dex = "classes.dex" ascii
    condition:
        $pk at 0 and $manifest and $dex
}
