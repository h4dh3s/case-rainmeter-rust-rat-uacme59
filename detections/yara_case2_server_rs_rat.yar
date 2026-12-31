rule Case2_Rust_Sideload_Rainmeter_DLL
{
    meta:
        description = "Detects obfuscated Rust DLL side-loading loader masquerading as Rainmeter.dll (rustdll.dll)"
        author = "h4dh3s"
        date = "2026-12-31"
        tlp = "CLEAR"
        reference = "Case 2 Unmatched_Transaction_List_20261130"
    strings:
        $exp1 = "vkEnumerateInstanceVersion" ascii
        $exp2 = "NvSmartMaxNotifyAppHWND" ascii
        $exp3 = "rustdll.dll" ascii
        $exp4 = "A1\x00A2\x00A3\x00A4\x00A5\x00" ascii
        /* Indirect VM dispatcher prologue in ord_8 (RVA 0x333f5) */
        $vm_stub = { 55 56 50 48 89 E5 0F B6 05 F3 FF FF FF 49 89 E9 49 89 01 48 83 EC 20 }
    condition:
        uint16(0) == 0x5A4D and filesize < 1MB and (
            ($exp1 and $exp2 and ($exp3 or $exp4)) or
            ($exp1 and $vm_stub)
        )
}

rule Case2_Rainmeter_Bin_Shellcode_Container
{
    meta:
        description = "Detects Rainmeter.bin reflective shellcode container (on disk or injected in memory); payload size field wildcarded for build generalization"
        author = "h4dh3s"
        date = "2026-12-31"
        tlp = "CLEAR"
        reference = "Case 2 Unmatched_Transaction_List_20261130"
    strings:
        /* Reflective stub epilogue at 0xd30 followed by container header at 0xd40 with 4-byte payload size wildcarded */
        $stub_boundary = { 41 5F 41 5E 41 5D 41 5C 5F 5E 5B 5D C3 CC CC CC FE FA FF FF F8 1C FF FF ?? ?? ?? ?? }
        /* Reflective shellcode entry prologue at offset 0x0 */
        $sc_entry = { 48 89 4C 24 08 48 83 EC 28 48 8B 4C 24 30 E8 11 }
    condition:
        filesize < 2MB and $stub_boundary and $sc_entry
}

rule Case2_ServerRS_Unpacked_RAT_Memory
{
    meta:
        description = "Detects unpacked x64 Rust RAT (server_rs) statically or in injected svchost.exe memory dumps"
        author = "h4dh3s"
        date = "2026-12-31"
        tlp = "CLEAR"
        reference = "Case 2 Unmatched_Transaction_List_20261130"
    strings:
        /* 36-byte prefix of the 64-byte periodic 00 ff ff keystream mask used by custom masked ChaCha20 (RVA 0x96041) */
        $chacha_mask = { 00 FF FF 00 FF FF 00 FF FF 00 FF FF 00 FF FF 00 FF FF 00 FF FF 00 FF FF 00 FF FF 00 FF FF 00 FF FF 00 FF FF }
        /* Concatenated 14-tool anti-analysis process blacklist (RVA 0x952f7) */
        $bl_tools = "procexp.exeqmhunt.exeprocexp64.exex32dbg.exeuserassistview.exelastactivityview.exetcpview64.exex64dbg.exeProcessHacker.exeautoruns.exetcpview.exehandle.exeollydbg.exeProcmon64.exe" ascii
        /* Packet header magic 0x02072024 write in serializer (RVA 0x6235f) */
        $pkt_magic_write = { 41 C7 47 FC 24 20 07 02 }
        /* Packet header magic 0x02072024 check in deserializer (RVA 0x6217e) */
        $pkt_magic_cmp = { 81 7F 20 24 20 07 02 }
        /* Hex AOB pattern text stored in binary to locate Telegram.exe Qt paintEvent for memory patching (RVA 0x96726) */
        $tg_patch_aob = "48 89 5C 24 ?? 57 48 83 EC ?? 48 8B F9 48 8B 89 ?? ?? ?? ?? 48 85 C9 74" ascii
    condition:
        filesize < 5MB and (
            ($chacha_mask and ($pkt_magic_write or $pkt_magic_cmp)) or
            ($bl_tools and ($chacha_mask or $pkt_magic_write)) or
            ($tg_patch_aob and $pkt_magic_write)
        )
}
