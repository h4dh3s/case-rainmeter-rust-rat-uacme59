# Technical Appendix — Static Analysis, Disassembly RVAs, and Raw Telemetry Reconciliation

- **Classification:** `TLP:CLEAR`
- **Date:** 31 December 2026
- **Scope:** Detailed PE structures, export/import analysis of `Rainmeter.dll`, reflective container layout of `Rainmeter.bin`, memory dump section comparisons, disassembly RVAs for UACMe #59, two-stage `svchost.exe` injection, masked-ChaCha20 cryptography, SEND/RECV payload order, `xtginfo` Telegram patching, the 14-tool BSOD blacklist, and PCAP/EVTX reconciliation.

---

## 1. Artifact Inventory and Cryptographic Hashes

| File / Artifact | Size (B) | MD5 | SHA-256 | Notes |
|---|---:|---|---|---|
| `Unmatched_Transaction_List_20261130.zip` | 614,705 | `277728554d66cb22e3cd542c3547a8c0` | `cf21d8ea2824771048428a8d834bda9d8ce7373704f6325a0677d46ac1292b2c` | Initial financial lure ZIP archive |
| `20261223.exe` (`SkinInstaller.exe`) | 476,464 | — | `2f05f62e970cc03a5efb97baa7fe235724c741a1a2b692f5e0a3c09e206a82ad` | Legitimate Rainmeter `SkinInstaller.exe` signed by SignPath Foundation (`TimeDateStamp = 0x6a0e3145`); `benign_abused_do_not_block` |
| `Rainmeter.dll` (`rustdll.dll`) | 325,120 | `5437510cdb681377c82b1f6bf3cf8b0c` | `a53cc3fd95675301c3c0d863295062bf3b210cf01fe359fe0b3c676ebd7ee71d` | Malicious x64 Rust loader DLL, DOS `Hidden`, `.text` entropy `6.64`, `TimeDateStamp = 0x6b2b0c29` |
| `Rainmeter.bin` | 542,830 | `210aa3e876dd55f9224eaf417ce8e2ec` | `86dd45c3eaf23a04a01898231e69ee9756ab86a75535d8d956a2ab1dfe788774` | Reflective shellcode stub (`0x0..0xd3f`, 3,392 B) + 12-byte header + 539,426 B compressed payload |
| `Rainmeter_stage2_unpacked.bin` | 672,256 | — | `55213f93960eb99c03b3f4846ff8a3a7e8dec17155d94b8318a7487fb0c0418b` | Statically unpacked x64 Rust RAT `server_rs` (`MZ`/`PE\0\0` stripped) |
| `14a2ff40000.dll` (PID 736, Run-1) | 732,739 | — | `3284aca0e5b3da81251b954549b7a84bee86990b64f575766e3714e92aa3d703` | PE-sieve/Hollows Hunter memory dump from Schedule `svchost.exe` |
| `16030cb0000.dll` (PID 1640, Run-1) | 732,994 | — | `85d58aeb0e5b0a4945503e6d9219530407a49fe3bbbc63b507e1f77b5394ab6e` | PE-sieve/Hollows Hunter memory dump from `svchost.exe -k netsvcs` |
| `160307d0000.shc` (PID 1640, Run-1) | 544,768 | — | `668f7299f634bb41c8e318340d9ef14761ce3f77d0b5620a1b1e0fda7bd1a77d` | PE-sieve shellcode memory dump (`Rainmeter.bin` + 1,938 B zero page padding) |

---

## 2. Loader DLL (`Rainmeter.dll`) Entry, TLS, and Export Trigger Verification

- **Entry Point (`DllMain`):** `_DllMainCRTStartup` (`RVA 0x11270 -> 0x11140`) initializes standard CRT security cookies and invokes user routine `RVA 0x11370`. Disassembly at `0x11370` contains only `mov eax, 1; ret`, confirming `DllMain` does not execute payload logic.
- **TLS Callbacks:** `AddressOfCallBacks` points to `RVA 0x37360`, whose first 8 bytes are `0000000000000000` (zero registered TLS callbacks).
- **Export Table (8 symbols):** `A1`, `A2`, `A3`, `A4`, `A5`, `NvSmartMaxNotifyAppHWND`, `run`, and ordinal 8 **`vkEnumerateInstanceVersion` (`RVA 0x333f5`)**.
- **Side-Load Execution Chain:** `20261223.exe` imports only ordinal 8 from `Rainmeter.dll`. Executing `0x333f5` invokes VM bytecode check (`0x20a80`) and indirect branch resolution (`0x1dfb0`), reading `Rainmeter.bin` via `GetModuleFileNameW`, `CreateFileW`, and `NtReadFile`, allocating executable memory (`VirtualAlloc`, `VirtualProtect`), and transferring control to offset `0x0` of the stub.

---

## 3. Reflective Container (`Rainmeter.bin`) and Memory Dump Diff

- **Container layout (`542,830` bytes):**
  - `0x0000..0x0d3f` (`3,392` B): Reflective shellcode stub ending with `ret; int3; int3; int3`.
  - `0x0d40..0x0d4b` (`12` B): Container header `fe fa ff ff f8 1c ff ff 22 3b 08 00` (`0x00083b22` = `539,426` bytes compressed payload length).
  - `0x0d4c..0x8486d` (`539,426` B): Compressed stage-2 image unpacking to `672,256` bytes (`Rainmeter_stage2_unpacked.bin`).
- **Per-section comparison (`Rainmeter_stage2_unpacked.bin` vs `14a2ff40000.dll` & `16030cb0000.dll`):**
  - `.text` (`585,216` B overlap): **0 byte differences** (+512 B page alignment padding in dump).
  - `.pdata` (`24,064` B overlap): **0 byte differences** (+512 B padding).
  - `.rdata` (`57,856` B static vs `57,344`/`61,440` B dump): **3,206 bytes differ** from offset 0 due to runtime IAT resolution.
  - `.data` (`3,584` B raw vs `28,672` B virtual `VSize 0x61d0`): runtime BSS expansion + active globals.
  - `.reloc` (`512` B static vs `28,227`/`28,482` B dump): PE-sieve `/imp 3` (`IMP_RECREATED_FILTER0`) appends reconstructed import tables.

---

## 4. Disassembly RVAs: UACMe #59, Persistence, and Two-Stage Injection

### 4.1 UAC Bypass (`RVA 0x6a105..0x6c3f4` — UACMe #59 `ucmDebugObjectMethod`)
- `0x6be7e`, `0x6c030`: Decrypts AppInfo RPC UUID `201ef99a-7fa0-444c-9399-19ba84f12a1a` over `ncalrpc`.
- `0x6b623`: First `NdrAsyncClientCall` (`RAiLaunchAdminProcess`) targeting `C:\windows\system32\winver.exe` with `DEBUG_PROCESS`.
- `0x6b6c8`: Second `RAiLaunchAdminProcess` targeting auto-elevating `C:\windows\system32\taskmgr.exe`.
- `0x6b966` (`WaitForDebugEvent`, return address `0x6b969` observed verbatim in Sysmon EID 10 Rec 4639 `UNKNOWN(00000156EE4CB969)`): captures `CREATE_PROCESS_DEBUG_EVENT` (`0x6b971: cmp dword [rsp+0x210], 3`), granting handle mask `0x12367b` (includes `PROCESS_DUP_HANDLE = 0x40`, lacks `PROCESS_CREATE_PROCESS = 0x80`).
- `0x6b9f4`: `NtDuplicateObject(hTaskmgr, -1, -1, &hFullTaskmgr, 0x1f0fff, 0, 0)` upgrades debug handle to full access (`0x1f0fff`).
- `0x6bb67..0x6bc00`: `InitializeProcThreadAttributeList` + `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` (`0x20000`) + `CreateProcessAsUserW` (`dwCreationFlags = 0x80210`) spawns High-integrity `20261223.exe` parented by `Taskmgr.exe`.
- **Static fallback (`RVA 0x67b9f..0x69d28`):** PEB masquerading as `explorer.exe` + COM elevation (`IFileOperation` `{3AD05575-8857-4850-9277-11B85BDB8E09}`, `IColorDataProxy` `{BDB57FF2-79B9-4205-9447-F5FE85F37312}`, `bdeunlock.exe`).

### 4.2 Randomized Scheduled Task (`RVA 0x603b2..0x60eb3`)
- Enumerates subfolders under `\System32\Tasks\Microsoft\Windows\` (excluding `AppID`), selects one using `GetTickCount()`.
- `0x60d2e`: `ITaskFolder::RegisterTaskDefinition` (`TASK_CREATE_OR_UPDATE = 6`, `TASK_LOGON_SERVICE_ACCOUNT = 5`, `S-1-5-18`, `HighestAvailable`, `Hidden=true`, `<BootTrigger />`).
- `0x60dbc` -> `0x60e32`: `ITaskFolder::GetTask` followed immediately by `IRegisteredTask::Run` (triggers TaskScheduler EID 110).

### 4.3 Two-Stage `svchost.exe` Injection (`RVA 0x5b9c2..0x5c1a0`)
- **Stage 1 (`0x5c15a -> 0x5b9c2`):** `0x5c174` loads `mov ecx, 0x1f0fff` for `OpenProcess` (recorded by Sysmon EID 10 Rec 4680 as `GrantedAccess = 0x1f3fff` because Windows 10 expands `PROCESS_ALL_ACCESS` for `SYSTEM` callers), then allocates, writes `Rainmeter.bin`, sets `PAGE_EXECUTE_READ`, and executes `NtCreateThreadEx`/`CreateRemoteThread` (Sysmon EID 8 Rec 4681, `StartAddress = 0x0000014A2FE00000`, no `LoadLibrary`).
- **Stage 2 (`0x57639`, `0x5bb59..0x5c135`):** Calls `ProcessIdToSessionId` on `explorer.exe` (`PID 4348`, Rec 4684) -> `OpenProcessToken`, `DuplicateTokenEx`, `SetTokenInformation(TokenSessionId = 0xC)`, `CreateEnvironmentBlock`, `CreateProcessAsUserW` (`0x5bcc7`, `dwCreationFlags = 0x434` = `CREATE_SUSPENDED | CREATE_NEW_CONSOLE | NORMAL_PRIORITY_CLASS | CREATE_UNICODE_ENVIRONMENT`) -> `VirtualAllocEx` + `WriteProcessMemory(Rainmeter.bin)` + `VirtualProtectEx(RX)` + `GetThreadContext` + set `Rip (+0xf8)` and `Rcx (+0x80)` + `SetThreadContext` + `ResumeThread`.

---

## 5. Cryptography, Key Length, Protocol Order, and Alternative Transports

- **String encryption:** AES-128-ECB at `RVA 0x62b81` (727 strings statically decrypted).
- **Masked ChaCha20 (`RVA 0x7b717..0x7bb0f`):** Standard DJB ChaCha20 (`expand 32-byte k` at `0x90f90`, 20 rounds, 8-byte nonce, counter `1`). At `0x7b9a1..0x7ba15`, each 64-byte keystream block is bitwise-`AND`ed with the 64-byte repeating `00 ff ff ...` mask at `RVA 0x96041`.
- **Static key length (`RVA 0x5fe3..0x606f`):** Encrypted block at `0x6012` decrypts to 42 bytes (`f5f+daefsda3f52sxzvcx0vfewfazvfcdsafd4169\x00`); instruction `0x603f: dec rdx` trims the trailing null byte, leaving **41 ASCII characters** active at runtime (first 32 bytes = key; first 8 bytes = nonce).
- **Embedded config (`RVA 0x9f040`, 2,708 bytes / `0xa94`):** 4 identical WS slots (`+0x000`, `+0x10c`, `+0x218`, `+0x324`), group/version tags `"1222"` (`+0x430`, `+0x630`), task name `"USOPrivate Kit"` (`+0x670`), directory `"C:\Program Files\Common Files"` (`+0x864`), filenames (`+0x92c`, `+0x990`, `+0x9f4`), stub size `3392` (`+0xa88`).
- **Payload processing order (`RVA 0x62150..0x6258c`):**
  - **SEND:** `0x6244c` calls masked-ChaCha20 (`0x6258c`) **first**, then `0x62462` calls zlib compression (`0x86bf6`, `miniz_oxide` level 6, with size gate at `0x6240a` and exceptions for `cmd_id = 0x4019` / `0x20004001`).
  - **RECV:** `0x62219` calls zlib decompression (`0x86db2`) **first**, then `0x622fd` calls masked-ChaCha20 decryption (`0x6258c`).
- **Static alternative transport handlers:** Raw `TCP`, `HTTP` (`0x8c27`/`0x6296`), `WSS` with custom TLS 1.3 (`0x5f06`, `0x48b75..0x4b500`, `x25519` + BCrypt `AES-GCM`/`CHACHA20_POLY1305`), and `UDP/KCP` (`0x9857..0x9c67`, `0x43470..0x43fd4`).

---

## 6. Command Modules, `xtginfo` Patching, and 14-Tool BSOD Blacklist RVAs

- **Command dispatcher:** `RVA 0x6124a..0x61483` and `0x63d0d..0x63ded` (17 modules: `xjoin`, `xfile` `0x3000`, `xscreen` `0x4000`, `xprocess`, `xservice`, `xshell` `0x7000`, `xregistry`, `xproxy` `0xb000`, `xnetstat` `0xd000`, `xkeylog` `0xe000`, `xevlog` `0x11000`, `xwindow`, `xsoft`, `xtask`, `xvideo` `0x16000`, `xchat`, `xtginfo` `0x21000`).
- **Key capability RVAs:**
  - `xscreen` / `tscon`: `0x7865e` (`OpenInputDesktop` + `SetThreadDesktop` only; no HVNC), `0x386b3` (`WTSConnectSessionW`), `0x3870a` (`/c tscon ... /dest:console`).
  - `xkeylog` & clipboard: `0x37031` (`SetWindowsHookExW`), `0x373b5` (`SetClipboardViewer`), `0x7620c` (`GetClipboardData`), `0x58fa6`/`0x6f06d` (`SetClipboardData`).
  - `xfile` VSS locked-file read: `0x711fa -> 0x6cae4` (`VSSAPI.DLL`).
  - Local admin creation: `0x66dcc -> 0x724d0` (`NetUserAdd` + `NetLocalGroupAddMembers("Administrators")`).
  - Defense impairment: Defender WMI `0x5eaac`, WFP `0x59e82` (`BlockAllTrafficSession`, via `0x66d0c`) and `0x797a1` (`NetstatBlockSession`), `xevlog` `0x302e7` (`ClearEventLogW`).
- **Telegram `xtginfo` (`RVA 0x3d8a9..0x3f721`, `0x80d2e..0x81995`):**
  - `0x3dc99..0x3df69`: Executes `cmd.exe /c rar.exe a "tdata_<...>.rar" ... -m5` on `key_datas`, `settingss`, and 5 account directories (`D877F783D5D3EF8C`, `A7FDF864FBC10B77`, `F8806DD0C461824F`, `C2B05980D9127787`, `0CA814316818D8F6`).
  - `0x80d2e..0x81995`: Locates `Telegram.exe`, scans memory with AOB patterns at `RVA 0x96726` and `0x967e1`, and overwrites byte 0 of `ProxyIcon::paintEvent` and `Widget::paintEvent` with `0xC3` (`RET`).
- **14-tool anti-analysis blacklist (`RVA 0x594bd..0x596f5`, strings `0x952f7..0x953aa`):** Invokes `0x59b5f` (`NtSetInformationProcess(0x1d, 1)` + `RtlSetProcessIsCritical(1)` + `ExitProcess(0)`) when called from `0x5a7a8` (`0x5ad4a`, post-`cmd_id=0x1` check-in) or `0x66288` (`0x6633b`).

---

## 7. Telemetry Reconciliation Notes

- **Sysmon EID 7 delayed flush (`Sysmon_Reboot.evtx`):** `Rec 9465` (`Rainmeter.dll` load by `PID 1504`) carries `UtcTime = 15:40:07.017Z` but `SystemTime = 15:40:14.253Z` (~7.2 s flush delay during boot hashing/signature verification), explaining why its `EventRecordID` exceeds `Rec 8951` (`15:40:11.548Z`) and `Rec 8970` (`15:40:11.935Z`).
- **Rerun-2 PCAP vs Mock WS reconciliation:**
  - Phase 1: `ws_mock.log` & `dynamic.pcapng` (`#483`, `#711`, `#849`, `#873`, `#948`) contain all 5 connections/frames (`49687`, `49695`, `49702`, `49703`, `49707`); FakeNet's `packets_20261227_223623.pcap` (1,502 total packets) recorded its final C2 port-2222 frame at `#1406` (`15:38:15.886Z`, Connection #4) before Connection #5 was flushed.
  - Reboot: `ws_mock_full.log` contains 2 connections/frames (`49676`, `49680`); `packets_20261227_224055.pcap` truncated at `#182` after Connection #2's HTTP Upgrade (1 binary frame captured at `#13`/`#14`).
- **Rerun-2 screenshot QA note:** `T00_pre_detonation.png` and `T20_post_detonation.png` share identical SHA-256 (`cdea3327a082a59e84139bfa63194261ea2de22259750100077dfd6dad140756`) because the malware displays no GUI; both were excluded from the report.
