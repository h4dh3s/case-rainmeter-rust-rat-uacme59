# Transaction Lure Archive Abuses Rainmeter to Implant a Custom Rust RAT Inside Windows System Processes

- **Classification:** `TLP:CLEAR`
- **Report Date:** 31 December 2026
- **Scope:** Static analysis, isolated dynamic detonation, and post-reboot verification (Run-1 and Rerun-2)

| At a Glance | |
|---|---|
| File | `Unmatched_Transaction_List_20261130.zip` (614,705 bytes) |
| SHA-256 | `cf21d8ea2824771048428a8d834bda9d8ce7373704f6325a0677d46ac1292b2c` |
| Malware | Custom x64 Rust RAT (`server_rs`, build tag `1222`), unattributed |
| Persistence | Hidden `SYSTEM` Scheduled Task `USOPrivate Kit` (`BootTrigger`), verified across reboot |
| Process Injection | Two-stage injection into `svchost.exe` (Schedule -> `svchost.exe -k netsvcs`, Session 1) |
| C2 | `156[.]251[.]16[.]220:2222`, TCP WebSocket RFC 6455 (answered by lab sinkhole/mock WS) |

---

## Key Takeaways

- A financial-themed ZIP archive (`Unmatched_Transaction_List_20261130.zip`) reported as received via WhatsApp abuses a legitimately signed Rainmeter `SkinInstaller.exe` binary (`20261223.exe`) to DLL side-load a malicious Rust loader (`Rainmeter.dll`) and reflective shellcode container (`Rainmeter.bin`).
- On the Windows 10 Pro 22H2 (build `19045`) lab host under default UAC settings, the implant bypasses UAC via AppInfo ALPC RPC and Debug Object (**UACMe #59**, `ucmDebugObjectMethod`; mitigated in Windows 11 24H2/26H2), installs a hidden `SYSTEM` scheduled task (`USOPrivate Kit`) verified to survive reboot, and injects into two `svchost.exe` processes in sequence.
- Static analysis reveals a custom x64 Rust RAT internally named `server_rs` implementing 17 remote command modules, including `xtginfo` to archive five Telegram Desktop account sessions (`tdata`) via `rar.exe` and patch Qt paint functions inside `Telegram.exe`.
- Independent dual-sensor monitoring (1.45 million Process Monitor rows and Windows Security EID 4663) across 15 tested honeyfiles (WhatsApp, browsers, documents, and Telegram `tdata`) over ~140 seconds with zero C2 commands confirmed zero autonomous reads or modifications by malware processes or `svchost.exe`.
- Testing against a local mock WebSocket server (`101 Switching Protocols`) confirmed a custom post-handshake binary protocol using a 50-byte masked-ChaCha20 header (`magic 0x02072024`); the live operational status of `156[.]251[.]16[.]220:2222` was never probed, and the activity remains unattributed.

---

## Case Summary

This report presents static analysis and two isolated dynamic detonation series targeting the archive `Unmatched_Transaction_List_20261130.zip` (SHA-256 `cf21d8ea2824771048428a8d834bda9d8ce7373704f6325a0677d46ac1292b2c`). All dynamic observations were conducted inside a Windows 10 Pro 22H2 (`Build 19045.2965`) virtual machine attached to an isolated host-only network with no default gateway or internet access. Findings therefore reflect autonomous malware behavior and statically reachable capabilities rather than live human operator actions on a production victim host.

When the archive is extracted and `20261223.exe` is executed inside a Medium-integrity interactive user session, the legitimately signed Rainmeter binary immediately loads the hidden companion library `Rainmeter.dll` alongside `Rainmeter.bin` from the same directory. Rather than executing from `DllMain` or a TLS callback, payload execution is triggered exclusively through export ordinal 8 (`vkEnumerateInstanceVersion`), which reads `Rainmeter.bin` into memory and jumps into a `0xd40`-byte reflective shellcode stub. That stub unpacks the core x64 implant (`server_rs`) directly in memory without writing a second-stage payload to disk.

Within milliseconds, the implant executes UAC bypass method **UACMe #59** (AppInfo ALPC RPC + Debug Object) by launching `winver.exe` and auto-elevated `Taskmgr.exe`, duplicating the elevated `Taskmgr.exe` handle, and spawning a High-integrity copy of `20261223.exe`. The elevated instance copies `SkinInstaller.exe`, `Rainmeter.dll`, and `Rainmeter.bin` into `C:\Program Files\Common Files\` with Read-only, Hidden, System, and NotContentIndexed (`RHSN`) attributes, registers the hidden `NT AUTHORITY\SYSTEM` scheduled task `USOPrivate Kit` with a `<BootTrigger />` under a pseudo-random subfolder of `\Microsoft\Windows\`, and triggers it immediately via COM `IRegisteredTask::Run`.

The `SYSTEM` instance of `SkinInstaller.exe` spawned by Task Scheduler injects reflective shellcode into the Schedule service `svchost.exe` via remote thread creation. From inside that process, the implant spawns `svchost.exe -k netsvcs` in a suspended state (`CREATE_SUSPENDED`) inside interactive Session 1 and hijacks its primary thread context. This second `svchost.exe` initiates RFC 6455 WebSocket connections toward `156[.]251[.]16[.]220` on TCP port `2222` roughly 1.03 to 1.53 seconds after initial execution. An offline reboot test verified that `<BootTrigger />` automatically restarts `USOPrivate Kit` at +13.2 seconds after boot, completes two-stage `svchost.exe` injection at +18.0 seconds, and resumes WebSocket framing once the lab network listener is started.

---

## Methodology and Limitations

Analysis combined static reverse engineering (`pefile`, Capstone, and `radare2`) with two isolated dynamic detonation runs inside FLARE-VM Windows 10 Pro 22H2 (`Build 19045.2965`) on a host-only network (`DefaultRouteCount = 0`). Telemetry was collected via Sysmon, Process Monitor, Windows Event Logs (`Security`, `System`, `TaskScheduler/Operational`), Hollows Hunter v0.4.1, PE-sieve, Wireshark/Dumpcap, FakeNet-NG (Run-1), and a local RFC 6455 mock WebSocket server (Rerun-2). No live connections were made to external attacker infrastructure.

Five key limitations bound the conclusions of this report:

1. **Isolated lab network and unknown live C2 status:** All outbound attempts to `156[.]251[.]16[.]220:2222` were intercepted locally by FakeNet-NG (`HTTP 200 OK` in Run-1) or the local mock WebSocket server (`101 Switching Protocols` in Rerun-2).

   Consequently, the live availability of `156[.]251[.]16[.]220`, any post-handshake operator commands after `cmd_id = 0x0`, and whether secondary plugins are downloaded remain unknown.
2. **Operating system and UAC scope:** Dynamic testing ran under a split-token local `Administrators` account (`DESKTOP-HS743MH\ft`, Medium Mandatory Level) with default UAC (`EnableLUA = 1`, `ConsentPromptBehaviorAdmin = 5`, `PromptOnSecureDesktop = 1`) on Windows 10 build `19045`.

   UACMe #59 does not elevate standard (non-administrator) user accounts, fails under UAC *Always Notify* (`ConsentPromptBehaviorAdmin = 2`), and has been patched by Microsoft in Windows 11 24H2/26H2 (`26100`/`26300`).
3. **Unverified WhatsApp delivery provenance and honeyfile test scope:** The sample arrived without source chat exports, sender metadata, or download logs, so WhatsApp delivery is recorded as reported (`T1566.003`).

   Of 16 prepared honeyfiles in Rerun-2, one file (`Chrome\Local Storage\leveldb\000003.log`) was already absent before detonation due to normal Chrome LevelDB rotation; therefore **15 honeyfiles** were effectively tested over an observation window of ~140 seconds (`15:36:43–15:39:03 UTC`) with zero C2 commands sent.
4. **Telemetry clock skew, delayed event flush, and PCAP truncation:** Snapshot restoration caused Sysmon EID 3 `UtcTime` in Run-1 to skew to `2026-12-19`, so `System.TimeCreated` and PCAP timestamps (`2026-12-27 UTC`) serve as authoritative references.

   During the Rerun-2 reboot, Sysmon EID 7 (`Rec 9465`) experienced a ~7.2-second delayed flush during asynchronous hash/signature verification under boot load, and FakeNet PCAP writers stopped flushing before the final connection of Phase 1 (`#1406` of 1,502 total packets) and before the second post-reboot binary frame (`#182`). All counts were reconciled against `ws_mock.log`, `ws_mock_full.log`, and `dynamic.pcapng`.
5. **Post-reboot listener timing and C2-gated static capabilities:** On reboot, no Sysmon EID 3 occurred before FakeNet (`FixGateway`) started at `15:40:51.657 UTC` because the host-only NIC had no default gateway; thus the `+62.0 s` WebSocket capture timestamp reflects lab listener startup rather than malware delay.

   Likewise, C2-gated modules — including `xtginfo` (Telegram `tdata` archiving and UI patching), WMI Defender tampering, WFP traffic blocking, `xevlog` clearing, and the 14-tool BSOD trigger — are confirmed statically in reachable code but were not triggered autonomously offline.

---

## Initial Access

### Spearphishing via Service — Reported (`T1566.003`)

According to initial submission notes, `Unmatched_Transaction_List_20261130.zip` was delivered to the recipient via WhatsApp. Because source chat artifacts, sender records, and endpoint download logs were not available for independent forensic verification, initial delivery is classified as reported (*Spearphishing via Service*, `T1566.003`). The financial reconciliation archive name and date-stamped executable (`20261223.exe`) are consistent with social engineering designed to entice the victim to extract the archive and launch the visible executable.

### Lure Archive Structure and Signed Rainmeter Binary

Inspecting the archive with `7z l -slt` reveals three files in which both malicious companion components carry the DOS Hidden (`H`) attribute, concealing them in default Windows Explorer views:

| File Inside ZIP | Size (B) | Attributes | SHA-256 | Role |
|---|---:|---|---|---|
| `20261223.exe` | 476,464 | `A_ -rwx------` | `2f05f62e970cc03a5efb97baa7fe235724c741a1a2b692f5e0a3c09e206a82ad` | Legitimate Rainmeter `SkinInstaller.exe` signed by SignPath Foundation (`TimeDateStamp = 0x6a0e3145`) |
| `Rainmeter.dll` | 325,120 | `_H -rwx------` | `a53cc3fd95675301c3c0d863295062bf3b210cf01fe359fe0b3c676ebd7ee71d` | Malicious x64 Rust DLL loader (`rustdll.dll`), Hidden |
| `Rainmeter.bin` | 542,830 | `_H -rwx------` | `86dd45c3eaf23a04a01898231e69ee9756ab86a75535d8d956a2ab1dfe788774` | Reflective shellcode stub (`0xd40` B) + compressed x64 RAT payload, Hidden |

`20261223.exe` is an unmodified, validly signed copy of Rainmeter's `SkinInstaller.exe` (PE header `TimeDateStamp` `0x6a0e3145`; while PE timestamps can generally be forged, this value is consistent with the legitimate signed binary). Abusing a signed utility leverages user trust and reputation-based application controls to load the malicious DLL from the same folder.

---

## Execution

### User Execution and DLL Side-Loading (`T1204.002`, `T1574.001`)

Dynamic execution was performed by extracting the ZIP archive while preserving Hidden attributes and launching `20261223.exe` inside the interactive desktop session of `DESKTOP-HS743MH\ft` (`Session 1`, Medium integrity). In Run-1, `20261223.exe` (`PID 6844`) started at `2026-12-27 03:30:59.877 UTC` (Sysmon EID 1, Rec 4624) and loaded `Rainmeter.dll` from the working directory 31 milliseconds later at `03:30:59.908 UTC` (Sysmon EID 7, Rec 4629):

```text
[Sysmon EID 1 | Rec 4624 | 2026-12-27 03:30:59.877 UTC]
Image:          C:\Samples\Case2\extracted\20261223.exe
ProcessId:      6844 | ParentProcessId: 6032 | IntegrityLevel: Medium
User:           DESKTOP-HS743MH\ft

[Sysmon EID 7 | Rec 4629 | 2026-12-27 03:30:59.908 UTC]
Image:          C:\Samples\Case2\extracted\20261223.exe (PID 6844)
ImageLoaded:    C:\Samples\Case2\extracted\Rainmeter.dll
```

Static analysis of `Rainmeter.dll` (internal name `rustdll.dll`, `.text` entropy `6.64`, PE header `TimeDateStamp` `0x6b2b0c29` — noted as a forgeable header field) confirmed that payload loading is triggered exclusively via **export ordinal 8 (`vkEnumerateInstanceVersion`)**:

- **`DllMain` is inert:** The user routine behind `_DllMainCRTStartup` simply returns `1` (`mov eax, 1; ret`) without loading any payload.
- **TLS directory is empty:** The first entry at `AddressOfCallBacks` is null (`0000000000000000`), confirming zero TLS callbacks.
- **Export ordinal 8 (`vkEnumerateInstanceVersion`):** `20261223.exe` imports only ordinal 8 from `Rainmeter.dll`. Alongside seven additional VM-obfuscated exports (`A1`–`A5`, `NvSmartMaxNotifyAppHWND`, `run`), ordinal 8 passes through an indirect VM dispatcher to resolve the current directory (`GetModuleFileNameW`), read `Rainmeter.bin` (`CreateFileW`, `NtReadFile`), allocate executable memory (`VirtualAlloc`, `VirtualProtect`), and jump to offset `0x0` of the reflective shellcode stub.

Identical behavior occurred in Rerun-2, where `20261223.exe` (`PID 5860`) launched at `15:36:43.204 UTC` and side-loaded `Rainmeter.dll` 26 milliseconds later at `15:36:43.230 UTC` (Sysmon Rec 4584 and 4586). All detailed RVAs are documented in `technical_appendix.md` and `claims_ledger.md`.

![Figure 1: End-to-end execution chain](figures/fig01_attack_chain.png)

*Figure 1: End-to-end execution chain from lure extraction through two-stage `svchost.exe` injection and WebSocket C2 communication (aligned with MITRE ATT&CK Enterprise v20.2).*

### Reflective Shellcode Container (`Rainmeter.bin`) and Memory Dump Comparison (`T1620`)

`Rainmeter.bin` (542,830 bytes) comprises a `0xd40`-byte (3,392-byte) reflective shellcode stub followed by a 12-byte container header (`fe fa ff ff f8 1c ff ff 22 3b 08 00`) and a 539,426-byte (`0x83b22`) compressed payload that unpacks in memory into the x64 PE image `Rainmeter_stage2_unpacked.bin` (672,256 bytes, `MZ` and `PE\0\0` headers stripped).

Section-by-section binary comparison explains why memory dumps from `svchost.exe` (`732,739`–`732,994` bytes) differ in size and SHA-256 from the statically unpacked payload (`672,256` bytes):

| Artifact / Section | Static Unpack Size (`Rainmeter_stage2_unpacked.bin`) | Memory Dump Size (`14a2ff40000.dll` / `16030cb0000.dll`) | Technical Explanation of Differences |
|---|---:|---:|---|
| Container vs `160307d0000.shc` | 542,830 B (`Rainmeter.bin`) | 544,768 B (`0x85000`) | **0 byte differences** across the first 542,830 B; plus 1,938 B zero padding for 4 KB page alignment |
| PE Header (`0x0..0x3ff`) | `MZ`/`PE\0\0` stripped | Restored + runtime `ImageBase` | PE-sieve `/dmode 3` reconstructs the PE header for analysis |
| `.text` (executable code) | 585,216 B | 585,728 B (+512 B padding) | **0 byte differences** across the entire 585,216 B overlap |
| `.pdata` (exception table) | 24,064 B | 24,576 B (+512 B padding) | **0 byte differences** across the entire 24,064 B overlap |
| `.rdata` (data & IAT) | 57,856 B | 57,344 B / 61,440 B | **3,206 bytes differ** starting at offset 0 due to runtime IAT resolution |
| `.data` (globals & BSS) | 3,584 B (raw) | 28,672 B (virtual `VSize 0x61d0`) | Runtime BSS expansion and active global state |
| `.reloc` (relocations) | 512 B | 28,227 B / 28,482 B | PE-sieve `/imp 3` appends reconstructed import tables at file end |

Executable code (`.text`) and exception metadata (`.pdata`) in both infected `svchost.exe` processes are bit-for-bit identical to the statically unpacked `server_rs` image.

### Masked ChaCha20 Cryptography and Embedded Configuration (`T1027`)

`server_rs` encrypts most internal strings with AES-128-ECB (727 strings statically decrypted), while the 2,708-byte embedded configuration (`RVA 0x9f040`) and network payloads use a custom **masked ChaCha20** variant. The cipher runs 20 standard DJB ChaCha20 rounds (`expand 32-byte k`, 8-byte nonce, initial counter `1`), then bitwise-`AND`s each 64-byte keystream block against a repeating static mask (`00 ff ff 00 ff ff ...`). Consequently, every byte at index `0, 3, 6, ...` remains un-XORed while the two intervening bytes are XORed with ChaCha20 keystream output.

The static key decrypted by the configuration routine is **`f5f+daefsda3f52sxzvcx0vfewfazvfcdsafd4169`**, consisting of **41 ASCII characters**. Inside the binary, the encrypted block occupies 42 bytes (41 ASCII characters plus a trailing null terminator `\x00`), which is trimmed at runtime by `dec rdx` (`RVA 0x603f`) to produce the active 41-byte key (first 32 bytes used as the ChaCha20 key; first 8 bytes used as the nonce).

![Figure 2: radare2 disassembly of masked ChaCha20 loop and 64-byte mask table](figures/fig02_radare2_chacha_mask.png)

*Figure 2: `radare2` disassembly of `extracted/Rainmeter_stage2_unpacked.bin` showing the bitwise `AND` masking loop (`0x18007b9a1`) and the 64-byte repeating `00 ff ff ...` keystream mask table at `0x180096041`.*

Decrypting the `0x9f040` configuration block yields all embedded campaign parameters (IP defanged for publication):

```text
+0x000 (C2 Slot #0): 156[.]251[.]16[.]220 | Port: 2222 (0x08ae) | Transport: WS
+0x10c (C2 Slot #1): 156[.]251[.]16[.]220 | Port: 2222 (0x08ae) | Transport: WS
+0x218 (C2 Slot #2): 156[.]251[.]16[.]220 | Port: 2222 (0x08ae) | Transport: WS
+0x324 (C2 Slot #3): 156[.]251[.]16[.]220 | Port: 2222 (0x08ae) | Transport: WS
+0x430 (Group Tag):  "1222"
+0x630 (Version Tag):"1222"
+0x670 (Task Name):  "USOPrivate Kit"
+0x6d4 (Label):      "USOPrivate"
+0x738 (Description):"USOPrivate"
+0x864 (Install Dir):"C:\Program Files\Common Files"
+0x92c (Host EXE):   "SkinInstaller.exe"
+0x990 (Loader DLL): "Rainmeter.dll"
+0x9f4 (Container):  "Rainmeter.bin"
+0xa84 (Constant):   300000 (0x493e0) | +0xa88 (Stub Size): 3392 (0x0d40) | +0xa8c: 4096
```

---

## Persistence

The elevated High-integrity instance establishes persistence via three hidden files in a system directory and one hidden `SYSTEM` scheduled task.

### Hidden Staging in `C:\Program Files\Common Files\` (`T1564.001`)

Process Monitor logs from Rerun-2 (`PID 7744`, VM local time **WIB / UTC+7**, equivalent to `15:36:43 UTC`) record existence checks (`SkinInstaller.cfg`, `install.lock`) followed by copying all three binaries directly into the root of `C:\Program Files\Common Files\` and immediately setting `RHSN` (`Read-only`, `Hidden`, `System`, `NotContentIndexed`) file attributes.

![Figure 3: Process Monitor evidence of RHSN staging in Common Files](figures/fig03_procmon_common_files.png)

*Figure 3: Raw lines from `dynamic/rerun_20261227/phase1/procmon.csv` (local time WIB / UTC+7; UTC equivalent `15:36:43`) showing `20261223.exe` (`PID 7744`) executing `SetBasicInformationFile` with `FileAttributes: RHSN` on `SkinInstaller.exe`, `Rainmeter.dll`, and `Rainmeter.bin`.*

### Randomized Scheduled Task and Immediate Execution (`T1053.005`, EID 110)

The persistence routine enumerates existing subfolders under `\System32\Tasks\Microsoft\Windows\` (skipping `AppID`) and selects one pseudo-randomly using `GetTickCount()`. This randomization was directly observed across runs: Run-1 registered `\Microsoft\Windows\AppListBackup\USOPrivate Kit` (Sysmon EID 11 Rec 4666), whereas Rerun-2 registered `\Microsoft\Windows\PushToInstall\USOPrivate Kit`.

Although the task XML specifies only `<BootTrigger />`, the installer immediately calls `ITaskFolder::GetTask` followed by **`IRegisteredTask::Run`**. In Rerun-2, `Microsoft-Windows-TaskScheduler/Operational` and Windows Security EID 4698 confirmed this exact sequence: task registration at `15:36:43.992 UTC` (EID 106, Rec 19; Security EID 4698, Rec 17562), followed 20 milliseconds later by **Event ID 110** ("Task triggered by user", Rec 25) launching `SkinInstaller.exe` (`PID 7748`, EID 129 Rec 22) as `NT AUTHORITY\SYSTEM`.

### Post-Reboot Persistence Verification and Timing Breakdown (EID 118)

To verify `<BootTrigger />` survivability empirically, the infected VM in Rerun-2 underwent a full offline reboot. Each post-reboot milestone is separated below so malware timing is not conflated with lab network listener initialization:

| Post-Reboot Milestone (Rerun-2) | Time (UTC) | Delta from Boot | Evidence Source & Notes |
|---|---|---:|---|
| System boot completed (`LastBootUpTime`) | `2026-12-27 15:39:53.500` | `0.0 s` | `reboot/boot_info.txt` |
| `USOPrivate Kit` triggered by `<BootTrigger />` | `2026-12-27 15:40:06.735` | `+13.2 s` | `TaskScheduler_Reboot.evtx` EID 118 (Rec 54); spawns `SkinInstaller.exe` (`PID 1504`, `SYSTEM`) |
| Remote thread injection into `svchost.exe` | `2026-12-27 15:40:11.548` | `+18.0 s` | `Sysmon_Reboot.evtx` EID 8 (Rec 8951 -> `PID 380`), followed by `svchost.exe -k netsvcs` (`PID 5080`, Rec 8970 at `15:40:11.935`) |
| First WebSocket frame captured by listener | `2026-12-27 15:40:55.454` | `+62.0 s` | `ws_mock_full.log` & Sysmon EID 3 (Rec 11146 at `15:40:55.442`); governed by FakeNet (`FixGateway`) + mock WS startup at `15:40:51.657 UTC` |

Full inspection of `Sysmon_Reboot.evtx` confirmed zero earlier EID 3 events between `15:40:11` and `15:40:55 UTC`, because the `hostonly` adapter lacked a default gateway (`DefaultRouteCount = 0`) until FakeNet-NG started at `15:40:51.657 UTC`. The `+62.0 s` mark therefore reflects lab listener startup rather than delayed malware beaconing.

One forensic ordering detail in `Sysmon_Reboot.evtx` was also verified: the EID 7 image load for `Rainmeter.dll` (`Rec 9465`, `UtcTime = 15:40:07.017Z`) carries a higher `EventRecordID` than EID 8 (`Rec 8951`, `15:40:11.548Z`) and EID 1 (`Rec 8970`, `15:40:11.935Z`). Its `SystemTime` field (`15:40:14.253Z`) confirms a ~7.2-second asynchronous hashing/signature verification flush delay by Sysmon under boot load.

![Figure 4: TaskScheduler EID 110, EID 118, and USOPrivate Kit XML](figures/fig04_tasksched_reboot_evtx.png)

*Figure 4: `chainsaw dump` extraction of `dynamic/rerun_20261227/reboot/evtx/TaskScheduler_Reboot.evtx` alongside key XML fields of `USOPrivate_Kit.xml`, demonstrating on-demand execution (EID 110), automatic startup execution after reboot (EID 118), `Hidden=true`, and principal `S-1-5-18`.*

---

## Privilege Escalation

The implant elevates privileges in two consecutive stages: bypassing UAC from Medium to High integrity, then escalating from High integrity to `NT AUTHORITY\SYSTEM` via Task Scheduler.

### UAC Bypass via AppInfo ALPC RPC and Debug Object — UACMe #59 (`T1548.002`, `T1134.004`)

Pre-detonation inspection of the lab VM (`Windows 10 Pro 22H2 Build 19045.2965`) recorded the following UAC configuration and token privileges:

```text
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System
  EnableLUA                  = 1
  ConsentPromptBehaviorAdmin = 5   (Default: auto-elevate signed Windows binaries)
  PromptOnSecureDesktop      = 1

whoami /groups (Interactive Session 1 - DESKTOP-HS743MH\ft):
  BUILTIN\Administrators         Group used for deny only
  Mandatory Label\Medium Mandatory Level  (S-1-16-8192)
```

Correlating disassembly of `Rainmeter_stage2_unpacked.bin` with Sysmon telemetry confirms James Forshaw's **AppInfo ALPC RPC + Debug Object** method (**UACMe #59**, `ucmDebugObjectMethod`). Compatibility boundaries are significant: this method succeeds on split-token local `Administrators` accounts under default UAC (`ConsentPromptBehaviorAdmin = 5`) on Windows 10 as tested, but **fails for standard non-administrator users**, fails under *Always Notify* (`ConsentPromptBehaviorAdmin = 2`), and according to the public UACMe catalog **has been mitigated by Microsoft in Windows 11 24H2/26H2** (`26100`/`26300`).

The Run-1 elevation sequence proceeded in five steps:

1. The implant decrypts the AppInfo RPC interface UUID (`201ef99a-7fa0-444c-9399-19ba84f12a1a` over `ncalrpc`) and calls `RAiLaunchAdminProcess` on `C:\windows\system32\winver.exe` with `DEBUG_PROCESS`, spawning `winver.exe` (`PID 2388`, Medium) at `03:31:00.568 UTC` (Rec 4631). It then retrieves the thread debug object handle via `NtQueryInformationProcess` and re-attaches it via `DbgUiSetThreadDebugObject`.
2. It issues a second `RAiLaunchAdminProcess` call for the auto-elevating binary `C:\windows\system32\taskmgr.exe`. AppInfo invokes `consent.exe` (`PID 1488`, Rec 4632) silently under default UAC and spawns `Taskmgr.exe` (`PID 4044`, High integrity) at `03:31:00.885 UTC` (Rec 4638) attached to the malware's debug object.
3. Calling `WaitForDebugEvent` captures `CREATE_PROCESS_DEBUG_EVENT` (`dwDebugEventCode == 3`), generating Sysmon EID 10 (Rec 4639) with `GrantedAccess = 0x12367b` — a mask lacking `PROCESS_CREATE_PROCESS` (`0x80`) but containing **`PROCESS_DUP_HANDLE` (`0x40`)**.
4. Leveraging `PROCESS_DUP_HANDLE`, the implant calls `NtDuplicateObject(hTaskmgr, -1, -1, &hFullTaskmgr, 0x1f0fff, 0, 0)` to duplicate the elevated `Taskmgr.exe` pseudo-handle into a full `PROCESS_ALL_ACCESS` (`0x1f0fff`) handle.
5. Finally, it populates `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` (`0x20000`) with `hFullTaskmgr` and calls `CreateProcessAsUserW` (`dwCreationFlags = 0x80210`, Rec 4641) to spawn `20261223.exe` (`PID 5840`, High integrity, `PPID 4044`) at `03:31:00.904 UTC` (Rec 4640), inheriting `Taskmgr.exe`'s High-integrity token.

![Figure 5: Sysmon EID 1 and EID 10 evidence for UACMe #59](figures/fig05_sysmon_uac59_evtx.png)

*Figure 5: `chainsaw dump` extraction from `dynamic/extracted/evtx/Sysmon_Operational.evtx` (Rec 4631–4641) documenting UACMe #59: `winver.exe` (Medium), `Taskmgr.exe` (High), debug handle access `0x12367b` (Rec 4639), and the elevated child `20261223.exe` parented by `Taskmgr.exe` (Rec 4640).*

![Figure 6: radare2 disassembly of UACMe #59 and Stage-1 OpenProcess](figures/fig06_radare2_uac59_inject.png)

*Figure 6: `radare2` disassembly of `extracted/Rainmeter_stage2_unpacked.bin` showing `WaitForDebugEvent` (`0x18006b966`) followed by `NtDuplicateObject` requesting `0x1f0fff` (`0x18006b9f4`), alongside the `OpenProcess(0x1f0fff)` request used in Stage-1 `svchost.exe` injection (`0x18005c174`).*

A static fallback UAC bypass routine was also identified in the binary, spoofing the PEB as `explorer.exe` and leveraging elevated COM interfaces (`IFileOperation`, `IColorDataProxy`, and `bdeunlock.exe`). This fallback never executed in lab testing because UACMe #59 succeeded on the first attempt.

### Escalation from High Integrity to `NT AUTHORITY\SYSTEM`

Once elevated to High integrity, `20261223.exe` (`PID 5840` in Run-1; `PID 7744` in Rerun-2) immediately registers and invokes the `S-1-5-18` (`NT AUTHORITY\SYSTEM`) scheduled task, completing the full transition from Medium interactive user to `SYSTEM` in 1.27 seconds in Run-1 (0.81 seconds in Rerun-2).

---

## Stealth and Defense Impairment

In accordance with **MITRE ATT&CK Enterprise v20.2**, this section separates stealth techniques (**Stealth**, `TA0005`) from security-control tampering (**Defense Impairment**, `TA0112`). Beyond Hidden/`RHSN` attributes (`T1564.001`), signed-binary DLL side-loading (`T1574.001`), and string/config encryption (`T1027`), the implant relies on two-stage `svchost.exe` injection and an anti-analysis process blacklist.

### Two-Stage Process Injection into `svchost.exe` (`T1055`, `T1620`, `T1055.003`)

Run-1 Sysmon logs recorded only a single Event ID 8 (`CreateRemoteThread`) from `SkinInstaller.exe` (`PID 2764`) into the Schedule service `svchost.exe` (`PID 736`), yet memory scans confirmed active implant code and C2 networking inside `svchost.exe -k netsvcs` (`PID 1640`). Binary disassembly and Sysmon EID 10 explain both stages:

1. **Stage 1 — Reflective Shellcode Injection into Schedule `svchost.exe` (`T1055`, `T1620`):** `SkinInstaller.exe` (`PID 2764`) calls `OpenProcess` requesting `0x1f0fff` in code (Figure 6). Because the caller executes as `SYSTEM` on Windows 10, the kernel expands the granted mask to `GrantedAccess = 0x1f3fff` in Sysmon EID 10 (Rec 4680). The implant then executes `VirtualAllocEx`, `WriteProcessMemory` (copying `Rainmeter.bin`), `VirtualProtectEx`, and `NtCreateThreadEx`/`CreateRemoteThread` without calling `LoadLibrary` on any disk DLL (Sysmon EID 8 Rec 4681, `StartAddress = 0x0000014A2FE00000`), after which `SkinInstaller.exe` exits cleanly (`ResultCode = 0`).
2. **Stage 2 — Suspended `svchost.exe -k netsvcs` Spawn and Thread Hijacking (`T1055.003`):** Running inside `PID 736`, the implant queries `explorer.exe` (`PID 4348`, Sysmon EID 10 Rec 4684) to obtain the interactive desktop session ID (`Session 1`), duplicates its `SYSTEM` token with `TokenSessionId = 1`, and calls `CreateProcessAsUserW` with flags `0x434` (`CREATE_SUSPENDED | CREATE_NEW_CONSOLE | CREATE_UNICODE_ENVIRONMENT`) to spawn `C:\Windows\system32\svchost.exe -k netsvcs` (`PID 1640`, Rec 4685–4686). It writes `Rainmeter.bin` into `PID 1640`, updates primary thread registers `Rip` and `Rcx` via `GetThreadContext`/`SetThreadContext`, and calls `ResumeThread`. Because `CreateRemoteThread` is never invoked against `PID 1640`, no Sysmon EID 8 is generated for Stage 2.

![Figure 7: Sysmon EID 1, 8, and 10 evidence for two-stage svchost.exe injection](figures/fig07_sysmon_inject_evtx.png)

*Figure 7: `chainsaw dump` extraction from `dynamic/extracted/evtx/Sysmon_Operational.evtx` (Rec 4674–4686) showing `SkinInstaller.exe` (`SYSTEM`) obtaining `0x1f3fff` (Rec 4680), creating a remote thread in `svchost.exe` `PID 736` (Rec 4681), querying `Explorer.EXE` (Rec 4684), and spawning `svchost.exe -k netsvcs` `PID 1640` (Rec 4685–4686).*

### Full-System Memory Scan Coverage (Hollows Hunter and PE-sieve)

Whole-system memory scans with `Hollows Hunter v0.4.1` in Run-1 inspected 82 processes at T+30 s (`hh_T30`) and 81 processes at T+90 s (`hh_T90`). Only two system processes contained implanted payloads (`implanted_pe = 1`): `svchost.exe` `PID 736` and `svchost.exe` `PID 1640` (which also flagged `implanted_shc = 1` under `PE-sieve /shellc 3`). A third flagged process, `PID 664` (`fakenet.exe`, `hdr_modified = 19`, `implanted_pe = 0`), was a PyInstaller false positive from the lab tool FakeNet-NG.

Between 14 and 15 kernel/PPL-protected processes (`System`, `Registry`, `smss.exe`, `csrss.exe`, `wininit.exe`, `services.exe`, `Sysmon64.exe`, `SecurityHealthService.exe`, `SgrmBroker.exe`, three PPL `svchost.exe` instances, `upfc.exe`, and `Taskmgr.exe`) refused handle open access. Outside those protected processes, no other process was compromised. Post-reboot scanning (`15:41:15 UTC`) reproduced the exact same two-process footprint on `svchost.exe` `PID 380` and `PID 5080`.

![Figure 8: Hollows Hunter memory scan summary](figures/fig08_hollowshunter_pesieve.png)

*Figure 8: `Hollows Hunter` output (`dynamic/extracted/hh_T30/summary.json`) showing 82 processes scanned with 3 suspicious hits: `svchost.exe` `PID 736` and `PID 1640` (`implanted_pe=1`) plus `fakenet.exe` `PID 664` (`implanted_pe=0`, lab utility).*

### 14-Tool Anti-Analysis Blacklist and BSOD Trigger Mechanism

Static analysis identified a process-monitoring routine comparing active processes against 14 concatenated analysis and debugging tool names: `procexp.exe`, `qmhunt.exe`, `procexp64.exe`, `x32dbg.exe`, `userassistview.exe`, `lastactivityview.exe`, `tcpview64.exe`, `x64dbg.exe`, `ProcessHacker.exe`, `autoruns.exe`, `tcpview.exe`, `handle.exe`, `ollydbg.exe`, and `Procmon64.exe`.

On a match, the routine elevates its own process to critical status via `NtSetInformationProcess` (`ProcessBreakOnTermination = 0x1d`) and `RtlSetProcessIsCritical(TRUE, NULL, 0)`, then immediately calls `ExitProcess(0)`. Because the implant runs as `NT AUTHORITY\SYSTEM`, terminating a critical process is designed to trigger an immediate **Blue Screen of Death (`0x000000EF CRITICAL_PROCESS_DIED`)**.

Cross-reference analysis shows this blacklist check is invoked only after the C2 server returns a `cmd_id = 0x1` session response. Consistent with this code path, launching `Procmon64.exe` at the end of Rerun-2 without sending `cmd_id = 0x1` from the mock server left the VM stable with no crash. The BSOD trigger is therefore confirmed statically in reachable code but **was not observed live during offline detonation**.

### Static Defense Impairment Capabilities (`T1685`, `T1685.005`, `T1686`)

Three defense-impairment mechanisms exist as operator-triggered C2 capabilities and did not activate autonomously offline: modifying Windows Defender exclusions/settings via WMI `ROOT\Microsoft\Windows\Defender` (`MSFT_MpPreference`, `T1685`), blocking all or selective network traffic via Windows Filtering Platform (`BlockAllTrafficSession` and `NetstatBlockSession`, `T1686`), and clearing `Application`, `System`, `Setup`, and `Security` logs via `ClearEventLogW` in module `xevlog` (`T1685.005`). Post-detonation checks (`defender_post.txt`) confirmed `ExclusionPath` remained empty and `DisableRealtimeMonitoring` remained `False` (real-time protection remained active / not disabled).

### Implant Capability Matrix (`server_rs`)

The command dispatcher maps 17 modules (`xjoin`, `xfile`, `xscreen`, `xprocess`, `xservice`, `xshell`, `xregistry`, `xproxy`, `xnetstat`, `xkeylog`, `xevlog`, `xwindow`, `xsoft`, `xtask`, `xvideo`, `xchat`, `xtginfo`) plus top-level handlers. The table below strictly separates dynamically observed behavior from statically confirmed code:

| Capability | Verification Status | Code Evidence and Technical Notes |
|---|---|---|
| UAC bypass (UACMe #59), `BootTrigger` task, 2-stage `svchost.exe` injection, WebSocket beacon | **Observed live** | Recorded across Run-1 and Rerun-2, including post-reboot EID 118 and post-101 binary frames |
| Screen monitoring, `tscon` takeover, and webcam (`xscreen`, `xvideo`) | **Confirmed in reachable code** | Uses `BitBlt`, DXGI/D3D11/DirectDraw, H.264 encoders (`nvEncodeAPI64`/`amfrt64`/`libvpl`/`x264`), `PrivacyScreenClass`, `WTSConnectSessionW`, and `/c tscon ... /dest:console` |
| HVNC (*Hidden Virtual Network Computing*) | **Not present in code** | No imports or calls to `CreateDesktopW`, `SwitchDesktop`, or `OpenDesktopW`; uses `OpenInputDesktop` + `SetThreadDesktop` for standard interactive desktop capture only |
| Keylogger (`xkeylog`) and clipboard monitoring | **Confirmed in reachable code** | Installs `SetWindowsHookExW` (`[PROCESS:]`/`[TITLE:]`/`[USERID:]`/`[TIME:]`) alongside `SetClipboardViewer`, `GetClipboardData`, and `SetClipboardData` |
| Telegram session archiving and `Telegram.exe` UI patch (`xtginfo`) | **Confirmed in reachable code** | Archives 5 `tdata` account slots via `rar.exe` and patches `ProxyIcon::paintEvent` & `Widget::paintEvent` with `0xC3` (`RET`); did not run autonomously in lab |
| Local Administrator account creation (`T1136.001`) | **Confirmed in reachable code** | Calls `NetUserAdd` and `NetLocalGroupAddMembers("Administrators")` from a remote command handler |
| Windows Filtering Platform (WFP) traffic blocking (`T1686`) | **Confirmed in reachable code** | Implements `BlockAllTrafficSession` (all IPv4/IPv6) and `NetstatBlockSession` (per-IP/process/port via `xnetstat`) |
| Windows Defender exclusions/disabling via WMI (`T1685`) | **Confirmed in reachable code** | Queries `ROOT\Microsoft\Windows\Defender` (`MSFT_MpPreference`); in lab, `ExclusionPath` remained empty and `DisableRealtimeMonitoring` remained `False` (real-time protection active) |
| Windows Event Log clearing (`xevlog`, `T1685.005`) | **Confirmed in reachable code** | Invokes `ClearEventLogW` on `Application`, `System`, `Setup`, and `Security` on operator command |
| Locked-file reading via Volume Shadow Copy (`VSSAPI.DLL`) | **Confirmed in reachable code** | Called by module `xfile` to read locked files, not to delete shadow copies |
| Critical process flag (`RtlSetProcessIsCritical`) | **Confirmed in reachable code** | Invoked exclusively alongside `ExitProcess(0)` as a BSOD trigger when 1 of 14 blacklisted tools is detected after C2 check-in, not as persistent anti-tamper protection |
| Masked ChaCha20 and custom TLS 1.3 cryptography | **Confirmed in reachable code** | Masked ChaCha20 active on config & WS frames; custom TLS 1.3 (`x25519` + BCrypt `AES-GCM`/`CHACHA20_POLY1305`) implemented for `WSS` mode |

---

## Command and Control

All recorded network traffic occurred inside the isolated lab network against FakeNet-NG (Run-1) and the local mock WebSocket server (Rerun-2). Because `156[.]251[.]16[.]220:2222` was never contacted on the internet, **live C2 server status is unknown**; findings below describe client-side implant behavior and protocol mechanics.

### Run-1 Precision Measurements (FakeNet-NG HTTP 200 OK)

Reconciling Sysmon EID 1 (`03:30:59.877 UTC`) with `packets_20261227_103027.pcap` places the first TCP SYN at **Frame `#1333` (`2026-12-27 03:31:01.408775 UTC`)**, exactly **1.532 seconds** after `20261223.exe` started and 91 milliseconds after `svchost.exe` `PID 1640` spawned.

Over 344.795 seconds (`03:31:01.409` to `03:36:46.204 UTC`), `svchost.exe` (`PID 1640`) transmitted exactly **800 TCP SYN** packets to `156[.]251[.]16[.]220:2222` (799 progressing to 158-byte HTTP WebSocket Upgrade requests), matching 800 Sysmon EID 3 TCP/2222 records from `PID 1640` (one additional EID 3 to that IP was UDP/137 NBNS from `System` PID 4). Inter-connection timing reflects the 4-slot config layout: **200 bursts of 4 rapid connections** (31–60 ms apart) separated by 1.5–1.6 s pauses (median 0.0495 s, mean 0.4315 s). Because FakeNet-NG replied with `HTTP/1.0 200 OK` rather than `101 Switching Protocols`, the implant rejected each reply and reconnected without sending application data.

### Rerun-2 Post-Handshake Protocol Observation (Mock WebSocket `101`)

In Rerun-2, FakeNet-NG (`MockWSForwarder2222`) forwarded TCP/2222 to a local RFC 6455 mock WebSocket server returning `HTTP/1.1 101 Switching Protocols` with a valid `Sec-WebSocket-Accept` header. Immediately upon receiving `101`, `svchost.exe` (`PID 7664` in Phase 1; `PID 5080` post-reboot) sent a **50-byte masked binary WebSocket frame (`FIN=1, opcode=0x2`, 56 bytes on TCP)**. The excerpt below is verbatim from `ws_mock.log` except that the C2 IP address has been defanged for publication:

```text
[Rerun-2 Phase 1 — dynamic/rerun_20261227/phase1/ws_mock.log (C2 IP defanged for publication)]
2026-12-27T15:36:44.229964Z | CONN#1 accepted from ('192.168.153.128', 49687)
2026-12-27T15:36:44.229964Z | CONN#1 HTTP_REQ (158B):
  GET / HTTP/1.1
  Host: 156[.]251[.]16[.]220:2222
  Upgrade: websocket
  Connection: Upgrade
  Sec-WebSocket-Key: lX2HRlaX5T8y1bn03xGZ8g==
  Sec-WebSocket-Version: 13
2026-12-27T15:36:44.245595Z | CONN#1 SENT 101 Switching Protocols (Accept=ucDdempNbgxDS90zwAlqcCwH0WA=)
2026-12-27T15:36:44.245595Z | CONN#1 FRAME#1 fin=1 op=2 masked=1 len=50
  RAW (50B): 0c000000 1c251d11253d3d29183c30240000 [32B masked-ChaCha20 ciphertext]
  DECODED:   key_len=12, hdr_key=1c251d11253d3d29183c3024, session_id=0x0,
             param=0, cmd_id=0x0, raw_len=0, comp_len=0, flags=0, magic=0x02072024
```

![Figure 9: Wireshark capture of WebSocket 101 handshake and 50-byte binary frame](figures/fig09_wireshark_ws.png)

*Figure 9: Wireshark view of `dynamic/rerun_20261227/phase1/fakenet_out/packets_20261227_223623.pcap` (filter `tcp.port == 2222 && tcp.len > 0`) displaying `GET / HTTP/1.1` (`#688`), `101 Switching Protocols` (`#692`), and the 50-byte masked binary WebSocket frame (`#694`, `Len: 56`, starting `82 b2`).*

Reconciling the mock server logs against PCAP captures accounts for the frame count differences observed in Suricata testing:

- **Rerun-2 Phase 1:** `ws_mock.log` and `dynamic.pcapng` captured all **5 connections and 5 binary 50-byte frames** (source ports `49687`, `49695`, `49702`, `49703`, and `49707`; 30-second timeout followed by 0.53-second reconnect). In FakeNet's `packets_20261227_223623.pcap` (1,502 total packets), the final C2 port-2222 packet recorded was Frame `#1406` (`15:38:15.886 UTC`, Connection #4) before Connection #5 (`15:38:46.453 UTC`) was flushed, leaving 4 connections and 4 binary frames in that PCAP.
- **Rerun-2 Post-Reboot:** `ws_mock_full.log` recorded **2 complete connections and 2 binary frames** (port `49676` at `15:40:55.439 UTC` and port `49680` at `15:41:25.986 UTC`). FakeNet's `packets_20261227_224055.pcap` terminated at `#182` immediately after Connection #2's HTTP Upgrade when FakeNet shut down, capturing 2 Upgrade requests and 1 binary frame (`#13`/`#14`).

### Binary Protocol Specification, Encrypt-Then-Compress Order, and Alternative Transports (`T1071.001`, `T1571`, `T1573.001`)

Disassembly of packet serialization and deserialization routines (`technical_appendix.md` Section 5) confirmed four protocol details:

1. **50-byte header (`0x32` bytes):** 4-byte random `key_len` (4–14), 14-byte `hdr_key` (random bytes `0x10..0x3f`), and 32-byte core header encrypted with masked ChaCha20 using `hdr_key[:key_len]`. Decryption yields `session_id` (8 B), `param` (4 B), `cmd_id` (4 B), `raw_len` (4 B), `comp_len` (4 B), `flags` (4 B), and constant **`magic = 0x02072024`** (4 B).
2. **Encrypt-then-compress payload order (confirmed in both directions):** Although unusual, disassembly verified both directions explicitly: on **SEND**, the implant executes **masked-ChaCha20 encryption first** (using the 41-character static key) followed by **zlib compression** (`miniz_oxide` level 6, with size checks and exceptions for `cmd_id = 0x4019` and `0x20004001`); on **RECV**, it performs **zlib decompression first**, followed by **masked-ChaCha20 decryption**. Partial compressibility remains because the `00 ff ff` mask leaves one-third of plaintext bytes un-XORed.
3. **Session flow:** The initial 50-byte frame is a zero-payload probe (`cmd_id = 0x0`). The implant waits 30 seconds for a `0x02072024` server reply with `cmd_id = 0x1`, which triggers host profiling, the 14-tool blacklist check, and encrypted registration.
4. **Alternative static transports:** Although all four configuration slots in build `1222` specify plaintext `WS`, decrypted strings and network handlers confirm static support for raw **`TCP`**, **`HTTP`**, **`WSS` (WebSocket over custom TLS 1.3)**, and **`UDP/KCP`**.

---

## Impact

### Autonomous Access Audit Across 15 Tested Honeyfiles (WhatsApp, Browsers, Documents, and Telegram)

To evaluate whether the implant accesses messaging or browser data autonomously without C2 instructions, 16 honeyfile targets (Chrome/Edge/Firefox WhatsApp Web artifacts, classic and UWP WhatsApp Desktop databases, decoy documents, and Telegram Desktop `tdata` files `key_datas` and `D877F783D5D3EF8Cs`) were monitored simultaneously via **Process Monitor (`procmon.csv`, 1,457,850 rows)** and **NTFS Audit SACL (Windows Security EID 4663)** during Rerun-2 Phase 1.

Pre-detonation verification (`honeyfiles_pre.csv`) confirmed that one file (`Chrome\Local Storage\leveldb\000003.log`) had already been rotated away by `chrome.exe` prior to launching the malware. Across the **15 effectively tested honeyfiles** over ~**140 seconds** (`15:36:43–15:39:03 UTC`) with zero C2 commands received, all 15 remained `INTACT` with **zero reads, directory listings, or writes** by `20261223.exe`, `SkinInstaller.exe`, or `svchost.exe`:

| Honeyfile Category | Tested Count | Post-Detonation Integrity | Malware / `svchost.exe` Access (Procmon & EID 4663) |
|---|---:|---|---|
| Chrome IndexedDB (`https_web.whatsapp.com_0.indexeddb.leveldb\000003.log`) | 1 | `INTACT` | **0 accesses** |
| Edge IndexedDB & Local Storage (`000003.log`) | 2 | `INTACT` (2/2) | **0 accesses** |
| Firefox (`cookies.sqlite`, `key4.db`, `logins.json`, `whatsapp_session_honey.sqlite`) | 4 | `INTACT` (4/4) | **0 accesses** |
| WhatsApp Desktop Classic (`AppData\Roaming\WhatsApp\...`) | 2 | `INTACT` (2/2) | **0 accesses** |
| WhatsApp Desktop UWP (`Packages\5319275A.WhatsAppDesktop_...\LocalState\...`) | 2 | `INTACT` (2/2) | **0 accesses** |
| Decoy Documents (`WhatsApp_Recovery_Honey.txt`, `Transaction_2026_Honey.txt`) | 2 | `INTACT` (2/2) | **0 accesses** by malware (indexed only by `SearchProtocolHost.exe` in EID 4663) |
| Telegram Desktop (`AppData\Roaming\Telegram Desktop\tdata\key_datas`, `D877F783D5D3EF8Cs`) | 2 | `INTACT` (2/2) | **0 accesses** |
| *Excluded pre-detonation:* Chrome Local Storage (`leveldb\000003.log`) | 0 (1 missing pre-run) | `MISSING_BEFORE_DETONATION` | Rotated by `chrome.exe` prior to `20261223.exe` execution |

### Telegram Session Archiving and UI Memory Patching Module (`xtginfo`, `cmd_id = 0x21000`)

Although inactive without a live C2 command, cross-references from `\tdata`, `\Telegram.exe`, `ProxyIcon::paintEvent`, and `Widget::paintEvent` confirm two reachable routines under command `xtginfo` (`0x21000`):

1. **Five-account Telegram `tdata` archiving (`T1552.001`, `T1005`, `T1560.001`):** Invokes `cmd.exe /c rar.exe a "tdata_<...>.rar" ... -m5` targeting `tdata\key_datas`, `tdata\settingss`, and session files (`s`, `configs`, `maps`) across five fixed Telegram Desktop account directories (`D877F783D5D3EF8C`, `A7FDF864FBC10B77`, `F8806DD0C461824F`, `C2B05980D9127787`, and `0CA814316818D8F6`).
2. **In-memory patching of `Telegram.exe` UI functions:** Resolves `Telegram.exe` from the `\tdata` path, attaches to or relaunches the process, scans memory with two byte patterns (AOB) to locate Qt functions `Window::ConnectionState::Widget::ProxyIcon::paintEvent` and `Window::ConnectionState::Widget::paintEvent`, and overwrites the first byte of each with **`0xC3` (`RET`)** via `VirtualProtectEx`, `WriteProcessMemory`, and `FlushInstructionCache`. As code fact, this suppresses rendering of the connection-status and proxy-icon widgets; analytically, this is **hypothesized** to conceal proxy or connection status changes from the user inside Telegram's interface.

---

## What This Means for Victims

For organizations or individuals who extract and execute this archive on a Windows endpoint, five operational implications apply:

1. **Rapid `SYSTEM` compromise on Windows 10 split-token admin hosts:** Under default UAC on Windows 10, a single user click escalates from Medium integrity to `NT AUTHORITY\SYSTEM` inside `svchost.exe` in under two seconds. Standard non-administrator accounts, UAC *Always Notify*, and Windows 11 24H2/26H2 break the primary UACMe #59 escalation path (though a static COM fallback exists in the binary).
2. **Zero offline honeyfile reads do not mean WhatsApp or Telegram accounts are safe online:** While `server_rs` contains no autonomous WhatsApp extractor, an operator on an active C2 server can immediately execute `xtginfo` to steal Telegram Desktop sessions and combine `xscreen`, `xkeylog`, `xfile` (with VSS locked-file access), and `xproxy` to hijack open WhatsApp Web/Desktop sessions or browser credentials.
3. **Persistence survives reboot automatically:** Unlike session-only loaders, `USOPrivate Kit` (`<BootTrigger />`, `S-1-5-18`) automatically re-injects `svchost.exe` within ~18 seconds of system startup. Deleting files without rebooting leaves the in-memory `svchost.exe` implant active.
4. **Incident responders face a potential BSOD anti-analysis hazard on live hosts:** Running any of the 14 blacklisted Sysinternals/debugging tools (such as `Procmon64.exe`, `autoruns.exe`, or `procexp64.exe`) while a live C2 session is authenticated can trigger a `CRITICAL_PROCESS_DIED` crash according to static code analysis, potentially destroying volatile memory evidence if acquisition has not completed.
5. **Session revocation must follow full host eradication or reimage:** Logging out of Telegram Desktop or WhatsApp Linked Devices before isolating and reimaging/cleaning the compromised Windows host provides only temporary relief, as persistent `SYSTEM` access allows immediate re-compromise.

---

## Attribution and Confidence Assessment

Based on binary architecture, embedded configuration, network protocol, and cross-case comparison, **this activity is currently unattributed to any named threat actor or public malware family**.

### Binary Indicators and Attribution Boundaries

The final implant is a custom x64 Rust RAT internally named `server_rs` (`Server64`, `ServerRsChatWnd`, `ServerRsLogon`, `CutActiveRs`, `SERVER_RS_ENDPOINT`) with build tag `1222`. Numerous diagnostic/error strings appear in Simplified Chinese alongside targets for security tools common in China (`kill360`, `killqqpc`, `ZhuDongFangYu.exe`, `QQPCRTP.exe`, and `qmhunt.exe`). These linguistic and AV-target cues suggest a Chinese-speaking developer environment, but are insufficient to identify a specific operator or intrusion group.

### Comparison with Case 1 and Acronis TRU Research (17 December 2026)

| Comparison Dimension | This Case (`server_rs` / Rainmeter) | Case 1 (`32-PAN-JJHWG6500Z` / Winos 4.0) | Acronis TRU Report (17 December 2026) | Overlap Assessment |
|---|---|---|---|---|
| Reported delivery vector | ZIP archive (`Unmatched_Transaction_List_20261130.zip`) via WhatsApp | `.img` disk image via WhatsApp | Business lures (`.exe`, `.zip`/`.vbs`, `.img`) via WhatsApp | **Common lure channel** |
| Initial execution & UAC bypass | Signed Rainmeter `SkinInstaller.exe` + Rust DLL side-load + UACMe #59 | Signed Evernote + C++/MFC VMProtect DLL side-load + `CMSTPLUA` | Signed-binary DLL side-loading + UAC bypass (plus ManageEngine RMM path) | **Generic technique overlap only** |
| Implant architecture & language | Pure x64 Rust RAT (`server_rs`), no kernel driver | x86 C++/MFC loader (Winos 4.0, `FaCai2024`, `IpDates_i4`), dual Ring-0 BYOVD | ManageEngine RMM + Go/C `WA Extractor` (Python launcher) + `WA Sync` + some Winos 4.0 | **Distinct codebases** |
| C2 protocol & hosting | Plaintext WebSocket TCP/2222, masked ChaCha20 (`0x02072024`) to raw IP `156[.]251[.]16[.]220` | 16-byte TCP HP-Socket to `shjwnq[.]cc` + Alibaba Cloud OSS | ~50 ManageEngine servers + Alibaba/Tencent Cloud buckets (`WSBackup`/`WsSync`) | **0 IOC matches** |
| Messaging target focus | On-demand Telegram `tdata` archiving + UI patch (`xtginfo`); no automated WA extractor | 0 local WA reads offline; Stage-3/4 unavailable | Automated WhatsApp Web & browser cookie theft (`WA Extractor` / `WA Sync`) | **Different operational modules** |

Conclusion: **0 IOC matches** exist against either Case 1 or the 17 December 2026 Acronis TRU publication across hashes, IPs, domains, cloud buckets, payload names, and task names. Shared broad techniques (WhatsApp lures, signed-binary DLL side-loading, UAC bypass) are widespread across unrelated threat actors and do not establish a shared operator.

### Remaining Unknowns

- Live operational state of `156[.]251[.]16[.]220:2222`, operator commands issued after `cmd_id = 0x0`, and whether secondary plugins are delivered dynamically.
- Forensic provenance of the initial WhatsApp delivery (sender account, timestamp, message context, and original download artifact).

---

## Timeline and Diamond Model

Figure 10 consolidates Run-1 and Rerun-2 (including post-reboot verification) in UTC, and Figure 11 summarizes the intrusion elements in the Diamond Model.

![Figure 10: Chronological lab detonation timeline](figures/fig10_timeline.png)

*Figure 10: Reconciled UTC timeline for Detonation 1 (Run-1) and Consolidated Rerun plus Reboot Verification (Rerun-2).*

| Time (UTC) | Run | Source & Location | Observed Event |
|---|---|---|---|
| `2026-12-27 03:30:57.611` | Run-1 | Sysmon EID 11 (Rec 4608–4611) | `7z.exe` extracts `20261223.exe`, `Rainmeter.dll` (`Hidden`), and `Rainmeter.bin` (`Hidden`) |
| `2026-12-27 03:30:59.877` | Run-1 | Sysmon EID 1 (Rec 4624) | `20261223.exe` (`PID 6844`, Medium, `DESKTOP-HS743MH\ft`) launches (`T+0.000 s`) |
| `2026-12-27 03:30:59.908` | Run-1 | Sysmon EID 7 (Rec 4629) | Side-loads `Rainmeter.dll` (`T+0.031 s`); export `ord_8` loads `Rainmeter.bin` |
| `2026-12-27 03:31:00.568` | Run-1 | Sysmon EID 1 (Rec 4631–4632) | UACMe #59 begins: AppInfo ALPC RPC launches `winver.exe` (`PID 2388`) then `consent.exe` (`PID 1488`) |
| `2026-12-27 03:31:00.885` | Run-1 | Sysmon EID 1/10 (Rec 4638–4641) | `Taskmgr.exe` (`PID 4044`, High) spawns; `WaitForDebugEvent` (`0x12367b`) -> `NtDuplicateObject(0x1f0fff)` -> `20261223.exe` (`PID 5840`, High, `PPID 4044`) spawns at `03:31:00.904` |
| `2026-12-27 03:31:01.111` | Run-1 | Sysmon EID 11/1 (Rec 4666, 4674) | `\Microsoft\Windows\AppListBackup\USOPrivate Kit` created; `SkinInstaller.exe` (`PID 2764`, `SYSTEM`) spawns at `03:31:01.148` |
| `2026-12-27 03:31:01.236` | Run-1 | Sysmon EID 10/8 (Rec 4680–4681) | `SkinInstaller.exe` (`PID 2764`) opens Schedule `svchost.exe` (`PID 736`, `0x1f3fff`) and injects remote thread |
| `2026-12-27 03:31:01.317` | Run-1 | Sysmon EID 1/10 (Rec 4685–4686) | `svchost.exe` (`PID 736`) spawns `svchost.exe -k netsvcs` (`PID 1640`, `CREATE_SUSPENDED`) and hijacks primary thread |
| `2026-12-27 03:31:01.409` | Run-1 | PCAP Frame `#1333` & `#1339` | First TCP SYN & 158 B WebSocket Upgrade to `156[.]251[.]16[.]220:2222` (`T+1.532 s`); 800 SYN total through `03:36:46.204 UTC` |
| `2026-12-27 15:36:43.204` | Rerun-2 | Sysmon EID 1 (Rec 4584) | Rerun `20261223.exe` (`PID 5860`, Medium) with Procmon, SACL, and local mock WS active |
| `2026-12-27 15:36:43.846` | Rerun-2 | `procmon.csv` (`PID 7744`, `22:36:43 WIB`) | Stages `SkinInstaller.exe`, `Rainmeter.dll`, and `Rainmeter.bin` to `C:\Program Files\Common Files\` (`RHSN`) |
| `2026-12-27 15:36:43.992` | Rerun-2 | TaskSched EID 106/110/129; Sec 4698 | `\Microsoft\Windows\PushToInstall\USOPrivate Kit` registered and immediately triggered via `IRegisteredTask::Run` (EID 110) at `15:36:44.012` |
| `2026-12-27 15:36:44.230` | Rerun-2 | `ws_mock.log`; `dynamic.pcapng` | Mock WS returns `101`; `svchost.exe` (`PID 7664`) sends 5 binary 50 B frames (`cmd_id=0x0`, `magic=0x02072024`); 0 accesses on 15 tested honeyfiles (~140 s) |
| `2026-12-27 15:39:53.500` | Rerun-2 | `boot_info.txt` | Full offline VM reboot (`Boot +0.0 s`) |
| `2026-12-27 15:40:06.735` | Rerun-2 | TaskSched EID 118 (Rec 54); Sysmon Rec 7575 | `<BootTrigger />` automatically starts `USOPrivate Kit` (`Boot +13.2 s`) -> `SkinInstaller.exe` (`PID 1504`, `SYSTEM`) |
| `2026-12-27 15:40:11.548` | Rerun-2 | Sysmon EID 8/1 (Rec 8951, 8970) | Injects `svchost.exe` `PID 380` (`Boot +18.0 s`), spawns `svchost.exe -k netsvcs` `PID 5080` (`15:40:11.935`) |
| `2026-12-27 15:40:55.454` | Rerun-2 | `ws_mock_full.log`; `hh/summary.json` | First post-reboot 50 B binary frame (`Boot +62.0 s`, after listener started at `15:40:51.657Z`); Hollows Hunter confirms `implanted_pe=1` on PID 380 & 5080 |

![Figure 11: Diamond Model of intrusion analysis](figures/fig11_diamond_model.png)

*Figure 11: Diamond Model summarizing verified static and dynamic observations. Dashed edges indicate unattributed adversary and untested live C2 state.*

---

## Threat Hunting

Five hunting hypotheses below cover the complete execution chain. "Observed result in this case" reflects lab Sysmon, TaskScheduler, Security, and PCAP telemetry. KQL and SPL queries were reviewed against Microsoft Defender XDR and Splunk schemas but **have not been executed in a live production SIEM**; adapt index/field names before operational deployment. Queries retain raw IP addresses so they can be executed directly.

### 1. UACMe #59 Bypass via Elevated Non-System Child of `Taskmgr.exe` and Debug Access `0x12367b`
- **What to look for:** High-integrity non-system child processes spawned by `Taskmgr.exe`, `SkinInstaller.exe` running from `C:\Program Files\Common Files\`, or Sysmon EID 10 `ProcessAccess` targeting `taskmgr.exe` with `GrantedAccess = 0x12367b`.
- **Query (Microsoft Defender XDR KQL):**
```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where (InitiatingProcessFileName =~ "Taskmgr.exe"
         and ProcessIntegrityLevel == "High"
         and not(FolderPath startswith @"C:\Windows\System32\"
                 or FolderPath startswith @"C:\Windows\SysWOW64\"
                 or FolderPath =~ @"C:\Windows\explorer.exe"))
    or (FileName =~ "SkinInstaller.exe"
        and FolderPath contains @"\Program Files\Common Files\")
| project Timestamp, DeviceName, AccountName, ProcessIntegrityLevel,
          InitiatingProcessFileName, FolderPath, ProcessCommandLine, SHA256
| order by Timestamp desc
```
- **Observed result in this case:** Matches `20261223.exe` (High, `PPID = Taskmgr.exe`, Rec 4640 in Run-1; PID 7744 in Rerun-2) and `SkinInstaller.exe` in `Common Files` (PID 2764, 7748, 1504), paired with Sysmon EID 10 `0x12367b` (Rec 4639).

### 2. Rainmeter DLL Side-Loading Outside Official Installation Directories
- **What to look for:** Loading of `Rainmeter.dll` from staging folders (`Common Files`, `Downloads`, `Temp`, `Desktop`) outside standard `C:\Program Files\Rainmeter\` directories.
- **Query (Microsoft Defender XDR KQL):**
```kql
DeviceImageLoadEvents
| where Timestamp > ago(30d)
| where FileName =~ "Rainmeter.dll"
| where not(FolderPath startswith @"C:\Program Files\Rainmeter\"
            or FolderPath startswith @"C:\Program Files (x86)\Rainmeter\")
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath,
          FolderPath, SHA256
| order by Timestamp desc
```
- **Observed result in this case:** Matches 3 loads per fresh run (Medium `20261223.exe`, High `20261223.exe`, `SYSTEM` `SkinInstaller.exe`) and 1 load after reboot (`PID 1504`), with 0 false positives on the Case 1 negative control.

### 3. Hidden `SYSTEM` Scheduled Task `USOPrivate Kit` Registration and BootTrigger Execution
- **What to look for:** Creation or execution (`TaskScheduler/Operational` EID `106`, `110`, `118`, `129`, `200`, Security EID `4698`, or Defender `ScheduledTaskCreated`) referencing `USOPrivate Kit` or `Common Files\SkinInstaller.exe`.
- **Query (Splunk SPL):**
```spl
index=windows (
    (source="XmlWinEventLog:Microsoft-Windows-TaskScheduler/Operational" EventCode IN (106, 110, 118, 129, 200) (TaskName="*USOPrivate Kit*" OR Path="*Common Files\\SkinInstaller.exe*" OR ActionName="*Common Files\\SkinInstaller.exe*"))
    OR (source="XmlWinEventLog:Security" EventCode=4698 TaskName="*USOPrivate Kit*")
)
| table _time host source EventCode TaskName UserContext ProcessID Path ActionName
| sort _time
```
- **Observed result in this case:** Captures registration (`EID 106` & `4698`), immediate execution (`EID 110`, `129`, `200`), and post-reboot `<BootTrigger />` startup (`EID 118`, `129`, `200`) in Rerun-2.

### 4. Remote Thread Injection from Rainmeter `SkinInstaller.exe` into `svchost.exe`
- **What to look for:** `SkinInstaller.exe` (or renamed copy) creating a remote thread in `svchost.exe` (Sysmon EID 8), combined with UACMe #59 and side-loading telemetry.
- **Query (Splunk SPL):**
```spl
index=windows source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
(
    (EventCode=1 ParentImage="*\\Taskmgr.exe" IntegrityLevel="High" NOT Image="C:\\Windows\\System32\\*" NOT Image="C:\\Windows\\SysWOW64\\*" NOT Image="C:\\Windows\\explorer.exe")
    OR (EventCode=10 TargetImage="*\\taskmgr.exe" GrantedAccess="0x12367b")
    OR (EventCode=7 ImageLoaded="*\\Rainmeter.dll" NOT ImageLoaded="C:\\Program Files\\Rainmeter\\*" NOT ImageLoaded="C:\\Program Files (x86)\\Rainmeter\\*")
    OR (EventCode=8 SourceImage IN ("*\\SkinInstaller.exe", "*\\20261223.exe") TargetImage="*\\svchost.exe")
)
| table _time host EventCode User IntegrityLevel ParentImage SourceImage Image TargetImage ImageLoaded GrantedAccess CommandLine
| sort _time
```
- **Observed result in this case:** Captures Stage-1 remote thread injection into Schedule `svchost.exe` (`PID 736` in Run-1 and Rerun-2 Phase 1; `PID 380` post-reboot).

### 5. Outbound `svchost.exe` WebSocket Traffic to `156[.]251[.]16[.]220:2222` or Public Port 2222
- **What to look for:** `svchost.exe` initiating outbound TCP connections to `156.251.16.220:2222` or unusual public port `2222` endpoints. Note that IP-specific filters stop matching if the operator rotates infrastructure; pair with behavioral endpoint hypotheses 1–4 and Suricata `sid:2026122702`.
- **Query (Microsoft Defender XDR KQL):**
```kql
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName =~ "svchost.exe"
| where (RemoteIP == "156.251.16.220" and RemotePort == 2222)
     or (RemotePort == 2222 and RemoteIPType == "Public")
| project Timestamp, DeviceName, InitiatingProcessAccountName,
          InitiatingProcessFileName, InitiatingProcessId, InitiatingProcessCommandLine,
          LocalIP, LocalPort, RemoteIP, RemotePort, ActionType
| order by Timestamp desc
```
- **Observed result in this case:** Corresponds to 800 Sysmon EID 3 connections in Run-1 (`PID 1640`), 5 in Rerun-2 Phase 1 (`PID 7664`), and 2 post-reboot (`PID 5080`), cleanly excluding the unrelated `System` PID 4 UDP/137 event.

---

## Mitigation

### Reduce Exposure

- **Block C2 network indicator at the perimeter:** Block outbound TCP traffic to `156[.]251[.]16[.]220` port `2222` at perimeter firewalls and web proxies, and alert on non-standard outbound WebSocket traffic from `svchost.exe`.
- **Neutralize UACMe #59 (`ucmDebugObjectMethod`):** Enforce least-privilege daily accounts (non-members of local `Administrators`), configure UAC to *Always Notify* (`ConsentPromptBehaviorAdmin = 2`) for administrative accounts, and plan OS upgrades to **Windows 11 24H2 or newer**, where Microsoft mitigated UACMe #59.
- **Restrict unsigned DLL loading and untrusted staging:** Deploy WDAC / App Control for Business or AppLocker policies restricting unsigned DLL execution and untrusted binary execution from user-writable folders and `C:\Program Files\Common Files\` outside approved installers.
- **User awareness for messaging-delivered archives:** Train staff that legitimate financial reconciliation documents delivered via WhatsApp are never distributed as `.zip` archives containing `.exe` files.

### Check for Compromise

Run the following PowerShell inspection commands as Administrator on suspected Windows endpoints:

```powershell
# 1. Inspect hidden/system persistence files in Common Files
Get-ChildItem 'C:\Program Files\Common Files' -Force |
    Where-Object { $_.Name -in @('SkinInstaller.exe','Rainmeter.dll','Rainmeter.bin','SkinInstaller.cfg','install.lock') } |
    Select-Object FullName, Length, Attributes, CreationTimeUtc

# 2. Search for USOPrivate Kit under any randomized Windows task subfolder
Get-ScheduledTask | Where-Object {
    $_.TaskName -like '*USOPrivate*' -or ($_.Actions.Execute -like '*SkinInstaller.exe*')
} | Select-Object TaskPath, TaskName, State

# 3. Check for unauthorized local Administrators and Windows Defender tampering
Get-LocalGroupMember -Group 'Administrators'
Get-MpPreference | Select-Object ExclusionPath, DisableRealtimeMonitoring
```

### Actions if Confirmed

Follow this strict sequence to prevent evidence loss and re-compromise: **network isolation -> memory and log acquisition -> eradication and mandatory reboot -> post-reboot verification -> credential rotation**.

1. **Isolate host and block perimeter traffic:** Isolate the endpoint via EDR containment or disconnect switch/VLAN access, and block outbound TCP/2222 to `156[.]251[.]16[.]220`.
2. **Acquire volatile memory and event logs BEFORE rebooting:** Rebooting first destroys the in-memory `server_rs` implant inside `svchost.exe`. Capture a full memory dump (or `svchost.exe` dump) and export `Sysmon/Operational`, `TaskScheduler/Operational`, `Security`, and `System` EVTX logs.
   - **Operational BSOD warning:** Static code analysis shows that launching any of the 14 blacklisted tools (`Procmon64.exe`, `autoruns.exe`, `procexp.exe`, `procexp64.exe`, `ProcessHacker.exe`, `tcpview.exe`, `tcpview64.exe`, `handle.exe`, `x64dbg.exe`, `x32dbg.exe`, `ollydbg.exe`, `userassistview.exe`, `lastactivityview.exe`, or `qmhunt.exe`) while a live C2 session is active can trigger a `CRITICAL_PROCESS_DIED` BSOD. Although unobserved offline, avoid running these 14 tools directly on an infected host prior to memory acquisition.
3. **Eradicate, perform mandatory reboot, and re-verify:** For hosts confirmed to have communicated with an active C2 server, **full reimaging** after acquisition is the safest recovery standard. If temporary containment/cleanup is performed prior to reimage, deleting the task and files alone **does not terminate the resident implant inside `svchost.exe`**; a full reboot is mandatory after cleanup:

```powershell
# Remove hidden Scheduled Task regardless of randomized subfolder
Get-ScheduledTask | Where-Object { $_.TaskName -eq 'USOPrivate Kit' } | Unregister-ScheduledTask -Confirm:$false

# Strip Read-only, Hidden, System attributes and delete persistence files
foreach ($name in @('SkinInstaller.exe','Rainmeter.dll','Rainmeter.bin')) {
    $fp = Join-Path 'C:\Program Files\Common Files' $name
    if (Test-Path $fp) {
        attrib -r -h -s "$fp"
        Remove-Item -LiteralPath $fp -Force
    }
}

# MANDATORY: reboot host so in-memory svchost.exe implant is terminated
# Restart-Computer -Force

# Post-reboot verification: confirm task, files, and port 2222 connections are absent
Get-ScheduledTask | Where-Object { $_.TaskName -like '*USOPrivate*' }
Get-ChildItem 'C:\Program Files\Common Files' -Force | Where-Object { $_.Name -in @('SkinInstaller.exe','Rainmeter.dll','Rainmeter.bin') }
Get-NetTCPConnection -RemotePort 2222 -ErrorAction SilentlyContinue
```

4. **Revoke sessions and rotate credentials:** After the host is isolated or rebuilt, terminate all active sessions and rotate credentials for accounts used on the endpoint — especially **Telegram Desktop** (terminate all other sessions and enable 2FA password) and **WhatsApp Web/Desktop** (remove all linked devices).

---

## Indicators

### Atomic Indicators

| Type | Value (Defanged) | Context | Status |
|---|---|---|---|
| `ip_port` | `156[.]251[.]16[.]220:2222` | WebSocket C2 endpoint (4 identical slots at `0x9f040`; live server status untested) | Observed (lab) |
| `protocol_magic` | `0x02072024` (`24 20 07 02` LE) | 4-byte magic inside 50-byte masked-ChaCha20 header after `101 Switching Protocols` | Observed (lab) |
| `file_path` | `C:\Program Files\Common Files\SkinInstaller.exe` | Signed `20261223.exe` staged with `RHSN` attributes (suspicious context) | Observed |
| `file_path` | `C:\Program Files\Common Files\Rainmeter.dll` | Malicious Rust DLL loader staged with `RHSN` attributes | Observed |
| `file_path` | `C:\Program Files\Common Files\Rainmeter.bin` | Reflective shellcode container staged with `RHSN` attributes | Observed |
| `scheduled_task` | `\Microsoft\Windows\<RandomSubfolder>\USOPrivate Kit` | Hidden `SYSTEM` `BootTrigger` task (`AppListBackup` in Run-1; `PushToInstall` in Rerun-2) | Observed |
| `crypto_key` | `f5f+daefsda3f52sxzvcx0vfewfazvfcdsafd4169` | 41-character ASCII masked-ChaCha20 key (stored as 42 B with `\x00` before runtime trim) | Static |
| `internal_name` | `server_rs`, `Server64`, `ServerRsChatWnd`, `ServerRsLogon`, `1222` | Internal Rust RAT identifiers and configuration build tag | Static |

### Computed Indicators

| File and Context | Hash | Verdict | Status |
|---|---|---|---|
| `Unmatched_Transaction_List_20261130.zip`<br>Initial financial lure ZIP archive (614,705 B) | SHA-256<br>`cf21d8ea2824771048428a8d834bda9d8ce7373704f6325a0677d46ac1292b2c`<br>MD5<br>`277728554d66cb22e3cd542c3547a8c0` | `malicious` | Observed |
| `20261223.exe` / `SkinInstaller.exe`<br>Legitimate Rainmeter binary signed by SignPath Foundation (476,464 B; **do not globally block** if Rainmeter is authorized) | SHA-256<br>`2f05f62e970cc03a5efb97baa7fe235724c741a1a2b692f5e0a3c09e206a82ad` | `benign_abused_do_not_block` | Observed |
| `Rainmeter.dll` (`rustdll.dll`)<br>Malicious x64 Rust side-loading loader, Hidden (325,120 B) | SHA-256<br>`a53cc3fd95675301c3c0d863295062bf3b210cf01fe359fe0b3c676ebd7ee71d`<br>MD5<br>`5437510cdb681377c82b1f6bf3cf8b0c` | `malicious` | Observed |
| `Rainmeter.bin`<br>Reflective shellcode stub `0xd40` B + compressed payload, Hidden (542,830 B) | SHA-256<br>`86dd45c3eaf23a04a01898231e69ee9756ab86a75535d8d956a2ab1dfe788774`<br>MD5<br>`210aa3e876dd55f9224eaf417ce8e2ec` | `malicious` | Observed |
| `Rainmeter_stage2_unpacked.bin`<br>Statically unpacked x64 Rust RAT `server_rs` (672,256 B) | SHA-256<br>`55213f93960eb99c03b3f4846ff8a3a7e8dec17155d94b8318a7487fb0c0418b` | `malicious` | Static |
| `14a2ff40000.dll` (PID 736, Run-1)<br>PE-sieve/Hollows Hunter memory dump of `server_rs` in Schedule `svchost.exe` (732,739 B) | SHA-256<br>`3284aca0e5b3da81251b954549b7a84bee86990b64f575766e3714e92aa3d703` | `malicious` | Observed |
| `16030cb0000.dll` (PID 1640, Run-1)<br>PE-sieve/Hollows Hunter memory dump of `server_rs` in `svchost.exe -k netsvcs` (732,994 B) | SHA-256<br>`85d58aeb0e5b0a4945503e6d9219530407a49fe3bbbc63b507e1f77b5394ab6e` | `malicious` | Observed |
| `160307d0000.shc` (PID 1640, Run-1)<br>Memory dump of `Rainmeter.bin` shellcode + 4 KB zero padding (544,768 B) | SHA-256<br>`668f7299f634bb41c8e318340d9ef14761ce3f77d0b5620a1b1e0fda7bd1a77d` | `malicious` | Observed |

*(Structured machine-readable IOCs including the `verdict` safety column are stored in `iocs.csv`.)*

---

## Detections

Complete deployment-ready detection rules (without IP defanging) and validation logs are stored in `detections/`. **IP-dependency warning:** Sigma rule `sigma_06_svchost_c2_websocket_2222.yml` and Suricata `sid:2026122701` / `sid:2026122703` rely on `156[.]251[.]16[.]220:2222` and stop firing if the operator rotates servers; prioritize the five behavioral endpoint Sigma rules and behavioral Suricata `sid:2026122702` for durable coverage.

### YARA (`detections/yara_case2_server_rs_rat.yar`)
- `Case2_Rust_Sideload_Rainmeter_DLL`: Detects `Rainmeter.dll` (`rustdll.dll`) via export combinations and the ordinal-8 VM dispatcher prologue.
- `Case2_Rainmeter_Bin_Shellcode_Container`: Detects `Rainmeter.bin` on disk or in memory dumps with the 4-byte payload size field wildcarded (`?? ?? ?? ??`) for cross-build generalization.
- `Case2_ServerRS_Unpacked_RAT_Memory`: Detects unpacked `server_rs` via the 36-byte masked-ChaCha20 keystream mask prefix, 14-tool blacklist, `0x02072024` magic instructions, and Telegram `paintEvent` AOB text pattern.
- **Test results (`detections/yara_test_results.txt`):** Tested with `yara 4.5.2`: 100% match across all malicious disk files and all 12 memory dumps (5 `.shc`, 7 `.dll`), 0 matches on signed `20261223.exe`, and **0 false positives across 3,555 clean Windows PE files** (`3,283` from `C:\Windows\System32` and `270` from `C:\Program Files` of clean snapshot `wa-analysis-ready`, sizes 4 KB–512 KB, plus 2 legitimate signed PEs; PEs above 512 KB were omitted due to VM transfer limits).

### Sigma (`detections/sigma_01..06_*.yml`)
- `sigma_01_uac_bypass_taskmgr_child.yml`: High-integrity non-system child of `Taskmgr.exe` (UACMe #59).
- `sigma_02_uac_bypass_taskmgr_debug_access.yml`: Non-system `ProcessAccess` to `taskmgr.exe` with `GrantedAccess: 0x12367b`.
- `sigma_03_rainmeter_sideload_image_load.yml`: `Rainmeter.dll` loaded outside official Rainmeter installation directories.
- `sigma_04_svchost_remote_thread_injection.yml`: Remote thread creation (`Sysmon EID 8`) from `SkinInstaller.exe`/`20261223.exe` into `svchost.exe`.
- `sigma_05_scheduled_task_usoprivate_kit.yml`: TaskScheduler EID `106`, `110`, `118` (`BootTrigger`), `129` (`Path`), and `200` (`TaskName`/`ActionName`) for `USOPrivate Kit`.
- `sigma_06_svchost_c2_websocket_2222.yml`: Outbound TCP connections from `svchost.exe` to `156.251.16.220:2222` (atomic indicator).
- **Test results (`detections/sigma_test_results.txt`):** All 6 rules passed **`sigma check`** (`0 errors, 0 condition errors, 0 issues`) and were validated via `chainsaw hunt`: Run-1 **806** hits (`1` UAC child, `1` UAC `0x12367b`, `3` side-load, `1` inject, `0` task [channel disabled], `800` C2); Rerun-2 Phase 1 **15** hits (`1`, `1`, `3`, `1`, `4` task, `5` C2); Rerun-2 Reboot **7 new post-reboot hits** (`>= 15:39:53.5Z`: `0` UAC, `1` side-load, `1` inject, `3` task EID 118/129/200, `2` C2) out of **22 cumulative EVTX hits** (15 Phase 1 + 7 Reboot); Case 1 negative control **0** hits.

### Suricata (`detections/suricata_case2_server_rs_c2.rules`)
- `sid:2026122701` (rev 2, atomic): WebSocket Upgrade handshake to `156.251.16.220:2222` (`only_stream`).
- `sid:2026122702` (rev 2, behavioral `HUNT`): Minimal 5-header bare-IP WebSocket Upgrade without `User-Agent`/`Origin` on non-standard ports (`only_stream`; survives IP/port rotation).
- `sid:2026122703` (rev 2, atomic): 50-byte masked binary WebSocket Hello frame (`dsize:56; content:"|82 b2|"; depth:2;`).
- **Test results (`detections/suricata_test_results.txt`):** Validated with `Suricata 7.0.10 RELEASE` (`suricata -T`: 3/3 loaded, 0 errors). Run-1 PCAP: `799 / 799 / 0`; Rerun-2 Phase 1 PCAP (4 connections flushed through `#1406` of 1,502 packets): `4 / 4 / 4`; Rerun-2 Reboot PCAP (2 Upgrades, 1 frame flushed): `2 / 2 / 1`; Case 1 negative control PCAP: `0 / 0 / 0`.

---

## MITRE ATT&CK

All tactics and technique IDs were validated directly against **MITRE ATT&CK Enterprise v20.2** (incorporating the split of `Stealth` `TA0005` and `Defense Impairment` `TA0112`, migration of `T1685`/`T1685.005`/`T1686`, and consolidation of `T1574.001`). Two statically confirmed behaviors without exact v20.2 technique equivalents — `Telegram.exe` UI widget patching and critical-process BSOD triggering — are documented in the report narrative without forcing inaccurate technique IDs.

| Tactic (ATT&CK v20.2) | Technique ID | Technique Name | Status | Brief Evidence |
|---|---|---|---|---|
| Initial Access (`TA0001`) | `T1566.003` | Phishing: Spearphishing via Service | Reported | Financial lure ZIP reported as delivered via WhatsApp |
| Execution (`TA0002`) | `T1204.002` | User Execution: Malicious File | Observed | User execution of `20261223.exe` from extracted ZIP |
| Persistence (`TA0003`) | `T1053.005` | Scheduled Task/Job: Scheduled Task | Observed | Hidden `USOPrivate Kit` (`BootTrigger`, `S-1-5-18`), verified post-reboot (EID 118) |
| Persistence (`TA0003`) | `T1136.001` | Create Account: Local Account | Static | Calls `NetUserAdd` + `NetLocalGroupAddMembers("Administrators")` |
| Privilege Escalation (`TA0004`) | `T1548.002` | Abuse Elevation Control Mechanism: Bypass User Account Control | Observed | AppInfo ALPC RPC + Debug Object (`winver.exe` + `Taskmgr.exe` + `0x12367b -> 0x1f0fff`, UACMe #59) |
| Privilege Escalation (`TA0004`) | `T1134.004` | Access Token Manipulation: Parent PID Spoofing | Observed | `CreateProcessAsUserW` using `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` with `Taskmgr.exe` handle |
| Stealth (`TA0005`) | `T1574.001` | Hijack Execution Flow: DLL | Observed | Side-loading `Rainmeter.dll` (`ord_8`) by signed Rainmeter `SkinInstaller.exe` |
| Stealth (`TA0005`) | `T1564.001` | Hide Artifacts: Hidden Files and Directories | Observed | `Hidden` attributes inside ZIP and `RHSN` attributes on three files in `Common Files` |
| Stealth (`TA0005`) | `T1027` | Obfuscated Files or Information | Observed | 727 AES-128-ECB strings, masked-ChaCha20 config, compressed container `Rainmeter.bin` |
| Stealth (`TA0005`) | `T1620` | Reflective Code Loading | Observed | `0xd40`-byte shellcode stub unpacks `server_rs` PE purely in memory |
| Stealth (`TA0005`) | `T1055` | Process Injection | Observed | Stage 1: `SkinInstaller.exe` injects reflective shellcode into `svchost.exe` via `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread` (no `LoadLibrary`) |
| Stealth (`TA0005`) | `T1055.003` | Process Injection: Thread Execution Hijacking | Observed | Stage 2: Schedule `svchost.exe` spawns `svchost.exe -k netsvcs` (`CREATE_SUSPENDED`) + `SetThreadContext` |
| Defense Impairment (`TA0112`) | `T1685` | Impair Defenses: Disable or Modify Tools | Static | WMI `ROOT\Microsoft\Windows\Defender` (`MSFT_MpPreference`); inactive in lab |
| Defense Impairment (`TA0112`) | `T1685.005` | Impair Defenses: Clear Windows Event Logs | Static | Module `xevlog` (`ClearEventLogW` on `Application`, `System`, `Setup`, `Security`) |
| Defense Impairment (`TA0112`) | `T1686` | Impair Defenses: Disable or Modify System Firewall | Static | WFP `BlockAllTrafficSession` and `NetstatBlockSession` (`xnetstat`) |
| Credential Access (`TA0006`) | `T1552.001` | Unsecured Credentials: Credentials In Files | Static | Module `xtginfo` targets local Telegram Desktop session files (`tdata\key_datas`, `settingss`, 5 accounts) |
| Collection (`TA0009`) | `T1005` | Data from Local System | Static | `xtginfo` collects local `tdata` files; `xfile` reads locked files via VSS |
| Collection (`TA0009`) | `T1560.001` | Archive Collected Data: Archive via Utility | Static | `xtginfo` compresses `tdata` via `cmd.exe /c rar.exe a ... -m5` |
| Collection (`TA0009`) | `T1056.001` | Input Capture: Keylogging | Static | Module `xkeylog` (`SetWindowsHookExW`) awaiting operator command |
| Collection (`TA0009`) | `T1113` | Screen Capture | Static | Module `xscreen` (DXGI/BitBlt/H.264) awaiting operator command |
| Collection (`TA0009`) | `T1115` | Clipboard Data | Static | `SetClipboardViewer` and `GetClipboardData` awaiting operator command |
| Command and Control (`TA0011`) | `T1071.001` | Application Layer Protocol: Web Protocols | Observed | RFC 6455 WebSocket handshake (`GET / HTTP/1.1`, `Upgrade: websocket`) from `svchost.exe` |
| Command and Control (`TA0011`) | `T1571` | Non-Standard Port | Observed | Outbound WebSocket traffic on TCP port `2222` |
| Command and Control (`TA0011`) | `T1573.001` | Encrypted Channel: Symmetric Cryptography | Observed | 50-byte header and payloads encrypted with masked ChaCha20 (`magic 0x02072024`) |

---

## References

1. James Forshaw (Google Project Zero) & UACMe Project, *Method #59 (`ucmDebugObjectMethod`) via AppInfo ALPC RPC and Debug Object (including Windows 11 24H2/26H2 mitigation status)* — https://github.com/hfiref0x/UACME
2. MITRE ATT&CK Enterprise Matrix v20.2, *Tactic and Technique Definitions (`Stealth TA0005`, `Defense Impairment TA0112`, `T1574.001`, `T1685`, `T1686`)* — https://attack.mitre.org/
3. Acronis Threat Research Unit (Oleg Ishanov), *"WA Extractor and WA Sync: Inside a large-scale WhatsApp account-theft operation in APAC"*, 17 December 2026 — https://www.acronis.com/en/tru/posts/wa-extractor-and-wa-sync-inside-a-large-scale-whatsapp-account-theft-operation/
4. Companion deliverables in this package: `technical_appendix.md`, `claims_ledger.md`, `CHANGELOG.md`, `iocs.csv`, and `detections/*_test_results.txt`.
