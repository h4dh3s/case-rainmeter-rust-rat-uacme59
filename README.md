# Case Study: Rainmeter DLL Side-Loading → UACMe #59 → Custom x64 Rust RAT (`server_rs`)

> **Classification:** `TLP:CLEAR` · **Report Date:** 31 December 2026 · **Author:** [`h4dh3s`](https://github.com/h4dh3s) · **Portfolio:** [h4dh3s.pages.dev](https://h4dh3s.pages.dev/)

Sanitized, reproducible DFIR, reverse engineering, and detection engineering case study analyzing the financial-lure archive `Unmatched_Transaction_List_20261130.zip` (SHA-256 `cf21d8ea2824771048428a8d834bda9d8ce7373704f6325a0677d46ac1292b2c`). All dynamic detonations were conducted inside an air-gapped FLARE-VM Windows 10 Pro 22H2 (`Build 19045.2965`) lab with zero live interaction with attacker infrastructure.

![Attack Chain Overview](figures/fig01_attack_chain.png)

---

## Executive Highlights

- **Initial Execution & DLL Side-Loading (`T1566.003`, `T1574.001`):** Abuses a validly signed Rainmeter `SkinInstaller.exe` binary (`20261223.exe`) to side-load a hidden Rust loader (`Rainmeter.dll`, triggered exclusively via export ordinal 8 `vkEnumerateInstanceVersion`) and reflective shellcode container (`Rainmeter.bin`).
- **UAC Bypass (`T1548.002` — UACMe #59):** Elevates from Medium to High integrity under default Windows 10 UAC via AppInfo ALPC RPC + Debug Object (`ucmDebugObjectMethod`), duplicating an elevated `Taskmgr.exe` handle.
- **Persistence & Two-Stage Process Injection (`T1053.005`, `T1055`):** Stages `SkinInstaller.exe`, `Rainmeter.dll`, and `Rainmeter.bin` into `C:\Program Files\Common Files\` (`RHSN` attributes), installs hidden `SYSTEM` Scheduled Task `USOPrivate Kit` (`<BootTrigger />`, verified across offline reboot at `+13.2s`), and injects into Schedule `svchost.exe` → suspended `svchost.exe -k netsvcs` (Session 1).
- **Custom Rust RAT (`server_rs`) & Masked-ChaCha20 WebSocket C2 (`T1071.001`, `T1573.001`):** Static RE (`radare2`, Capstone, `pefile`) uncovered 17 remote command modules (including `xtginfo` for Telegram Desktop `tdata` archiving + Qt `paintEvent` memory patching and a 14-tool anti-analysis BSOD trigger). Testing against a local RFC 6455 mock WebSocket server (`101 Switching Protocols`) confirmed a 50-byte masked-ChaCha20 header (`magic 0x02072024`, 41-char static key) over `156[.]251[.]16[.]220:2222`.
- **Dual-Sensor Honeyfile Telemetry & Validated Detection Pack:** Monitored 15 honeyfiles across 1.45M Process Monitor rows + Security EID 4663 (`0` autonomous reads without C2). Validated **6 Sigma rules** (`0` errors in `sigma check`, `806`/`15`/`7` Chainsaw hits across Run-1/Rerun-2/Reboot, `0` FP on negative control), **3 Suricata 7 rules**, and **3 YARA 4.5 rules** (`15/15` TP on disk/RAM dumps, **`0 / 3,555` clean Windows PE FP = 0.00%**).

---

## Repository Contents

| Artifact | Description |
| :--- | :--- |
| [`report.md`](report.md) | Full end-to-end technical DFIR & reverse engineering report (`TLP:CLEAR`, English) |
| [`report.pdf`](report.pdf) | Formal print-ready A4 PDF edition of the investigation report |
| [`technical_appendix.md`](technical_appendix.md) | Command tables, disassembly walkthroughs, protocol field layouts, and raw evidence excerpts |
| [`claims_ledger.md`](claims_ledger.md) | Claim-by-claim evidence traceability and verification ledger |
| [`iocs.csv`](iocs.csv) | Structured, defanged Atomic & Computed IOCs (hashes, IPs, paths, keys, protocol magic) |
| [`detections/`](detections/) | Validated Sigma (`01–06`), Suricata (`suricata_case2_server_rs_c2.rules`), YARA (`yara_case2_server_rs_rat.yar`), and full test outputs |
| [`figures/`](figures/) | 11 evidence captures and diagrams (attack chain, `radare2` ChaCha20/UAC59 disassembly, Sysmon/ProcMon/TaskScheduler EVTX, Hollows Hunter, Wireshark WS, timeline, Diamond Model) |
| [`CHANGELOG.md`](CHANGELOG.md) | Iterative forensic audit & correction history (v1 → v3) |
| [`SHA256SUMS.txt`](SHA256SUMS.txt) | Integrity manifest for all public deliverables |

---

## Evidence Retention & Safety Notice

> **Non-Evidence Public Release (`TLP:CLEAR`):** No raw malware binaries (`.zip`, `.exe`, `.dll`, `.bin`), raw memory dumps, or unredacted PCAP/EVTX archives are committed to this repository. All live malware samples and VM snapshots are retained strictly offline in an isolated lab environment.
