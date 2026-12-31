# CHANGELOG — Revision History (`v2` -> `v3` -> English `PAN`-Aligned Edition)

- **Date:** 31 December 2026
- **Deliverable:** `reports/v3_en/report.md` and `reports/v3_en/report.docx` (non-destructive English edition structured and styled after `PAN/report_v3`, preserving all verified technical findings from `reports/v3/`)
- **Originals Preserved:** `reports/v2/` and `reports/v3/` remain completely unmodified.

---

## 1. Substantive Technical & Factual Corrections Completed in v3

1. **UACMe Method Corrected (`#62` -> `#59`, `ucmDebugObjectMethod`):** Verified against `github.com/hfiref0x/UACME` README. Updated across all text, figures, `claims_ledger.md`, Sigma rules, and hunting queries, adding explicit Windows 11 24H2/26H2 (`26100`/`26300`) mitigation boundaries.
2. **Acronis TRU Comparison Rewritten:** Corrected publication date to **17 December 2026**, corrected `WA Extractor` language (**Go**, rewritten in **C**, delivered via Python launcher), and structured comparison into a side-by-side table separating 0 IOC matches, common generic techniques, and operational differences.
3. **MITRE ATT&CK Upgraded to Enterprise v20.2:** Separated `Stealth` (`TA0005`) and `Defense Impairment` (`TA0112`); migrated `T1562.001 -> T1685`, `T1070.001 -> T1685.005`, added `T1686` (WFP), `T1620` (Reflective Code Loading), `T1027`, `T1136.001`; replaced `T1055.001` with `T1055` + `T1620` for Stage-1 reflective shellcode injection; replaced `T1539` with `T1552.001`/`T1005`/`T1560.001` for Telegram `tdata`; removed invalid `T1499` and `Telegram.exe` UI tool-impairment mappings.
4. **Post-Reboot Timing Split & Telemetry Reconciled:** Separated Boot (`0.0 s`), `BootTrigger` EID 118 (`+13.2 s`), `svchost.exe` injection (`+18.0 s`), and first captured WebSocket frame (`+62.0 s`, governed by lab listener activation at `15:40:51.657 UTC`). Verified `Sysmon_Reboot.evtx` `Rec 9465` as a ~7.2-second delayed flush (`SystemTime = 15:40:14.253Z`).
5. **Key Length, Encrypt-Then-Compress Order, and `OpenProcess` Mask Verified Against Binary:** Confirmed 41-character ASCII key (42 bytes stored with `\x00`, trimmed via `0x603f: dec rdx`); confirmed SEND encrypt-then-compress and RECV decompress-then-decrypt order in disassembly; reconciled `OpenProcess(0x1f0fff)` in code (`0x18005c174`) against Sysmon `GrantedAccess = 0x1f3fff` (Rec 4680).
6. **PCAP Frame Counts, Honeyfile Count, Hostname, and Defender Status Clarified:** Reconciled 5 vs 4 Phase-1 frames (last C2 port-2222 frame at `#1406` of 1,502 total packets in FakeNet PCAP) and 2 vs 1 Reboot frames (`#182`); updated tested honeyfile count to **15** (~140 s, 0 C2 commands); restored real hostname `DESKTOP-HS743MH\ft`; clarified `DisableRealtimeMonitoring` remained `False` (real-time protection active); labeled Procmon excerpt `WIB (UTC+7)`.
7. **Detection Rules Hardened & Re-Tested:** YARA tested on **3,555 clean Windows PEs** (0 FP), comments fixed, `$stub_boundary` payload length wildcarded; Sigma expanded to **6 rules** (adding `process_access 0x12367b`, `image_load Rainmeter.dll`, TaskScheduler EID `110`/`118`), passed `sigma check` (`0 errors, 0 issues`), separated 7 new post-reboot hits from 22 cumulative; Suricata added `only_stream` (`799 / 4 / 2 / 0`); KQL unified across 4 stages using `contains`/`startswith` and excluding `C:\Windows\explorer.exe`.
8. **Host Remediation Hardened:** Enforced sequence `isolate -> acquire memory/logs -> eradicate + mandatory reboot -> re-verify`, plus an explicit responder warning regarding the 14-tool BSOD kill-switch.

---

## 2. Format Alignment & English Standardization (`v3` -> `v3_en`)

- **Language:** Translated the complete package into clean, publication-grade English while preserving every technical fact, hash, timestamp, RVA, and detection rule verbatim.
- **Deliverable Structure Matched to `PAN/report_v3`:**
  - Renamed main deliverables to `report.md` and `report.docx` with an `At a Glance` summary table, `Table of Contents`, `Methodology and Limitations`, `Impact`, `What This Means for Victims`, `Attribution and Confidence Assessment` (with Acronis comparison table and `Remaining Unknowns`), 5-hypothesis `Threat Hunting`, 3-part `Mitigation`, `Atomic`/`Computed Indicators`, `Detections`, `MITRE ATT&CK`, and `References`.
  - Split dense RVA/disassembly/reconciliation details into standalone `technical_appendix.md` (mirroring `lampiran_teknis.md`) and standardized `claims_ledger.md` and `CHANGELOG.md`.
  - Flattened `detections/` to `sigma_01..06_*.yml` + separate `yara_test_results.txt`, `sigma_test_results.txt`, and `suricata_test_results.txt`.
  - Sequentially numbered all 11 figures (`fig01`–`fig11`), regenerating the 3 conceptual diagrams in the clean editorial wireframe aesthetic of `PAN/report_v3` with English labels.
  - Styled `report.pdf` with formal A4 layout (clean cover header, `TLP:CLEAR` classification, `At a Glance` table, section rules, booktabs tables, dark code blocks, embedded figures, and running headers/footers).
  - Generated a 100% self-contained `SHA256SUMS.txt` covering every file inside `reports/v3_en/` with relative paths for standalone verification.
  - Refined the Phase-1 PCAP truncation phrasing to explicitly state that Frame `#1406` was the final C2 port-2222 frame out of 1,502 total packets shown in Figure 9's Wireshark status bar.
