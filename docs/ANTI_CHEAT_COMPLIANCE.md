# ZeroState v2.0 Anti-Cheat Compliance & Hard-Safe Architecture

ZeroState v2.0 achieves measurable laptop RAM, process, thermal, and frame-time improvements **strictly externally** by isolating verified non-essential desktop bloat and background services — with mathematically verifiable non-interference toward every game and kernel anti-cheat.

## Hard Architectural Guarantees (Verified by Unit Tests & Code Audit)

1. **Zero `OpenProcess` Handles on Games or Anti-Cheats — Not Even Read-Only:**
   - Before `SafetyEngine` calls `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` on any PID, it checks the Toolhelp snapshot process name against `target_exe_hint`, `immutable_core.json` (`protected_anticheat_processes`), and every executable discovered by the 7-Phase Deep Game Genome Analyzer (`GameShieldManifest`). Matching game and anti-cheat PIDs are bypassed with **zero `OpenProcess` calls**.
   - `telemetry.rs` uses strictly OS-wide passive queries (`GetSystemTimes`, PDH, NVML) — **zero `OpenProcess` polling on the active game PID during gameplay**.
2. **Zero `SeDebugPrivilege`:**
   - `ZeroStateCore.exe` NEVER requests or enables `SeDebugPrivilege` (`crates/zs-core/src/privileges.rs`).
3. **Zero Global Working-Set Stripping (`MEMORY_EMPTY_WORKING_SETS`) & Zero Physical Page Merging:**
   - `NtSetSystemInformation` `cmd = 2` (`MemoryEmptyWorkingSets`), `cmd = 3` (`MemoryFlushModifiedList`), `cmd = 4` (`MemoryPurgeStandbyList`), and class `130` (`SystemCombinePhysicalMemoryInformation`) are **permanently removed** from `mem_purge.rs`.
   - RAM is reclaimed strictly via surgical per-process working-set trimming on verified desktop bloat (`Freeze` bucket) and non-essential service pausing. Under `AntiCheatHardSafe`, zero `NtSetSystemInformation` syscalls are invoked.
4. **Zero Kernel WFP Firewall Blocking:**
   - Automatic WFP `FWP_ACTION_BLOCK` sublayers are permanently disabled in v2.0 — eliminating both anti-cheat heartbeat interference and WFP filter heuristics.
5. **Zero Call of Duty File Access:**
   - Call of Duty config editing (`s.1.0.cod*.txt`) is permanently removed and hard-blocked in `config_optimizer.rs`. ZeroState never writes to or modifies any Call of Duty, Activision, or anti-cheat file.
6. **7-Phase Deep Game Genome Analyzer (`game_analyzer.rs`):**
   - Automatically crawls the full install directory of every added game (no `.take(24)` cap), parses PE32/PE32+ import tables read-only, verifies Authenticode publishers, cross-references `HKLM\SYSTEM\CurrentControlSet\Services` for linked services & kernel drivers (e.g., `Randgrid.sys` / `atvi-randgrid_sr` / `COD.Broker.Service`, `vgk.sys`, `EasyAntiCheat*.sys`, `BEDaisy.sys`), and locks every discovered component into an immutable `GameShieldManifest`.
   - Any kernel anti-cheat game automatically enforces **`AntiCheatHardSafe`** mode (also keeping Steam, Battle.net, Epic, Riot, Xbox, EA, Ubisoft, and Rockstar launchers strictly `Protected`, never `ThrottleOnly`, and disabling `NtSetTimerResolution`, `explorer.exe` exit, and mid-session process termination).
7. **Zero Security / Virtualization / Attestation Disruption:**
   - `HvHost`, `vmcompute`, `WSLService`, `W32Time`, `PolicyAgent`, `NgcCtnrSvc`, `webthreatdefsvc`, Windows Defender (`defenderaiplatformhost.exe`, `defendersessionhelper.exe`), and Xbox Game Bar (`gamebar*.exe`) are unconditionally protected.

## Verification Procedure (`ProcMon`)
1. Launch Sysinternals **Process Monitor** (`ProcMon.exe`).
2. Filter: `Process Name is ZeroStateCore.exe` AND `Operation contains Process`.
3. Launch Call of Duty (Ricochet), Valorant (Vanguard), Fortnite/Apex (EAC), or RDR2.
4. Confirm **literally zero** `OpenProcess` events against `cod.exe`, `bootstrapper.exe`, `CODBrokerService.exe`, `vgc.exe`, `EasyAntiCheat*.exe`, or `BEService.exe` across multi-hour sessions.
