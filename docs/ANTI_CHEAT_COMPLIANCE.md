# ZeroState Anti-Cheat Compliance & Non-Interference Specification

ZeroState achieves frame-time and FPS gains **purely externally** by isolating non-essential Windows userspace. It never tampers with any game binary or anti-cheat driver.

## Hard Architectural Guarantees

1. **Zero Target Process Write Handles:** `ZeroStateCore.exe` detects game start & exit strictly via kernel ETW push events (`Microsoft-Windows-Kernel-Process`). During `DryRunScan` and `ARMING`, ZeroState opens only read-only `PROCESS_QUERY_LIMITED_INFORMATION` handles to inspect paths and signatures — never `PROCESS_VM_WRITE`, `PROCESS_VM_OPERATION`, `PROCESS_ALL_ACCESS`, or `SetProcessAffinityMask` on any game target.
2. **Zero DLL Injection / Zero API Hooking:** No `SetWindowsHookEx`, no DirectX/Vulkan/DXGI overlay injection, no unsigned custom kernel `.sys` drivers.
3. **Immutable Anti-Cheat Shield (`rulesets/immutable_core.json`):** `vgc.exe`, `vgtray.exe`, `EasyAntiCheat.exe`, `EasyAntiCheat_EOS.exe`, `BEService.exe`, `FACEITService.exe`, `EAAntiCheat.GameService.exe`, and `cod.exe` are unconditionally classified as `Protected` (Stage 1).
4. **Launcher DRM Heartbeat & Localhost Loopback Safety:** Steam, Battle.net, Epic Games Launcher, Riot Client, Rockstar Games Launcher, and `SocialClubHelper.exe` default to `ThrottleOnly` (EcoQoS + Core Quarantine + VeryLow Disk I/O), never suspended. Dynamic WFP explicitly permits `127.0.0.0/8` and `::1/128` loopback IPC.
5. **Non-Invasive Config Optimizer:** RDR2/GTA V preset optimization edits only plain-text XML files inside `%USERPROFILE%\Documents\Rockstar Games\...` with atomic pre-edit backups — zero `.exe`, `.dll`, or `.rpf` archive changes.

## Verification Procedure (`ProcMon`)
1. Launch Sysinternals **Process Monitor** (`ProcMon.exe`).
2. Filter: `Process Name is ZeroStateCore.exe` AND `Operation contains Process`.
3. Launch Valorant (Vanguard), Call of Duty (Ricochet), Fortnite/Apex (EAC), or Red Dead Online (Rockstar Social Club).
4. Confirm zero `OpenProcess` calls with write/VM/suspend/affinity rights against the game or anti-cheat PIDs across multi-hour sessions.
