<p align="center"><img src="assets/banner.svg" width="100%" alt="ZeroState"></p>

<p align="center">
  <b>Anti-cheat hard-safe Windows 10/11 resource isolation, 7-Phase Deep Game Genome Analyzer, live GPU power/VRAM telemetry & True 0%-Resource Exit — written in native Rust + .NET 9.</b>
</p>

<p align="center">
  <a href="https://github.com/AMOvx/ZeroState/actions/workflows/ci-release.yml"><img src="https://github.com/AMOvx/ZeroState/actions/workflows/ci-release.yml/badge.svg" alt="CI & Security Gate"></a>
  <a href="https://github.com/AMOvx/ZeroState/releases/latest"><img src="https://img.shields.io/github/v/release/AMOvx/ZeroState?color=2ef2c8&label=release" alt="Latest Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-blue.svg" alt="GPL-3.0 License"></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/SLSA-Attested%20Build-2ef2c8.svg" alt="SLSA Provenance Attested"></a>
  <img src="https://img.shields.io/badge/platform-Windows%2010%20%2F%2011%20x64-0078D6.svg" alt="Windows 10/11 x64">
  <img src="https://img.shields.io/badge/engine-Rust%20%2B%20.NET%209-orange.svg" alt="Rust + .NET 9">
</p>

<p align="center">
  <a href="https://github.com/AMOvx/ZeroState/releases/latest"><b>⬇ Download Verified ZeroStateSetup.exe</b></a>
  &nbsp;·&nbsp;
  <a href="#verify-binary-authenticity-zero-trust-required"><b>🔐 Verify Build Provenance</b></a>
  &nbsp;·&nbsp;
  <a href="docs/ANTI_CHEAT_COMPLIANCE.md"><b>🛡 Anti-Cheat Spec</b></a>
</p>

---

### Why ZeroState v2.2?

Modern gaming laptops and 16 GB Windows 11 desktops routinely idle at **240+ background processes** and **10–14 GB RAM used** before a game even loads. Most "game boosters" either sit in the background burning CPU/RAM themselves, tamper with Windows security/HVCI or overlay DLL permissions, or trigger kernel anti-cheat flags by opening handles to live games.

**ZeroState v2.2** is engineered natively in Rust + .NET 9 around six strict pillars:

1. **7-Phase Deep Game Genome Analyzer (`game_analyzer.rs`)** — Whenever you add a game, ZeroState performs a read-only deep scan of its entire install directory, parses PE32/PE32+ import tables, verifies local Authenticode publisher certificates, cross-references `HKLM\SYSTEM\CurrentControlSet\Services` for kernel drivers & broker services, detects kernel anti-cheats (RICOCHET, Vanguard, EAC, BattlEye, EA Javelin, FACEIT, HoYoKProtect, ACE), and locks every discovered executable, driver, service, and publisher into an **immutable `GameShieldManifest`** visible right inside **Safety → Protected** (even when the game is closed).
2. **Anti-Cheat Hard-Safe by Construction (Verified in CI)** — Zero `SeDebugPrivilege`, zero `OpenProcess` handles opened against games or anti-cheats, zero NTFS ACL mutations on game/overlay DLLs, zero global `MEMORY_EMPTY_WORKING_SETS` or WFP default-block firewall rules, zero Call of Duty file access, and zero mutations to HVCI / Secure Boot / CFG / Defender / `W32Time` / `PolicyAgent` / Xbox Game Bar / NVIDIA Overlay.
3. **On-Demand Live Hardware Telemetry Deck** — Displays live **CPU %**, **RAM (used / total / free)**, exact **GPU model**, **GPU usage %**, **GPU electricity / power draw (Watts & TDP limit)**, **GPU temperature**, **core & memory clocks**, and **dedicated VRAM** via read-only `NVML + DXGI` — polled **strictly while the Home tab is open & focused** (`0%` polling when minimized, closed, or in-game).
4. **14-Point Deep PC Gaming Diagnostics, Latency Probe & 14-Day Windows Error Timeline** — Native Rust read-only hardware & stability scanner checking monitor refresh rate vs. max native Hz, raw firmware **SMBIOS Type 17 RAM channels & XMP/EXPO MT/s**, GPU MSI Mode & ReBAR, HAGS, Windowed Flip Model, Mouse Acceleration, Steam WebHelper GPU tax, Edge Startup Boost, `cfgmgr32.dll` Device Manager errors, real-time `1.25 ms` OS timer wake-up jitter (`p50`/`p99`/`Max` µs & `>500 µs`/`>2 ms` stalls, zero kernel driver), and a native `wevtapi.dll` 14-day Windows stability timeline (GPU TDR `4101`, App Crashes `1000`, BSOD `1001`, `WHEA-Logger`, Low Memory `2004`, Disk/NTFS errors, CPU thermal throttle `37`).
5. **Safe Gaming Tweaks & Symlink-Guarded GPU Shader Cache Cleaner** — Reversible 1-click toggles for **Mouse Acceleration (1:1 raw input)**, **Steam WebHelper GPU/RAM optimization**, **Windowed Games Optimizations**, **Edge Startup Boost**, **SvcHost Grouping**, **Xbox Game DVR**, and **Optimus Discrete GPU overrides**, plus a symlink-safe cleaner for NVIDIA `DXCache`/`GLCache`, DirectX `D3DSCache`, AMD `DxCache`, and stale Temp files.
6. **True Zero-Resource Exit ("Like It Was Never Even Open")** — Right-click the tray icon → **Exit Completely (0% Resources)** or click **⏻ Exit completely (0%)** in the Dashboard to cleanly restore any paused services, stop `ZeroStateCore`, delete the tray icon, and exit every `ZeroState*` process down to **0 processes · 0.0 MB RAM · 0.0% CPU · 0.0% GPU**. When you launch ZeroState again later, it wakes smoothly without a UAC prompt.

---

### Key Capabilities

- **One-Click Safe Pre-Game Clean (`Clean now` + `Restore`):** Safely pauses curated non-essential background/vendor/telemetry services, closes verified stateless bloat, and surgically trims only non-game desktop bloat working sets — freeing **1.4–3+ GB RAM** and dropping **60+ background processes** in seconds while leaving Games, Anti-Cheat, Discord, NVIDIA Overlay, and Windows security services 100% untouched.
- **Zero-Polling ETW Game Detection & Core Quarantine:** Uses native `Microsoft-Windows-Kernel-Process` ETW push events (`0.0%` idle CPU), pins background OS noise onto efficiency/quarantine CPU cores via Windows CPU Sets, and auto-exits the Dashboard UI to **0.0 MB / 0.0% CPU** the instant a game launches.
- **Laptop Thermal & Shared-TDP Awareness:** Automatically detects Laptop vs. Desktop form factor, Hybrid P/E cores, and AMD multi-CCD topologies — protecting shared laptop TDP budgets for your discrete GPU and managing Optimus `GpuPreference=2` discrete GPU overrides.
- **Multi-Store Auto-Discovery:** Automatically discovers installed games across **Steam**, **Battle.net**, **Epic Games**, **Riot**, **Xbox / Game Pass**, **EA App**, and **Ubisoft Connect**, plus manual `.exe` browsing and watched folders.
- **ACID Crash & Power-Loss Rollback:** Every change is written atomically to `dirty_state.lock` before applying, backed by `ZeroStateBootGuard` (Task Scheduler `ONSTART`) and the global **`Ctrl + Alt + Shift + R`** emergency restore hotkey.

<p align="center">
  <img src="docs/screenshots/app-home.png" width="49%" alt="ZeroState Home & Live GPU Watts/VRAM Telemetry">
  <img src="docs/screenshots/app-diagnostics.png" width="49%" alt="ZeroState 14-Point PC Gaming Diagnostics & Latency Probe">
</p>
<p align="center">
  <img src="docs/screenshots/app-games.png" width="49%" alt="ZeroState 7-Phase Deep Game Genome Analyzer">
  <img src="docs/screenshots/app-safety.png" width="49%" alt="ZeroState Anti-Cheat Hard-Safe Immutable Shields">
</p>
<p align="center">
  <img src="docs/screenshots/app-optimizer.png" width="49%" alt="ZeroState Live System & GPU Optimizer">
  <img src="docs/screenshots/setup-installing.png" width="49%" alt="ZeroState All-in-One Setup">
</p>

---

### Install

#### Option 1 — Verified GitHub Release (Recommended)
1. Download **`ZeroStateSetup.exe`** from [Releases](https://github.com/AMOvx/ZeroState/releases/latest) (compiled directly on GitHub Actions `windows-latest`).
2. Run it — setup installs `ZeroState.exe`, the native Rust `ZeroStateCore.exe` Windows service, `ZeroStateBootGuard`, and the offline browser guide.
3. Unattended silent installation is also supported for automation and WinGet:
   ```powershell
   .\ZeroStateSetup.exe --install-silent
   ```

#### Option 2 — Package Managers *(manifests included in [`packaging/`](packaging/))*
```powershell
# WinGet (once published to microsoft/winget-pkgs)
winget install AMOvx.ZeroState

# Scoop
scoop install https://raw.githubusercontent.com/AMOvx/ZeroState/main/packaging/scoop/zerostate.json
```

---

### Verify Binary Authenticity (Zero Trust Required)

Every official release binary is built publicly on GitHub's servers via [`.github/workflows/ci-release.yml`](.github/workflows/ci-release.yml) and cryptographically signed with **GitHub Artifact Attestations (Sigstore SLSA Provenance)**. You can mathematically verify that your downloaded `.exe` matches this exact public source code:

```powershell
# Verify cryptographic SLSA build provenance with GitHub CLI
gh attestation verify ZeroStateSetup.exe --owner AMOvx

# Verify SHA-256 against the release SHA256SUMS.txt
Get-FileHash .\ZeroStateSetup.exe -Algorithm SHA256
```

Every release page also includes direct **VirusTotal** links for both `ZeroStateSetup.exe` and `ZeroStateCore.exe`.

---

### Build From Source

Requires **Rust** (`stable`), **.NET 9 SDK**, and **Python 3 + NumPy**:

```powershell
cargo test --workspace
.\build.ps1    # builds logo, native Rust ZeroStateCore.exe -> dist\ZeroStateSetup.exe & SHA256SUMS.txt
```

---

### Documentation & Security
- [Anti-Cheat Compliance & Hard-Safe Specification](docs/ANTI_CHEAT_COMPLIANCE.md)
- [Security Policy & Binary Verification](SECURITY.md)
- [Benchmark & Crash-Safety Protocol](docs/BENCHMARK_PROTOCOL.md)
- [Offline Interactive Guide](docs/guide/index.html)
- [Contributing Guidelines](CONTRIBUTING.md)

<p align="center">Licensed under <a href="LICENSE">GNU GPL-3.0</a> · Made by <b>AMO</b></p>
