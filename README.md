<p align="center"><img src="assets/banner.svg" width="100%" alt="ZeroState"></p>

<p align="center">
Deterministic Windows 10/11 resource isolation for laptops and desktop PCs. Zero anti-cheat risk, transactional crash rollback, and 0% UI overhead while you play.
</p>

<p align="center"><a href="../../releases/latest"><b>⬇ Download ZeroStateSetup.exe</b></a></p>

---

### What it does
- **One-click process, service & RAM purge (`Clean now`)**: cleanly pauses curated non-essential Windows/vendor/telemetry/per-user services, closes stateless background bloat (Widgets, Search WebView2, overlays, RGB/telemetry agents), and runs 3-stage kernel RAM reclaim (`EmptyWorkingSets` → `FlushModified` → `PurgeStandby`) with 1-click Restore.
- **Deterministic in-game isolation**: freezes remaining background userspace bloat to `0.00%` CPU, pins OS background noise onto efficiency or quarantine CPU cores via native Windows CPU Sets, and closes the UI to **0.0 MB RAM / 0.0% CPU / 0.0% GPU** the moment your game launches.
- **SvcHost Grouping (under 100 processes)**: 1-click reversible `SvcHostSplitThresholdInKB` consolidation merges ~40+ split `svchost.exe` hosts into ~14 after reboot.
- **Unconditional protection**: Stage-1 lineage shielding guarantees Games, Anti-Cheat, **Discord**, **Headroom** (Audio & Bluetooth), **FrameForge** (including its WebView2 tree & PresentMon), **AirLock**, **Velvet Rope**, **Steam**, and **ZeroState** are never broken or closed.
- **Laptop & Desktop aware**: detects form factor and CPU topology automatically — preserves shared thermal TDP headroom for discrete laptop GPUs, or unparks performance cores on desktops.
- **Automatic game discovery & live optimizer**: discovers Steam, Epic Games, and Riot installs automatically, plus manual `.exe` browsing, watched folders, Xbox Game DVR / Game Mode toggles, Optimus discrete GPU overrides (`GpuPreference=2`), and scoped Defender exclusions.
- **Anti-cheat safe & crash-proof**: zero DLL injection, zero game-memory writes, zero custom kernel drivers, and an atomic `dirty_state.lock` + Boot Guard rollback that restores Windows even after power loss.

### Install
1. Download **ZeroStateSetup.exe** from [Releases](../../releases/latest).
2. Run it — setup installs `ZeroState.exe`, the native Rust `ZeroStateCore.exe` Windows service, Boot Guard, and the offline interactive browser guide in one step.
3. Track your installed games (or watch your games folder) and launch normally.

<p align="center"><img src="docs/screenshots/app-home.png" width="49%"> <img src="docs/screenshots/setup-installing.png" width="49%"></p>
<p align="center"><img src="docs/screenshots/app-games.png" width="49%"> <img src="docs/screenshots/app-optimizer.png" width="49%"></p>

### Build from source
Requires **Rust** (`stable`), **.NET 9 SDK**, and **Python 3 + NumPy**:

```powershell
./build.ps1    # builds logo, Rust ZeroStateCore.exe -> dist/ZeroStateSetup.exe
```

### Documentation
- [Offline Interactive Guide](docs/guide/index.html)
- [Anti-Cheat Compliance Specification](docs/ANTI_CHEAT_COMPLIANCE.md)
- [Benchmark & Crash-Safety Protocol](docs/BENCHMARK_PROTOCOL.md)

<p align="center">Made by <b>AMO</b></p>
