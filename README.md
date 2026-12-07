<p align="center"><img src="assets/banner.svg" width="100%" alt="ZeroState"></p>

<p align="center">
Deterministic Windows 10/11 resource isolation for laptops and desktop PCs. Zero anti-cheat risk, transactional crash rollback, and 0% UI overhead while you play.
</p>

<p align="center"><a href="../../releases/latest"><b>⬇ Download ZeroStateSetup.exe</b></a></p>

---

### What it does
- **Deterministic core isolation**: freezes safe userspace bloat, reclaims RAM & VRAM, and pins OS background noise onto efficiency or quarantine CPU cores via native Windows CPU Sets.
- **Zero UI overhead in-game**: the obsidian command center closes itself to **0.0 MB RAM / 0.0% CPU / 0.0% GPU** the moment your game launches; a `<2 MB` native Win32 tray shield stays awake at `0.0%` CPU for instant hotkeys (`Ctrl+Alt+Shift+R` / `Ctrl+Alt+Shift+A`).
- **Laptop & Desktop aware**: detects form factor and CPU topology automatically — preserves shared thermal TDP headroom for discrete laptop GPUs, or unparks performance cores on desktops.
- **Automatic game discovery**: reads installed Steam, Epic Games, and Riot libraries automatically, plus manual `.exe` browsing and watched game folders.
- **Live Windows & GPU optimizer**: live reversible toggles for Xbox Game DVR, Windows Game Mode, Optimus discrete GPU overrides (`GpuPreference=2`), and scoped Defender folder exclusions.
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
