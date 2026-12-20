# Contributing to ZeroState

Contributions, bug reports, game-engine signatures, and safety audits are welcome!

## Local Prerequisites
- **Rust** (`stable` with `rustfmt` and `clippy`)
- **.NET 9 SDK** (`win-x64`)
- **Python 3 + NumPy** (`pip install numpy`, used by `tools/make_logo.py`)

## Build & Verification Checklist
Before opening a Pull Request, run every gate that CI enforces:

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
.\build.ps1
```

## Non-Negotiable Anti-Cheat & OS Safety Invariants
Every PR is automatically audited by CI against these hard laws:
1. **Never** enable or reference `SeDebugPrivilege`.
2. **Never** open `OpenProcess` handles on game targets, anti-cheat binaries, or processes inside any `GameShieldManifest` install root.
3. **Never** invoke global `MEMORY_EMPTY_WORKING_SETS` (`cmd 2`), `SystemCombinePhysicalMemoryInformation` (`130`), or kernel WFP default-block rules.
4. **Never** read, write, or modify Call of Duty / Activision files or any anti-cheat protected configuration.
5. **Never** pause or stop security, TPM/attestation, HVCI/virtualization (`HvHost`, `vmcompute`, `WSLService`), time-sync (`W32Time`), IPsec (`PolicyAgent`), Defender, Xbox Game Bar, or NVIDIA Overlay components.
6. **Zero idle overhead:** background telemetry polling is strictly forbidden when the UI is closed, minimized, or a game is active.
