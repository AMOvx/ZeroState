# Security Policy & Binary Verification

ZeroState is a native Rust + .NET 9 Windows resource isolation engine that runs a privileged Windows service (`ZeroStateCore`) with strict least-privilege and anti-cheat-safe boundaries. Transparency and cryptographic verifiability are core design requirements.

## 1. Cryptographic Binary Provenance (Verify Before Running)

All official ZeroState releases (`v2.0.0+`) are compiled directly on GitHub's hosted `windows-latest` runners via [.github/workflows/ci-release.yml](.github/workflows/ci-release.yml) — never uploaded from a private developer workstation — and signed with **GitHub Artifact Attestations (Sigstore SLSA Provenance)**.

Verify any downloaded release binary before running it:

```powershell
# Verify cryptographic SLSA build provenance against AMOvx/ZeroState
gh attestation verify ZeroStateSetup.exe --owner AMOvx

# Verify SHA-256 against SHA256SUMS.txt
Get-FileHash .\ZeroStateSetup.exe -Algorithm SHA256
```

## 2. Security Architecture & Least-Privilege Boundaries

- **Named Pipe SDDL Boundary:** `\\.\pipe\ZeroState_IPC_v1` enforces `D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)` with `PIPE_REJECT_REMOTE_CLIENTS` — no localhost HTTP/WebSocket ports, zero remote network attack surface.
- **No `SeDebugPrivilege`:** `ZeroStateCore.exe` never requests or enables `SeDebugPrivilege` (enforced by unit tests and CI binary inspection).
- **Zero-Handle Anti-Cheat Protection:** Never opens `OpenProcess` handles against games, anti-cheat drivers, or shielded game install directories.
- **Zero Global Kernel Memory Stripping or WFP Blocking:** Never invokes `MEMORY_EMPTY_WORKING_SETS` (`cmd 2`), `SystemCombinePhysicalMemoryInformation`, or WFP default-block rules.
- **Zero Game File Tampering:** Never reads, writes, or modifies Call of Duty / Activision or any anti-cheat protected game files.
- **Safe Service Control ACL:** `ZeroStateCore` grants the active Interactive User (`IU`) only `Start`/`Stop`/`Query` rights (`RP`/`WP`) — never `SERVICE_CHANGE_CONFIG` (`DC`), `DELETE` (`SD`), or `WRITE_DAC` (`WD`) — so True Zero-Resource Exit and UAC-free wake have zero privilege-escalation surface.

## 3. Reporting a Vulnerability

If you discover a security issue, privilege-escalation bug, or anti-cheat safety edge case:

1. **Do not** open a public issue with exploit details.
2. Use GitHub's **Private Vulnerability Reporting** (Security tab → *Report a vulnerability*) or contact the maintainer via GitHub `@AMOvx`.
3. Include reproduction steps, Windows build version, and affected component (`zs-core`, `zs-daemon`, or `ZeroState` UI).

We aim to acknowledge reports within 48 hours and ship a verified CI fix promptly.
