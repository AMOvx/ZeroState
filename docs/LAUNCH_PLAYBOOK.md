# ZeroState v2.0 — GitHub Trust, CI/CD & Launch Playbook

Everything inside the repository (CI/CD SLSA attested builds, `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, v2.0 `README.md`, `--install-silent` WinGet support, and `packaging/` manifests) is already wired up.

Follow this checklist to publish a **cryptographically attested GitHub Actions release** and maximize discoverability and user trust across `AMOvx/ZeroState` (plus recommended metadata for `Airlock` & `Headroom`).

---

## Step 1 — Publish a 100% GitHub-Built, SLSA-Attested Release (No Manual Local `.exe` Upload!)

> **Important:** Delete or supersede any manually uploaded `V2.0.0` release so every downloadable `.exe` is built exclusively by GitHub Actions `windows-latest` and signed with Sigstore build provenance.

1. **(Optional, Free) Enable Automatic VirusTotal Scanning in CI:**
   - Create a free account at <https://www.virustotal.com> → copy your API key.
   - In GitHub: **Settings → Secrets and variables → Actions → New repository secret**:
     - Name: `VIRUSTOTAL_API_KEY`
     - Value: `<your API key>`
   - Even without this secret, the release notes automatically embed the exact SHA-256 hash and direct VirusTotal hash lookup URL for both binaries.
2. **Commit, push `main`, and push a lowercase semantic version tag (`v2.0.0`):**
   ```powershell
   git add -A
   git commit -m "ZeroState v2.0.0: Anti-Cheat Hard-Safe, 7-Phase Game Genome Analyzer, Live GPU Watts/VRAM Telemetry & True 0%-Resource Exit"
   git push origin main
   git tag -a v2.1.0 -m "ZeroState v2.1.0 (Verified CI Release)"
   git push origin v2.1.0
   ```
3. Wait ~4 minutes for **Actions → ZeroState CI, Security Gate & Attested Release** to turn green. It automatically:
   - Enforces `cargo fmt`, `cargo clippy -D warnings`, `cargo test` (30 tests), and the Anti-Cheat Binary Security Gate
   - Compiles `ZeroStateSetup.exe` & `ZeroStateCore.exe` on `windows-latest`
   - Generates cryptographic **SLSA Build Provenance Attestations** (`actions/attest-build-provenance@v4`)
   - Publishes the GitHub Release with `ZeroStateSetup.exe`, `ZeroStateCore.exe`, `SHA256SUMS.txt`, and VirusTotal links!
4. Verify your own published release binary from PowerShell:
   ```powershell
   gh attestation verify ZeroStateSetup.exe --owner AMOvx
   ```

---

## Step 2 — Fill Out GitHub Repo Metadata (SEO & Discoverability)

Right now your repos have blank GitHub **About** descriptions and **0 Topics**. Click the gear icon next to **About** on each repository and paste:

### `AMOvx/ZeroState`
- **Description:**
  > Anti-cheat hard-safe Windows 10/11 gaming resource isolator in Rust + .NET 9 — 7-Phase Game Genome Analyzer, live GPU Watts/VRAM telemetry, ACID rollback & True 0%-Resource Exit.
- **Topics (10):**
  `windows-11` `gaming` `rust` `performance` `ram-optimizer` `gpu-telemetry` `anti-cheat-safe` `windows-service` `etw` `open-source`

### `AMOvx/Airlock` *(bonus from your portfolio audit)*
- **Description:**
  > Ultra-lightweight (<2 MB RAM) native Rust Windows Filtering Platform (WFP) per-app firewall with fail-safe dynamic sub-layers.
- **Topics:**
  `windows-11` `firewall` `wfp` `rust` `privacy` `network-security` `gaming-utility` `open-source`

### `AMOvx/Headroom` *(bonus — also add an `MIT` `LICENSE` file to `Headroom`!)*
- **Description:**
  > Zero-bloat Windows 7.1 HRTF virtual surround & Bluetooth audio utility that stops Discord/apps from forcing low-quality HFP hands-free mode.
- **Topics:**
  `windows-11` `audio` `hrtf` `virtual-surround` `bluetooth-audio` `gaming-headset` `discord` `open-source`

---

## Step 3 — Submit to WinGet (`microsoft/winget-pkgs`) & Scoop

Once the CI-built `v2.0.0` release is published:

1. **WinGet (easiest via Microsoft's official `wingetcreate` tool):**
   ```powershell
   winget install Microsoft.WingetCreate
   wingetcreate new https://github.com/AMOvx/ZeroState/releases/download/v2.1.0/ZeroStateSetup.exe
   ```
   - Use Package ID `AMOvx.ZeroState`, silent switch `--install-silent` (already wired into `App.xaml.cs`!), and reference the pre-written templates in `packaging/winget/`.
   - Test locally first:
     ```powershell
     winget settings --enable LocalManifestFiles
     winget install --manifest .\packaging\winget
     ```
2. **Scoop:**
   - Copy the `ZeroStateCore.exe` SHA-256 from `SHA256SUMS.txt` into `packaging/scoop/zerostate.json` and commit it. Users can then run:
     ```powershell
     scoop install https://raw.githubusercontent.com/AMOvx/ZeroState/main/packaging/scoop/zerostate.json
     ```

---

## Step 4 — Record a Crisp 15-Second Demo GIF / MP4

Embed a short 10–15 second screen recording at the top of `README.md` showing:
1. Live Home dashboard displaying **RTX GPU Watts / Usage / Temp / VRAM / RAM / CPU** ticking smoothly,
2. Clicking **+ Track** on a game → **7-Phase Deep Game Genome Analyzer** lighting up **Anti-Cheat Hard-Safe** and listing every binary/driver/service in **Safety → Protected**,
3. Clicking **Clean now** (`263 → 200 processes`, `+1.4 GB RAM freed`),
4. Right-clicking Tray → **Exit Completely (0% Resources)** and showing Task Manager drop to **0 ZeroState processes**.

*(Free tools: ScreenToGif or OBS → upload MP4 directly into a GitHub Issue draft to get a clean `github.com/user-attachments/assets/...` video embed URL for `README.md`!)*

---

## Step 5 — High-Signal Community Launch Posts (Honest, Technical, Zero Hype)

### Hacker News (`Show HN`)
- **Title:** `Show HN: ZeroState – Anti-cheat-safe Windows resource isolator in Rust (0% on exit)`
- **First Comment:** Explain the concrete architecture: native Rust Windows service (`ZeroStateCore`) with SDDL-secured Named Pipe IPC (zero localhost ports), zero `SeDebugPrivilege`, pure-Rust PE32/PE32+ import + Authenticode + SCM driver analyzer (`game_analyzer.rs`), `Microsoft-Windows-Kernel-Process` ETW push detection, read-only NVML/DXGI GPU power/VRAM telemetry paused on minimize/close, ACID write-ahead `dirty_state.lock` + Boot Guard, and SLSA build provenance via `actions/attest-build-provenance`.

### Reddit (`r/pcgaming`, `r/pcmasterrace`, `r/windows`, `r/opensource`)
- **Title:** `I built an open-source Rust tool for 16 GB gaming laptops/PCs that frees ~1.5–3 GB RAM & 60+ processes, monitors GPU Watts/VRAM, shields every anti-cheat automatically, and exits to literal 0% RAM/CPU`
- **Include:** Your 15-second demo GIF/MP4, the `gh attestation verify ZeroStateSetup.exe --owner AMOvx` command, and link directly to [Anti-Cheat Compliance](docs/ANTI_CHEAT_COMPLIANCE.md).

### Curated Directories & Awesome Lists
- **AlternativeTo:** List **ZeroState** as a free, open-source alternative to *Razer Cortex*, *ISLC*, and *Process Lasso* (and list **Airlock** against *GlassWire/Simplewall*, **Headroom** against *Dolby Atmos/SteelSeries Sonar*).
- **Awesome Lists (PRs):** `awesome-windows`, `awesome-rust` (Systems / Windows utilities).
- **Reviewers / Newsletters:** Send a 3-sentence email + 15s GIF + SLSA verification command to *Console.dev*, *TLDR*, *Chris Titus Tech*, *ThioJoe*, and *Dave's Garage*.
