//! User workload profiles, Deep Game Genome Shield Manifests, manual `.exe` targeting,
//! library folder watch rules, and smart launcher-stub child tracking.

use crate::ipc::{IsolationTier, PowerGovernorMode, VramReclaimMode};
use crate::{normalize_exe_name, normalize_windows_path};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::Path;

/// Detected anti-cheat architecture level for a game profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum AntiCheatRiskLevel {
    /// Ring-0 kernel anti-cheat detected (Ricochet, Vanguard, EAC/EOS, BattlEye, EA Javelin, FACEIT, HoYoKProtect, ACE).
    KernelAntiCheat,
    /// User-mode anti-cheat / DRM heartbeat detected (VAC, Rockstar Social Club, Warden).
    UserModeAntiCheat,
    /// Offline single-player / local AI workload with no detected anti-cheat.
    #[default]
    NoneDetected,
}

/// Automatically enforced isolation safety posture derived from Deep Game Genome Analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum SafetyPosture {
    /// Non-overridable Hard Anti-Cheat Shield:
    /// - Zero `OpenProcess` handles on game/anti-cheat/launcher/install-root processes
    /// - Zero global memory purge (`NtSetSystemInformation`) during gameplay
    /// - Zero WFP firewall filtering, zero timer manipulation, zero mid-session process termination
    /// - Only safe background desktop bloat isolation + laptop thermal power governance
    AntiCheatHardSafe,
    /// Standard anti-cheat-safe isolation for offline/single-player/AI workloads (still zero `SeDebugPrivilege`,
    /// zero global working-set strip, zero target `OpenProcess` handles, zero WFP blocking).
    #[default]
    StandardSafe,
}

/// Complete, persisted read-only blueprint produced by ZeroState's 7-Phase Deep Game Genome Analyzer.
/// Every executable, driver, service, signer, and directory discovered here is IMMUTABLY SHIELDED.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GameShieldManifest {
    /// Resolved top-level game installation directory (every process under this tree is Stage-1 Protected).
    pub install_root: String,
    /// Detected distribution storefront/ecosystem (Steam, Battle.net, Epic Games, Riot, Xbox, EA, Ubisoft, Standalone).
    pub detected_store: String,
    /// Detected engine and graphics APIs from PE import analysis (e.g. "IW Engine · DirectX 12").
    pub detected_engine: String,
    /// Detected anti-cheat architecture classification.
    pub anticheat_risk: AntiCheatRiskLevel,
    /// Automatically enforced safety posture (`AntiCheatHardSafe` for all kernel anti-cheat games).
    pub safety_posture: SafetyPosture,
    /// Human-readable list of detected anti-cheat engines, drivers, and attestation brokers.
    #[serde(default)]
    pub detected_anticheats: Vec<String>,
    /// ALL discovered `.exe` basenames (lowercase) across the entire game install tree (no `.take(24)` cap!).
    #[serde(default)]
    pub shielded_executables: Vec<String>,
    /// ALL discovered `.sys` kernel drivers and matched Windows kernel driver service names.
    #[serde(default)]
    pub shielded_drivers: Vec<String>,
    /// ALL Windows SCM services linked to this game's install root or anti-cheat/store ecosystem.
    #[serde(default)]
    pub shielded_services: Vec<String>,
    /// ALL verified Authenticode publishers discovered across the game tree.
    #[serde(default)]
    pub shielded_signers: Vec<String>,
    /// Key detected SDK/DRM/graphics DLL indicators (e.g., `steam_api64.dll`, `d3d12.dll`, `EOSSDK`).
    #[serde(default)]
    pub shielded_dll_indicators: Vec<String>,
    /// Auto-discovered launcher stubs (e.g., `bootstrapper.exe`, `start_protected_game.exe`).
    #[serde(default)]
    pub discovered_launcher_stubs: Vec<String>,
    /// Step-by-step audit trail emitted by the 7-phase analyzer.
    #[serde(default)]
    pub analysis_steps: Vec<String>,
    /// Total files inspected during recursive crawl.
    pub files_scanned: usize,
    /// Number of executables discovered in install tree.
    pub executables_found: usize,
    /// Number of kernel drivers discovered/linked.
    pub drivers_found: usize,
    /// Total analysis duration in milliseconds.
    pub analysis_duration_ms: u64,
    /// UNIX timestamp when this manifest was generated.
    pub analyzed_at_unix: u64,
}

/// A single configured game or heavy-workload profile.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GameProfile {
    pub id: String,
    pub display_name: String,
    /// Exact full path if manually added (e.g. `D:\Games\RDR2\RDR2.exe`), or empty for exe-name matching.
    pub exe_path: Option<String>,
    /// Basename executable to match (lowercase, e.g. `rdr2.exe`).
    pub exe_name: String,
    /// Optional launcher stubs that spawn this game (e.g. `["playrdr2.exe", "bootstrapper.exe"]`).
    #[serde(default)]
    pub launcher_stubs: Vec<String>,
    pub tier: IsolationTier,
    pub power_mode: PowerGovernorMode,
    pub vram_mode: VramReclaimMode,
    /// User-selected apps to keep running (e.g. `["discord.exe", "obs64.exe"]`).
    #[serde(default)]
    pub keep_alive_apps: Vec<String>,
    /// Enable Wi-Fi background scan suppression while isolated.
    #[serde(default = "default_true")]
    pub suppress_wifi_scan: bool,
    /// Enable DWM visual effects suppression while isolated.
    #[serde(default = "default_true")]
    pub suppress_dwm_effects: bool,
    /// Enable 0.5ms / 1.0ms timer resolution while isolated (automatically disabled in AntiCheatHardSafe mode).
    #[serde(default = "default_true")]
    pub precision_timer: bool,
    /// Whether this profile is currently enabled for automatic ETW activation.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Deep Game Genome Analyzer shield manifest (auto-generated when a game is added or re-analyzed).
    #[serde(default)]
    pub shield: Option<GameShieldManifest>,
}

fn default_true() -> bool {
    true
}

/// Watches an entire directory (e.g. `D:\Games\`) so any game launched inside arms automatically.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FolderWatchRule {
    pub directory: String,
    pub default_tier: IsolationTier,
    pub power_mode: PowerGovernorMode,
    pub vram_mode: VramReclaimMode,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

/// Persisted user profile database (`C:\ProgramData\ZeroState\profiles.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileStore {
    pub schema_version: u32,
    #[serde(default)]
    pub global_keep_alive_apps: Vec<String>,
    /// Hardware, thermal, undervolt, and fan-control tools that are NEVER frozen AND NEVER EcoQoS-throttled.
    #[serde(default = "default_never_throttle_apps")]
    pub never_throttle_apps: Vec<String>,
    #[serde(default)]
    pub profiles: Vec<GameProfile>,
    #[serde(default)]
    pub watched_folders: Vec<FolderWatchRule>,
}

fn default_never_throttle_apps() -> Vec<String> {
    vec![
        "throttlestop.exe".to_string(),
        "msiafterburner.exe".to_string(),
        "rtss.exe".to_string(),
        "rtsshooksloader64.exe".to_string(),
        "frameforge.exe".to_string(),
        "bladeturbocontrol.exe".to_string(),
        "razercontroller.exe".to_string(),
        "fancontrol.exe".to_string(),
        "ghelper.exe".to_string(),
        "hwinfo64.exe".to_string(),
        "hwinfo32.exe".to_string(),
        "capframex.exe".to_string(),
        "openrgb.exe".to_string(),
    ]
}

impl Default for ProfileStore {
    fn default() -> Self {
        Self {
            schema_version: 2,
            global_keep_alive_apps: vec![
                "discord.exe".to_string(),
                "headroom.exe".to_string(),
                "frameforge.exe".to_string(),
                "airlock.exe".to_string(),
                "airlockcore.exe".to_string(),
                "velvetrope.exe".to_string(),
                "throttlestop.exe".to_string(),
                "rtss.exe".to_string(),
                "msiafterburner.exe".to_string(),
                "fancontrol.exe".to_string(),
                "ghelper.exe".to_string(),
                "bladeturbocontrol.exe".to_string(),
                "razercontroller.exe".to_string(),
                "hwinfo64.exe".to_string(),
                "capframex.exe".to_string(),
                "openrgb.exe".to_string(),
            ],
            never_throttle_apps: default_never_throttle_apps(),
            profiles: Vec::new(),
            watched_folders: Vec::new(),
        }
    }
}

/// Result of matching a newly launched process image path against user profiles.
#[derive(Debug, Clone)]
pub enum TargetMatch {
    /// Directly matched an explicit game/workload profile.
    DirectProfile(GameProfile),
    /// Matched a launcher stub (e.g., `PlayRDR2.exe`) linked to a real game profile.
    LauncherStub {
        stub_exe: String,
        expected_profile: GameProfile,
    },
    /// Matched via a watched game directory (e.g., `D:\Games\SomeGame\Game.exe`).
    WatchedFolder {
        folder_rule: FolderWatchRule,
        exe_name: String,
        exe_path: String,
    },
}

impl ProfileStore {
    /// Load profile store from disk, returning an empty default store if the file doesn't exist yet.
    pub fn load_or_default(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("Failed to read profiles at {}", path.display()))?;
        let store: Self = serde_json::from_str(&raw)
            .with_context(|| format!("Failed to parse profiles JSON at {}", path.display()))?;
        Ok(store)
    }

    /// Save profile store atomically to disk.
    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(self)?;
        {
            let mut file = fs::File::create(&tmp)?;
            use std::io::Write;
            file.write_all(&bytes)?;
            file.sync_all()?;
        }
        fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Collect all normalized game installation roots across all tracked profiles (including `GameShieldManifest`s).
    pub fn collect_all_shielded_roots(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut roots = Vec::new();
        for p in &self.profiles {
            if let Some(ref shield) = p.shield {
                if !shield.install_root.is_empty() {
                    let mut norm = normalize_windows_path(&shield.install_root);
                    if !norm.ends_with('\\') {
                        norm.push('\\');
                    }
                    if seen.insert(norm.clone()) {
                        roots.push(norm);
                    }
                }
            }
            if let Some(ref exe_path) = p.exe_path {
                if let Some(parent) = Path::new(exe_path).parent().and_then(|d| d.to_str()) {
                    let mut norm = normalize_windows_path(parent);
                    if !norm.ends_with('\\') {
                        norm.push('\\');
                    }
                    if seen.insert(norm.clone()) {
                        roots.push(norm);
                    }
                }
            }
        }
        roots
    }

    /// Collect all shielded executable basenames (lowercase) across every tracked profile and `GameShieldManifest`.
    pub fn collect_all_shielded_exes(&self) -> HashSet<String> {
        let mut out = HashSet::new();
        for p in &self.profiles {
            out.insert(normalize_exe_name(&p.exe_name));
            for stub in &p.launcher_stubs {
                out.insert(normalize_exe_name(stub));
            }
            if let Some(ref shield) = p.shield {
                for exe in &shield.shielded_executables {
                    out.insert(normalize_exe_name(exe));
                }
                for stub in &shield.discovered_launcher_stubs {
                    out.insert(normalize_exe_name(stub));
                }
            }
        }
        out
    }

    /// Collect all Windows SCM service names (lowercase) shielded by any tracked game's `GameShieldManifest`.
    pub fn collect_all_shielded_services(&self) -> HashSet<String> {
        let mut out = HashSet::new();
        for p in &self.profiles {
            if let Some(ref shield) = p.shield {
                for svc in &shield.shielded_services {
                    out.insert(svc.to_ascii_lowercase());
                }
                for drv in &shield.shielded_drivers {
                    out.insert(drv.to_ascii_lowercase());
                }
            }
        }
        out
    }

    /// Collect all verified Authenticode publisher substrings discovered by `GameShieldManifest`s.
    pub fn collect_all_shielded_signers(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for p in &self.profiles {
            if let Some(ref shield) = p.shield {
                for signer in &shield.shielded_signers {
                    let low = signer.to_ascii_lowercase();
                    if !low.is_empty() && seen.insert(low.clone()) {
                        out.push(low);
                    }
                }
            }
        }
        out
    }

    /// Add or update a manually selected `.exe` file cleanly.
    pub fn add_manual_exe(
        &mut self,
        display_name: impl Into<String>,
        exe_path: impl Into<String>,
        tier: IsolationTier,
    ) -> &mut GameProfile {
        let raw_path = exe_path.into();
        let exe_name = normalize_exe_name(&raw_path);
        let normalized_full = normalize_windows_path(&raw_path);
        let id = format!("manual:{}", exe_name);

        if let Some(idx) = self.profiles.iter().position(|p| {
            p.exe_path.as_deref().map(normalize_windows_path).as_deref()
                == Some(normalized_full.as_str())
                || p.exe_name.eq_ignore_ascii_case(&exe_name)
        }) {
            self.profiles[idx].display_name = display_name.into();
            self.profiles[idx].exe_path = Some(raw_path);
            self.profiles[idx].tier = tier;
            self.profiles[idx].enabled = true;
            return &mut self.profiles[idx];
        }

        self.profiles.push(GameProfile {
            id,
            display_name: display_name.into(),
            exe_path: Some(raw_path),
            exe_name,
            launcher_stubs: Vec::new(),
            tier,
            power_mode: PowerGovernorMode::Auto,
            vram_mode: VramReclaimMode::SafePauseOnly,
            keep_alive_apps: Vec::new(),
            suppress_wifi_scan: true,
            suppress_dwm_effects: true,
            precision_timer: true,
            enabled: true,
            shield: None,
        });
        self.profiles.last_mut().expect("just pushed profile")
    }

    /// Check whether a newly spawned process image path matches an enabled profile,
    /// launcher stub, or watched game library folder.
    pub fn match_launched_process(
        &self,
        image_path: &str,
        ignored_folder_exes: &HashSet<String>,
    ) -> Option<TargetMatch> {
        let norm_path = normalize_windows_path(image_path);
        let exe_name = normalize_exe_name(image_path);

        // 1. Exact path or exe-name direct profile match
        for profile in self.profiles.iter().filter(|p| p.enabled) {
            if let Some(ref configured_path) = profile.exe_path {
                if normalize_windows_path(configured_path) == norm_path {
                    return Some(TargetMatch::DirectProfile(profile.clone()));
                }
            }
            if profile.exe_name.eq_ignore_ascii_case(&exe_name) {
                return Some(TargetMatch::DirectProfile(profile.clone()));
            }
        }

        // 2. Launcher-stub match (e.g., PlayRDR2.exe -> waits/tracks RDR2.exe)
        for profile in self.profiles.iter().filter(|p| p.enabled) {
            if profile
                .launcher_stubs
                .iter()
                .any(|stub| stub.eq_ignore_ascii_case(&exe_name))
            {
                return Some(TargetMatch::LauncherStub {
                    stub_exe: exe_name,
                    expected_profile: profile.clone(),
                });
            }
        }

        // 3. Library Folder Watch match (excluding installers, crash handlers, anti-cheat bootstrappers)
        if !ignored_folder_exes.contains(&exe_name) {
            for folder in self.watched_folders.iter().filter(|f| f.enabled) {
                let mut dir = normalize_windows_path(&folder.directory);
                if !dir.ends_with('\\') {
                    dir.push('\\');
                }
                if norm_path.starts_with(&dir) {
                    return Some(TargetMatch::WatchedFolder {
                        folder_rule: folder.clone(),
                        exe_name,
                        exe_path: image_path.to_string(),
                    });
                }
            }
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_exe_and_folder_watch_matching() {
        let mut store = ProfileStore::default();
        store.add_manual_exe(
            "Red Dead Redemption 2",
            r"D:\Games\Red Dead Redemption 2\RDR2.exe",
            IsolationTier::Aggressive,
        );
        store.profiles[0]
            .launcher_stubs
            .push("playrdr2.exe".to_string());
        store.watched_folders.push(FolderWatchRule {
            directory: r"E:\IndieGames".to_string(),
            default_tier: IsolationTier::Balanced,
            power_mode: PowerGovernorMode::Auto,
            vram_mode: VramReclaimMode::SafePauseOnly,
            enabled: true,
        });

        let mut ignored = HashSet::new();
        ignored.insert("unins000.exe".to_string());

        assert!(matches!(
            store.match_launched_process(r"D:\Games\Red Dead Redemption 2\RDR2.exe", &ignored),
            Some(TargetMatch::DirectProfile(_))
        ));
        assert!(matches!(
            store.match_launched_process(r"D:\Games\Red Dead Redemption 2\PlayRDR2.exe", &ignored),
            Some(TargetMatch::LauncherStub { .. })
        ));
        assert!(matches!(
            store.match_launched_process(r"E:\IndieGames\Hades\Hades.exe", &ignored),
            Some(TargetMatch::WatchedFolder { .. })
        ));
        assert!(store
            .match_launched_process(r"E:\IndieGames\Hades\unins000.exe", &ignored)
            .is_none());
    }
}
