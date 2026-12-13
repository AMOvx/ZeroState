//! User workload profiles, manual `.exe` targeting, library folder watch rules,
//! and smart launcher-stub child tracking (e.g., `PlayRDR2.exe` -> `RDR2.exe`).

use crate::ipc::{IsolationTier, PowerGovernorMode, VramReclaimMode};
use crate::{normalize_exe_name, normalize_windows_path};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// A single configured game or heavy-workload profile.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GameProfile {
    pub id: String,
    pub display_name: String,
    /// Exact full path if manually added (e.g. `D:\Games\RDR2\RDR2.exe`), or empty for exe-name matching.
    pub exe_path: Option<String>,
    /// Basename executable to match (lowercase, e.g. `rdr2.exe`).
    pub exe_name: String,
    /// Optional launcher stubs that spawn this game (e.g. `["playrdr2.exe", "launcher.exe"]`).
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
    /// Enable 0.5ms / 1.0ms timer resolution while isolated.
    #[serde(default = "default_true")]
    pub precision_timer: bool,
    /// Whether this profile is currently enabled for automatic ETW activation.
    #[serde(default = "default_true")]
    pub enabled: bool,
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
    #[serde(default)]
    pub profiles: Vec<GameProfile>,
    #[serde(default)]
    pub watched_folders: Vec<FolderWatchRule>,
}

impl Default for ProfileStore {
    fn default() -> Self {
        Self {
            schema_version: 1,
            global_keep_alive_apps: vec![
                "discord.exe".to_string(),
                "headroom.exe".to_string(),
                "frameforge.exe".to_string(),
                "airlock.exe".to_string(),
                "airlockcore.exe".to_string(),
                "velvetrope.exe".to_string(),
                "rtss.exe".to_string(),
                "msiafterburner.exe".to_string(),
            ],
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
            p.exe_path
                .as_deref()
                .map(normalize_windows_path)
                .as_deref()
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
        });
        self.profiles.last_mut().expect("just pushed profile")
    }

    /// Check whether a newly spawned process image path matches an enabled profile,
    /// launcher stub, or watched game library folder.
    pub fn match_launched_process(
        &self,
        image_path: &str,
        ignored_folder_exes: &std::collections::HashSet<String>,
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

        // 3. Library Folder Watch match (excluding installers & crash handlers)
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
    use std::collections::HashSet;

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
            store.match_launched_process(
                r"D:\Games\Red Dead Redemption 2\PlayRDR2.exe",
                &ignored
            ),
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
