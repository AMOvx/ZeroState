//! Embedded & runtime-overridable safety rulesets (`immutable_core.json` + `community_catalog.json`).

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;

const EMBEDDED_IMMUTABLE_CORE: &str = include_str!("../../../rulesets/immutable_core.json");
const EMBEDDED_COMMUNITY_CATALOG: &str = include_str!("../../../rulesets/community_catalog.json");

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ImmutableCoreRaw {
    pub schema_version: u32,
    pub protected_os_processes: Vec<String>,
    #[serde(default)]
    pub protected_hardware_tools: Vec<String>,
    pub protected_anticheat_processes: Vec<String>,
    pub protected_signer_substrings: Vec<String>,
    pub throttle_only_launchers: Vec<String>,
    pub folder_watch_ignored_exes: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct KnownWorkloadEntry {
    pub name: String,
    pub category: String,
    pub exe_names: Vec<String>,
    pub launcher_stubs: Vec<String>,
    pub recommended_tier: String,
    pub recommended_laptop_power: String,
    pub config_path_template: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct VramHeavyEntry {
    pub exe_name: String,
    pub reclaim_strategy: String,
    pub notes: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CommunityCatalogRaw {
    pub schema_version: u32,
    pub known_workloads: Vec<KnownWorkloadEntry>,
    pub vram_heavy_apps: Vec<VramHeavyEntry>,
    pub safe_to_freeze_userspace: Vec<String>,
    #[serde(default)]
    pub safe_to_terminate_stateless: Vec<String>,
    pub safe_to_pause_services: Vec<String>,
}

/// Fast O(1) indexed ruleset used by the 5-stage Safety Engine.
#[derive(Debug, Clone)]
pub struct RulesetIndex {
    pub protected_os: HashSet<String>,
    pub protected_hardware_tools: HashSet<String>,
    pub protected_anticheat: HashSet<String>,
    pub protected_signer_substrings: Vec<String>,
    pub throttle_only_launchers: HashSet<String>,
    pub folder_watch_ignored_exes: HashSet<String>,
    pub safe_to_freeze_userspace: HashSet<String>,
    pub safe_to_terminate_stateless: HashSet<String>,
    pub vram_heavy_apps: HashMap<String, VramHeavyEntry>,
    pub safe_to_pause_services: Vec<String>,
    pub known_workloads: Vec<KnownWorkloadEntry>,
}

impl RulesetIndex {
    /// Load compiled-in embedded rulesets (guaranteed always available, zero disk dependency).
    pub fn load_embedded() -> Result<Self> {
        let immutable: ImmutableCoreRaw = serde_json::from_str(EMBEDDED_IMMUTABLE_CORE)?;
        let community: CommunityCatalogRaw = serde_json::from_str(EMBEDDED_COMMUNITY_CATALOG)?;
        Ok(Self::from_raw(immutable, community))
    }

    /// Load immutable core from embedded data and allow optional community catalog override from disk.
    pub fn load_with_optional_community_override(community_path: Option<&Path>) -> Result<Self> {
        let immutable: ImmutableCoreRaw = serde_json::from_str(EMBEDDED_IMMUTABLE_CORE)?;
        let community: CommunityCatalogRaw = match community_path {
            Some(path) if path.exists() => {
                let raw = std::fs::read_to_string(path)?;
                serde_json::from_str(&raw)?
            }
            _ => serde_json::from_str(EMBEDDED_COMMUNITY_CATALOG)?,
        };
        Ok(Self::from_raw(immutable, community))
    }

    fn from_raw(immutable: ImmutableCoreRaw, community: CommunityCatalogRaw) -> Self {
        let lower_set = |v: Vec<String>| -> HashSet<String> {
            v.into_iter().map(|s| s.to_ascii_lowercase()).collect()
        };

        let mut vram_heavy_apps = HashMap::new();
        for entry in community.vram_heavy_apps {
            vram_heavy_apps.insert(entry.exe_name.to_ascii_lowercase(), entry);
        }

        Self {
            protected_os: lower_set(immutable.protected_os_processes),
            protected_hardware_tools: lower_set(immutable.protected_hardware_tools),
            protected_anticheat: lower_set(immutable.protected_anticheat_processes),
            protected_signer_substrings: immutable
                .protected_signer_substrings
                .into_iter()
                .map(|s| s.to_ascii_lowercase())
                .collect(),
            throttle_only_launchers: lower_set(immutable.throttle_only_launchers),
            folder_watch_ignored_exes: lower_set(immutable.folder_watch_ignored_exes),
            safe_to_freeze_userspace: lower_set(community.safe_to_freeze_userspace),
            safe_to_terminate_stateless: lower_set(community.safe_to_terminate_stateless),
            vram_heavy_apps,
            safe_to_pause_services: community.safe_to_pause_services,
            known_workloads: community.known_workloads,
        }
    }

    /// Returns true if the Authenticode subject string matches a trusted OS/hardware/anti-cheat vendor.
    pub fn is_protected_signer(&self, signer_name: &str) -> bool {
        let lower = signer_name.to_ascii_lowercase();
        self.protected_signer_substrings
            .iter()
            .any(|needle| lower.contains(needle))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_rulesets_parse_and_protect_critical_binaries() {
        let rules = RulesetIndex::load_embedded().expect("embedded rulesets must parse");
        assert!(rules.protected_os.contains("csrss.exe"));
        assert!(rules.protected_os.contains("dwm.exe"));
        assert!(rules.protected_os.contains("audiodg.exe"));
        assert!(rules.protected_hardware_tools.contains("throttlestop.exe"));
        assert!(rules
            .protected_hardware_tools
            .contains("msiafterburner.exe"));
        assert!(rules.protected_hardware_tools.contains("rtss.exe"));
        assert!(rules.protected_hardware_tools.contains("frameforge.exe"));
        assert!(rules.protected_hardware_tools.contains("fancontrol.exe"));
        assert!(rules.protected_hardware_tools.contains("ghelper.exe"));
        assert!(rules.protected_anticheat.contains("vgc.exe"));
        assert!(rules.protected_anticheat.contains("easyanticheat_eos.exe"));
        assert!(rules.throttle_only_launchers.contains("steam.exe"));
        assert!(rules
            .throttle_only_launchers
            .contains("socialclubhelper.exe"));
        assert!(rules.vram_heavy_apps.contains_key("chrome.exe"));
        assert!(rules.is_protected_signer("NVIDIA Corporation"));
    }
}
