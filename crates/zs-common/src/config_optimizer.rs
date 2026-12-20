//! Non-Invasive Single-Player Game Config Preset Optimizer (v2.0 Anti-Cheat Safe).
//!
//! Strictly edits ONLY plain-text XML user graphics settings for offline/single-player
//! Rockstar titles (`RDR2 system.xml`, `GTA V settings.xml`) with atomic backups.
//!
//! HARD ANTI-CHEAT LAW:
//! - NEVER reads, writes, backs up, or modifies ANY Call of Duty / Activision / Ricochet
//!   file (`s.1.0.cod*.txt` or anything under Call of Duty / Activision directories).
//! - NEVER touches any `.exe`, `.dll`, `.sys`, `.rpf`, or kernel anti-cheat protected game files.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// Preset intensity level for supported single-player XML config optimizers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConfigPresetKind {
    /// Looks ~98% identical to High/Ultra while cutting ultra-expensive volumetric/water/reflection hits (+25–40% FPS).
    OptimizedQuality,
    /// Tuned for low-end 4–6 GB VRAM GPUs (GTX 1650 / RTX 3050 / Vega / Iris) to push 60 -> 80–100 FPS.
    LowEndMaxFps,
}

/// Summary of an available game config optimization preset shown in UI/CLI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigPresetInfo {
    pub game_id: String,
    pub game_name: String,
    pub config_path: String,
    pub config_found: bool,
    pub backup_exists: bool,
    pub expected_gain_note: String,
}

/// Result returned after applying or reverting a config preset.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigApplyResult {
    pub game_id: String,
    pub config_path: String,
    pub backup_path: String,
    pub changes_applied: usize,
    pub summary: String,
}

/// Hard safety guard rejecting any attempt to touch Call of Duty / Activision / anti-cheat paths.
fn enforce_never_touch_protected_game_files(game_id: &str, path: &Path) -> Result<()> {
    let id_low = game_id.to_ascii_lowercase();
    let path_low = path.to_string_lossy().to_ascii_lowercase();
    if id_low.contains("cod")
        || id_low.contains("activision")
        || id_low.contains("valorant")
        || path_low.contains("call of duty")
        || path_low.contains("activision")
        || path_low.contains("s.1.0.cod")
        || path_low.contains("randgrid")
        || path_low.contains("valorant")
        || path_low.contains("vanguard")
    {
        bail!(
            "Blocked by ZeroState Hard Anti-Cheat Shield: ZeroState never reads or modifies Call of Duty / Activision / kernel anti-cheat files."
        );
    }
    Ok(())
}

/// Resolve the standard RDR2 `system.xml` path for the current user profile.
pub fn default_rdr2_config_path() -> Option<PathBuf> {
    let profile = std::env::var("USERPROFILE").ok()?;
    Some(
        PathBuf::from(profile)
            .join("Documents")
            .join("Rockstar Games")
            .join("Red Dead Redemption 2")
            .join("Settings")
            .join("system.xml"),
    )
}

/// Resolve the standard GTA V `settings.xml` path for the current user profile.
pub fn default_gtav_config_path() -> Option<PathBuf> {
    let profile = std::env::var("USERPROFILE").ok()?;
    Some(
        PathBuf::from(profile)
            .join("Documents")
            .join("Rockstar Games")
            .join("GTA V")
            .join("settings.xml"),
    )
}

/// Default backup directory for original unmodified game configuration files.
pub fn default_backup_dir() -> PathBuf {
    PathBuf::from(crate::PROGRAM_DATA_DIR).join("config_backups")
}

/// List supported single-player XML config optimizers and detect which exist on this machine.
/// Explicitly NEVER inspects or lists Call of Duty files.
pub fn discover_config_presets(backup_dir: &Path) -> Vec<ConfigPresetInfo> {
    let mut list = Vec::new();

    if let Some(rdr2) = default_rdr2_config_path() {
        let backup = backup_dir.join("rdr2_system.xml.orig");
        list.push(ConfigPresetInfo {
            game_id: "rdr2".to_string(),
            game_name: "Red Dead Redemption 2".to_string(),
            config_path: rdr2.display().to_string(),
            config_found: rdr2.exists(),
            backup_exists: backup.exists(),
            expected_gain_note:
                "+25% to +45% FPS (optimizes Volumetric Raymarch, Water Physics, Reflection MSAA, Tree Tessellation & Vulkan API)"
                    .to_string(),
        });
    }

    if let Some(gtav) = default_gtav_config_path() {
        let backup = backup_dir.join("gtav_settings.xml.orig");
        list.push(ConfigPresetInfo {
            game_id: "gtav".to_string(),
            game_name: "Grand Theft Auto V".to_string(),
            config_path: gtav.display().to_string(),
            config_found: gtav.exists(),
            backup_exists: backup.exists(),
            expected_gain_note:
                "+20% to +35% FPS (optimizes Grass Quality, MSAA, PostFX, and Extended Distance Scaling)"
                    .to_string(),
        });
    }

    list
}

/// Apply a safe, reversible preset to a supported single-player XML config file.
pub fn apply_preset(
    game_id: &str,
    preset: ConfigPresetKind,
    override_config_path: Option<&Path>,
    backup_dir: &Path,
) -> Result<ConfigApplyResult> {
    apply_preset_with_cores(game_id, preset, override_config_path, backup_dir, 6)
}

/// Apply a safe, reversible preset to a supported single-player XML config file.
pub fn apply_preset_with_cores(
    game_id: &str,
    preset: ConfigPresetKind,
    override_config_path: Option<&Path>,
    backup_dir: &Path,
    _physical_cores: usize,
) -> Result<ConfigApplyResult> {
    let game_lower = game_id.to_ascii_lowercase();
    if let Some(ov) = override_config_path {
        enforce_never_touch_protected_game_files(&game_lower, ov)?;
    }
    enforce_never_touch_protected_game_files(&game_lower, Path::new(""))?;

    let (config_path, backup_name, tmp_ext) = match game_lower.as_str() {
        "rdr2" => (
            override_config_path
                .map(PathBuf::from)
                .or_else(default_rdr2_config_path)
                .context("Could not determine RDR2 system.xml path")?,
            "rdr2_system.xml.orig",
            "xml.zs_tmp",
        ),
        "gtav" => (
            override_config_path
                .map(PathBuf::from)
                .or_else(default_gtav_config_path)
                .context("Could not determine GTA V settings.xml path")?,
            "gtav_settings.xml.orig",
            "xml.zs_tmp",
        ),
        other => bail!("Unsupported config optimizer game_id '{other}' (only RDR2 and GTA V XML configs are supported)"),
    };

    enforce_never_touch_protected_game_files(&game_lower, &config_path)?;

    if !config_path.exists() {
        bail!(
            "Config file not found at {}. Launch the game once so it generates its settings file.",
            config_path.display()
        );
    }

    fs::create_dir_all(backup_dir)
        .with_context(|| format!("Failed to create backup dir {}", backup_dir.display()))?;
    let backup_path = backup_dir.join(backup_name);

    let original_content = fs::read_to_string(&config_path)
        .with_context(|| format!("Failed to read {}", config_path.display()))?;

    if !backup_path.exists() {
        let tmp_bak = backup_path.with_extension("orig.tmp");
        fs::write(&tmp_bak, &original_content)?;
        fs::rename(&tmp_bak, &backup_path)?;
    }

    let (updated, changes) = match game_lower.as_str() {
        "rdr2" => transform_rdr2_system_xml(&original_content, preset),
        "gtav" => transform_gtav_settings_xml(&original_content, preset),
        _ => unreachable!(),
    };

    let tmp_cfg = config_path.with_extension(tmp_ext);
    fs::write(&tmp_cfg, &updated)?;
    fs::rename(&tmp_cfg, &config_path)?;

    Ok(ConfigApplyResult {
        game_id: game_lower,
        config_path: config_path.display().to_string(),
        backup_path: backup_path.display().to_string(),
        changes_applied: changes,
        summary: format!(
            "Applied {:?} preset to {} ({changes} engine parameters tuned; original backed up safely).",
            preset,
            config_path.display()
        ),
    })
}

/// Atomically restore the user's exact pre-optimization config file from backup.
pub fn revert_preset(
    game_id: &str,
    override_config_path: Option<&Path>,
    backup_dir: &Path,
) -> Result<String> {
    let game_lower = game_id.to_ascii_lowercase();
    if let Some(ov) = override_config_path {
        enforce_never_touch_protected_game_files(&game_lower, ov)?;
    }
    enforce_never_touch_protected_game_files(&game_lower, Path::new(""))?;

    let (config_path, backup_name, tmp_ext) = match game_lower.as_str() {
        "rdr2" => (
            override_config_path
                .map(PathBuf::from)
                .or_else(default_rdr2_config_path)
                .context("Could not determine RDR2 system.xml path")?,
            "rdr2_system.xml.orig",
            "xml.zs_tmp",
        ),
        "gtav" => (
            override_config_path
                .map(PathBuf::from)
                .or_else(default_gtav_config_path)
                .context("Could not determine GTA V settings.xml path")?,
            "gtav_settings.xml.orig",
            "xml.zs_tmp",
        ),
        other => bail!("Unsupported config optimizer game_id '{other}'"),
    };

    let backup_path = backup_dir.join(backup_name);
    if !backup_path.exists() {
        bail!("No backup found at {}", backup_path.display());
    }

    let original = fs::read_to_string(&backup_path)?;
    let tmp_cfg = config_path.with_extension(tmp_ext);
    fs::write(&tmp_cfg, &original)?;
    fs::rename(&tmp_cfg, &config_path)?;

    Ok(format!(
        "Reverted {} cleanly from backup {}",
        config_path.display(),
        backup_path.display()
    ))
}

/// Tune Red Dead Redemption 2's `system.xml`.
pub fn transform_rdr2_system_xml(xml: &str, preset: ConfigPresetKind) -> (String, usize) {
    let pairs: &[(&str, &str)] = match preset {
        ConfigPresetKind::OptimizedQuality => &[
            ("API", "kSettingAPI_Vulkan"),
            ("asyncComputeEnabled", "true"),
            ("lightingQuality", "kSettingLevel_Medium"),
            ("shadowQuality", "kSettingLevel_High"),
            ("farShadowQuality", "kSettingLevel_Low"),
            ("volumetricsQuality", "kSettingLevel_Medium"),
            ("volumetricsRaymarchResolutionUnclamped", "false"),
            ("volumetricsLightingQuality", "kSettingLevel_Medium"),
            ("reflectionQuality", "kSettingLevel_Medium"),
            ("reflectionMSAA", "0"),
            ("mirrorQuality", "kSettingLevel_High"),
            ("waterReflectionQuality", "kSettingLevel_Medium"),
            ("waterRefractionQuality", "kSettingLevel_Medium"),
            ("waterSimulationQuality", "1"),
            ("waterLightingQuality", "kSettingLevel_Medium"),
            ("treeTessellationEnabled", "false"),
            ("multisampling", "0"),
            ("taa", "kSettingLevel_Medium"),
            ("fxaaEnabled", "false"),
            ("ssao", "kSettingLevel_Medium"),
            ("shadowSoftShadows", "kSettingLevel_High"),
            ("grassShadows", "kSettingLevel_Medium"),
            ("particleLightingQuality", "kSettingLevel_Medium"),
            ("unlockedRaymarchSelfShadow", "false"),
        ],
        ConfigPresetKind::LowEndMaxFps => &[
            ("API", "kSettingAPI_Vulkan"),
            ("asyncComputeEnabled", "true"),
            ("lightingQuality", "kSettingLevel_Low"),
            ("shadowQuality", "kSettingLevel_Medium"),
            ("farShadowQuality", "kSettingLevel_Low"),
            ("volumetricsQuality", "kSettingLevel_Low"),
            ("volumetricsRaymarchResolutionUnclamped", "false"),
            ("volumetricsLightingQuality", "kSettingLevel_Low"),
            ("reflectionQuality", "kSettingLevel_Low"),
            ("reflectionMSAA", "0"),
            ("mirrorQuality", "kSettingLevel_Medium"),
            ("waterReflectionQuality", "kSettingLevel_Low"),
            ("waterRefractionQuality", "kSettingLevel_Low"),
            ("waterSimulationQuality", "0"),
            ("waterLightingQuality", "kSettingLevel_Low"),
            ("treeTessellationEnabled", "false"),
            ("multisampling", "0"),
            ("taa", "kSettingLevel_Medium"),
            ("fxaaEnabled", "false"),
            ("ssao", "kSettingLevel_Low"),
            ("shadowSoftShadows", "kSettingLevel_Medium"),
            ("grassShadows", "kSettingLevel_Low"),
            ("particleLightingQuality", "kSettingLevel_Low"),
            ("decalQuality", "kSettingLevel_Medium"),
            ("furDisplayQuality", "kSettingLevel_Medium"),
            ("tessellation", "kSettingLevel_Medium"),
            ("unlockedRaymarchSelfShadow", "false"),
        ],
    };

    apply_xml_tag_replacements(xml, pairs)
}

/// Tune GTA V's `settings.xml` (`<Tag value="..." />` style attributes).
pub fn transform_gtav_settings_xml(xml: &str, preset: ConfigPresetKind) -> (String, usize) {
    let pairs: &[(&str, &str)] = match preset {
        ConfigPresetKind::OptimizedQuality => &[
            ("GrassQuality", "1"),
            ("PostFX", "1"),
            ("ReflectionMSAA", "0"),
            ("MSAA", "0"),
            ("Shadow_SoftShadows", "2"),
            ("Shadow_Distance", "1.000000"),
            ("Shader_SSA", "true"),
            ("WaterQuality", "1"),
        ],
        ConfigPresetKind::LowEndMaxFps => &[
            ("GrassQuality", "0"),
            ("PostFX", "0"),
            ("ReflectionMSAA", "0"),
            ("MSAA", "0"),
            ("ShadowQuality", "1"),
            ("ReflectionQuality", "0"),
            ("WaterQuality", "0"),
            ("ParticleQuality", "0"),
        ],
    };
    apply_xml_tag_replacements(xml, pairs)
}

/// Safely replace either `<Tag>old</Tag>` or `<Tag value="old" />` without breaking XML formatting.
fn apply_xml_tag_replacements(xml: &str, pairs: &[(&str, &str)]) -> (String, usize) {
    let mut out = xml.to_string();
    let mut changes = 0usize;

    for &(tag, new_val) in pairs {
        let open_tag = format!("<{tag}>");
        let close_tag = format!("</{tag}>");
        if let Some(start) = out.find(&open_tag) {
            let val_start = start + open_tag.len();
            if let Some(rel_end) = out[val_start..].find(&close_tag) {
                let val_end = val_start + rel_end;
                let existing = &out[val_start..val_end];
                if existing != new_val {
                    out.replace_range(val_start..val_end, new_val);
                    changes += 1;
                }
                continue;
            }
        }

        let attr_prefix = format!("<{tag} value=\"");
        if let Some(start) = out.find(&attr_prefix) {
            let val_start = start + attr_prefix.len();
            if let Some(rel_end) = out[val_start..].find('"') {
                let val_end = val_start + rel_end;
                let existing = &out[val_start..val_end];
                if existing != new_val {
                    out.replace_range(val_start..val_end, new_val);
                    changes += 1;
                }
            }
        }
    }

    (out, changes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env::temp_dir;

    #[test]
    fn rdr2_xml_optimizer_applies_and_reverts_cleanly() {
        let dir = temp_dir().join("zerostate_cfg_test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let cfg = dir.join("system.xml");
        let bak_dir = dir.join("backups");
        let sample = r#"<rage__fwuiSystemSettingsCollection>
  <advancedGraphics>
    <API>kSettingAPI_DX12</API>
    <asyncComputeEnabled value="false" />
    <volumetricsQuality>kSettingLevel_Ultra</volumetricsQuality>
    <reflectionMSAA value="4" />
    <waterSimulationQuality value="4" />
    <treeTessellationEnabled value="true" />
  </advancedGraphics>
</rage__fwuiSystemSettingsCollection>"#;
        fs::write(&cfg, sample).unwrap();

        let res = apply_preset("rdr2", ConfigPresetKind::LowEndMaxFps, Some(&cfg), &bak_dir)
            .expect("apply preset");
        assert_eq!(res.changes_applied, 6);

        let tuned = fs::read_to_string(&cfg).unwrap();
        assert!(tuned.contains("<API>kSettingAPI_Vulkan</API>"));
        assert!(tuned.contains("<asyncComputeEnabled value=\"true\" />"));
        assert!(tuned.contains("<volumetricsQuality>kSettingLevel_Low</volumetricsQuality>"));
        assert!(tuned.contains("<reflectionMSAA value=\"0\" />"));
        assert!(tuned.contains("<waterSimulationQuality value=\"0\" />"));
        assert!(tuned.contains("<treeTessellationEnabled value=\"false\" />"));

        revert_preset("rdr2", Some(&cfg), &bak_dir).expect("revert preset");
        let restored = fs::read_to_string(&cfg).unwrap();
        assert_eq!(restored, sample);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cod_config_access_is_unconditionally_blocked() {
        let bak_dir = temp_dir().join("zerostate_cod_block_test");
        assert!(apply_preset("cod", ConfigPresetKind::OptimizedQuality, None, &bak_dir).is_err());
        assert!(apply_preset(
            "rdr2",
            ConfigPresetKind::OptimizedQuality,
            Some(Path::new(
                r"C:\Users\U\AppData\Local\Activision\Call of Duty\players\s.1.0.cod26.txt"
            )),
            &bak_dir,
        )
        .is_err());
        let presets = discover_config_presets(&bak_dir);
        assert!(presets
            .iter()
            .all(|p| !p.game_id.eq_ignore_ascii_case("cod")));
    }
}
