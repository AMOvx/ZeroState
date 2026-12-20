//! ACID Write-Ahead Crash Recovery Journal (`dirty_state.lock`).
//!
//! Written and `fsync`-flushed BEFORE ZeroState modifies any process, service,
//! power plan, DWM flag, Wi-Fi scan policy, or timer resolution.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Record of a process modified by ZeroState, pinned by `(pid, creation_time_100ns)`
/// so Windows PID reuse can never accidentally touch a newly spawned process.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModifiedProcessRecord {
    pub pid: u32,
    pub creation_time_100ns: u64,
    pub exe_name: String,
    pub suspended: bool,
    pub eco_qos_applied: bool,
    pub cpu_set_quarantined: bool,
    pub low_io_priority_applied: bool,
    #[serde(default)]
    pub original_priority_class: Option<u32>,
    #[serde(default)]
    pub memory_priority_applied: bool,
    #[serde(default)]
    pub original_memory_priority: Option<u32>,
}

/// Transactional backup of an individual Windows Power Plan AC setting value so stock
/// Built-in power plans (`Balanced` / `High Performance`) are restored bit-for-bit identically.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PowerSettingBackup {
    pub scheme_guid: String,
    pub subgroup_guid: String,
    pub setting_guid: String,
    pub original_ac_value: u32,
}

/// Snapshot of Windows Focus Assist / Toast Notification state modified during isolation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct FocusAssistRestoreState {
    pub modified: bool,
    #[serde(default)]
    pub prior_wnf_profile: Option<u32>,
    #[serde(default)]
    pub prior_toasts_enabled: Option<u32>,
    #[serde(default)]
    pub toasts_value_existed: bool,
}

/// Record of a Windows service paused during isolation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PausedServiceRecord {
    pub service_name: String,
    pub was_running: bool,
}

/// Record of an app gracefully hibernated for VRAM reclamation so it can be restored cleanly.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HibernatedAppRecord {
    pub exe_path: String,
    pub launch_args: Vec<String>,
    pub strategy: String,
}

/// Snapshot of DWM / visual effect settings modified during isolation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct DwmRestoreState {
    pub modified: bool,
    pub prior_animations_enabled: bool,
    pub prior_transparency_enabled: Option<u32>,
}

/// Full transactional rollback manifest persisted to `dirty_state.lock`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirtyStateJournal {
    pub schema_version: u32,
    pub created_unix_secs: u64,
    pub target_exe: String,
    pub target_pid: u32,
    pub original_power_plan_guid: Option<String>,
    #[serde(default)]
    pub power_setting_backups: Vec<PowerSettingBackup>,
    pub explorer_terminated: bool,
    pub wifi_scan_suppressed_interfaces: Vec<String>,
    pub timer_resolution_requested: bool,
    pub dwm_state: DwmRestoreState,
    #[serde(default)]
    pub focus_assist_state: FocusAssistRestoreState,
    pub modified_processes: Vec<ModifiedProcessRecord>,
    pub paused_services: Vec<PausedServiceRecord>,
    pub hibernated_apps: Vec<HibernatedAppRecord>,
}

impl DirtyStateJournal {
    pub fn new(target_exe: impl Into<String>, target_pid: u32) -> Self {
        let created_unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self {
            schema_version: 2,
            created_unix_secs,
            target_exe: target_exe.into(),
            target_pid,
            original_power_plan_guid: None,
            power_setting_backups: Vec::new(),
            explorer_terminated: false,
            wifi_scan_suppressed_interfaces: Vec::new(),
            timer_resolution_requested: false,
            dwm_state: DwmRestoreState::default(),
            focus_assist_state: FocusAssistRestoreState::default(),
            modified_processes: Vec::new(),
            paused_services: Vec::new(),
            hibernated_apps: Vec::new(),
        }
    }

    /// Atomically write and `fsync` the journal via a sibling `.tmp` file before replacing the lockfile.
    pub fn write_atomic(&self, lock_path: &Path) -> Result<()> {
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent).with_context(|| {
                format!("Failed to create journal directory {}", parent.display())
            })?;
        }
        let tmp_path = lock_path.with_extension("lock.tmp");
        let serialized = serde_json::to_vec_pretty(self)?;
        {
            let mut file = File::create(&tmp_path)
                .with_context(|| format!("Failed to create temp journal {}", tmp_path.display()))?;
            file.write_all(&serialized)?;
            file.sync_all()?;
        }
        fs::rename(&tmp_path, lock_path).with_context(|| {
            format!(
                "Failed to atomically commit journal {}",
                lock_path.display()
            )
        })?;
        Ok(())
    }

    /// Safely load a journal from disk. Distinguishes missing vs. corrupt/partial lockfiles
    /// so `ZeroStateGuard.exe` can fall back cleanly to `baseline_snapshot.json` instead of panicking.
    pub fn load_safe(lock_path: &Path) -> JournalLoadResult {
        if !lock_path.exists() {
            return JournalLoadResult::Clean;
        }
        match fs::read_to_string(lock_path) {
            Ok(raw) => match serde_json::from_str::<Self>(&raw) {
                Ok(journal) => JournalLoadResult::Dirty(Box::new(journal)),
                Err(err) => JournalLoadResult::Corrupt(format!("JSON parse error: {err}")),
            },
            Err(err) => JournalLoadResult::Corrupt(format!("I/O read error: {err}")),
        }
    }

    /// Idempotent lockfile removal after full OS restoration completes.
    pub fn clear(lock_path: &Path) -> Result<()> {
        if lock_path.exists() {
            fs::remove_file(lock_path)
                .with_context(|| format!("Failed to remove lockfile {}", lock_path.display()))?;
        }
        Ok(())
    }
}

/// Outcome of inspecting `dirty_state.lock` on daemon/guard startup.
#[derive(Debug)]
pub enum JournalLoadResult {
    /// No lockfile exists — OS state is clean.
    Clean,
    /// Valid dirty lockfile found — transactional restoration is required.
    Dirty(Box<DirtyStateJournal>),
    /// Lockfile exists but was truncated or corrupted — fall back to baseline recovery.
    Corrupt(String),
}

/// Install-time baseline snapshot (`baseline_snapshot.json`) used for `--force-baseline`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineSnapshot {
    pub schema_version: u32,
    pub captured_unix_secs: u64,
    pub default_power_plan_guid: Option<String>,
    pub default_running_services: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env::temp_dir;

    #[test]
    fn journal_atomic_roundtrip_and_corrupt_handling() {
        let dir = temp_dir().join("zerostate_journal_test");
        let _ = fs::remove_dir_all(&dir);
        let lock_path = dir.join("dirty_state.lock");

        assert!(matches!(
            DirtyStateJournal::load_safe(&lock_path),
            JournalLoadResult::Clean
        ));

        let mut journal = DirtyStateJournal::new("rdr2.exe", 4242);
        journal.original_power_plan_guid = Some("381b4222-f694-41f0-9685-ff5bb260df2e".into());
        journal.modified_processes.push(ModifiedProcessRecord {
            pid: 9001,
            creation_time_100ns: 133700000000,
            exe_name: "onedrive.exe".into(),
            suspended: true,
            eco_qos_applied: false,
            cpu_set_quarantined: true,
            low_io_priority_applied: true,
            original_priority_class: Some(0x20),
            memory_priority_applied: true,
            original_memory_priority: Some(5),
        });
        journal.power_setting_backups.push(PowerSettingBackup {
            scheme_guid: "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c".into(),
            subgroup_guid: "2a737441-1930-4402-8d77-b2bebba308a3".into(),
            setting_guid: "48e6b7a6-50f5-4782-a5d4-53bb8f07e226".into(),
            original_ac_value: 1,
        });
        journal.write_atomic(&lock_path).expect("atomic write");

        match DirtyStateJournal::load_safe(&lock_path) {
            JournalLoadResult::Dirty(loaded) => assert_eq!(*loaded, journal),
            other => panic!("expected Dirty, got {other:?}"),
        }

        // Simulate partial/corrupted crash write
        fs::write(&lock_path, "{ truncated json...").expect("corrupt write");
        assert!(matches!(
            DirtyStateJournal::load_safe(&lock_path),
            JournalLoadResult::Corrupt(_)
        ));

        DirtyStateJournal::clear(&lock_path).expect("clear");
        // Idempotent second clear must succeed
        DirtyStateJournal::clear(&lock_path).expect("idempotent clear");
        let _ = fs::remove_dir_all(&dir);
    }
}
