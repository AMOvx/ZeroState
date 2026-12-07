//! Boot-Time & SCM 3rd-Failure Crash Recovery Engine (`ZeroStateCore.exe guard`).
//!
//! Shares the exact same `zs_core::rollback` engine as the daemon service, guaranteeing:
//! - On Reboot / BSOD / Power Loss: restores Power Plan, Services, DWM, Wi-Fi, Explorer, and clears `dirty_state.lock`.
//! - On SCM 3rd-Failure (no reboot): ALSO resumes living `(PID, CreationTime)` frozen processes & clears CPU Sets/EcoQoS.
//! - On Install (`--capture-baseline`): writes `baseline_snapshot.json`.
//! - On Uninstall (`--force-baseline`): restores Windows to the exact pre-install baseline.

use anyhow::Result;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{info, warn};
use zs_common::journal::{BaselineSnapshot, DirtyStateJournal, JournalLoadResult};
use zs_common::ruleset::RulesetIndex;
use zs_common::{BASELINE_SNAPSHOT_PATH, DIRTY_LOCK_PATH};

pub fn run_guard(check: bool, capture: bool, force_baseline: bool) -> Result<()> {
    let lock_path = Path::new(DIRTY_LOCK_PATH);
    let baseline_path = Path::new(BASELINE_SNAPSHOT_PATH);

    if capture {
        return capture_baseline(baseline_path);
    }

    if !check {
        let _ = zs_core::privileges::enable_daemon_privileges();
    }

    if force_baseline {
        return restore_from_baseline(baseline_path, lock_path, check);
    }

    match DirtyStateJournal::load_safe(lock_path) {
        JournalLoadResult::Clean => {
            info!("ZeroStateCore Guard: No dirty_state.lock found — Windows state is clean.");
        }
        JournalLoadResult::Dirty(journal) => {
            warn!(
                target = %journal.target_exe,
                modified_procs = journal.modified_processes.len(),
                paused_services = journal.paused_services.len(),
                explorer_terminated = journal.explorer_terminated,
                "ZeroStateCore Guard: Unclean isolation state detected — executing full ACID rollback"
            );
            if check {
                info!("Check-only mode active; skipping restoration.");
                return Ok(());
            }
            let summary = zs_core::rollback::execute_rollback(&journal, lock_path)?;
            info!(
                procs = summary.processes_restored,
                services = summary.services_restarted,
                wifi = summary.wifi_interfaces_restored,
                hibernated = summary.hibernated_apps_restored,
                power = summary.power_plan_restored,
                "ZeroStateCore Guard: Clean recovery complete."
            );
        }
        JournalLoadResult::Corrupt(reason) => {
            warn!(
                %reason,
                "ZeroStateCore Guard: Corrupt dirty_state.lock detected — falling back to baseline snapshot"
            );
            if !check {
                restore_from_baseline(baseline_path, lock_path, false)?;
            }
        }
    }

    Ok(())
}

fn capture_baseline(baseline_path: &Path) -> Result<()> {
    let rules = RulesetIndex::load_embedded()?;
    let power_guid = zs_core::os_env::get_active_power_plan_guid();
    let running_services = zs_core::os_env::query_running_services(&rules.safe_to_pause_services);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let snapshot = BaselineSnapshot {
        schema_version: 1,
        captured_unix_secs: now,
        default_power_plan_guid: power_guid.clone(),
        default_running_services: running_services.clone(),
    };

    if let Some(parent) = baseline_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = baseline_path.with_extension("json.tmp");
    fs::write(&tmp, serde_json::to_vec_pretty(&snapshot)?)?;
    fs::rename(&tmp, baseline_path)?;

    info!(
        path = %baseline_path.display(),
        ?power_guid,
        running_services = running_services.len(),
        "Captured ZeroState install baseline snapshot"
    );
    Ok(())
}

fn restore_from_baseline(baseline_path: &Path, lock_path: &Path, check_only: bool) -> Result<()> {
    if !baseline_path.exists() {
        info!(
            path = %baseline_path.display(),
            "No baseline_snapshot.json found; ensuring Explorer running and clearing stale lockfile."
        );
        if !check_only {
            let _ = zs_core::os_env::ensure_explorer_running();
            DirtyStateJournal::clear(lock_path)?;
        }
        return Ok(());
    }

    let raw = fs::read_to_string(baseline_path)?;
    let baseline: BaselineSnapshot = serde_json::from_str(&raw)?;
    info!(
        default_power_guid = ?baseline.default_power_plan_guid,
        services = baseline.default_running_services.len(),
        "Loaded install-time baseline snapshot"
    );

    if !check_only {
        zs_core::rollback::execute_baseline_restore(&baseline, lock_path)?;
        info!("Baseline restoration completed cleanly.");
    }
    Ok(())
}
