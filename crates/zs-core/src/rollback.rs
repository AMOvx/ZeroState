//! Unified Idempotent Reverse-Order ACID Rollback Engine.
//!
//! Used identically by BOTH `ZeroStateDaemon.exe` (`RESTORING`) and `ZeroStateGuard.exe`
//! (Boot Recovery + SCM 3rd-Failure live crash recovery without reboot — Trap #6 Fix!).

use crate::{os_env, proc_control, vram_reclaim, wifi_control};
use anyhow::Result;
use std::path::Path;
use tracing::info;
use zs_common::journal::{BaselineSnapshot, DirtyStateJournal};

/// Metrics reported after running transactional rollback.
#[derive(Debug, Default)]
pub struct RollbackSummary {
    pub processes_restored: usize,
    pub services_restarted: usize,
    pub wifi_interfaces_restored: usize,
    pub hibernated_apps_restored: usize,
    pub power_settings_restored: usize,
    pub power_plan_restored: bool,
    pub explorer_verified: bool,
}

/// Execute strict reverse-order idempotent restoration from a `DirtyStateJournal`
/// and clear `dirty_state.lock` upon completion.
pub fn execute_rollback(journal: &DirtyStateJournal, lock_path: &Path) -> Result<RollbackSummary> {
    let mut summary = RollbackSummary::default();

    // 1. Relaunch explorer.exe if Tier 3 Shell Blackout cleanly exited it
    if journal.explorer_terminated {
        summary.explorer_verified = os_env::ensure_explorer_running();
    }

    // 2. Restore Focus Assist, DWM window animations & release 0.5 ms precision timer
    os_env::restore_focus_assist(&journal.focus_assist_state);
    os_env::restore_dwm_animations(&journal.dwm_state);
    if journal.timer_resolution_requested {
        let _ = os_env::set_precision_timer(false);
    }

    // 3. Restore Wi-Fi background SSID scanning
    summary.wifi_interfaces_restored =
        wifi_control::restore_wifi_background_scans(&journal.wifi_scan_suppressed_interfaces);

    // 4. Clear CPU Sets, Low I/O, EcoQoS, and resume all `(PID, CreationTime)` frozen processes
    for rec in &journal.modified_processes {
        if proc_control::restore_process(rec) {
            summary.processes_restored += 1;
        }
    }

    // 5. Resume paused wallpapers / relaunch session-hibernated browsers
    summary.hibernated_apps_restored =
        vram_reclaim::restore_hibernated_apps(&journal.hibernated_apps);

    // 6. Restore exact original AC Power Plan setting indices BEFORE switching active scheme
    //    so stock Windows Balanced / High Performance plans stay bit-for-bit unaltered!
    summary.power_settings_restored =
        os_env::restore_power_settings(&journal.power_setting_backups);
    if let Some(ref guid) = journal.original_power_plan_guid {
        summary.power_plan_restored = os_env::restore_power_plan(guid);
    }

    // 7. Restart only services that were running prior to isolation
    summary.services_restarted = os_env::restore_paused_services(&journal.paused_services);

    // 8. Clear dirty_state.lock atomically
    DirtyStateJournal::clear(lock_path)?;

    info!(
        procs = summary.processes_restored,
        services = summary.services_restarted,
        wifi = summary.wifi_interfaces_restored,
        hibernated = summary.hibernated_apps_restored,
        power_settings = summary.power_settings_restored,
        power = summary.power_plan_restored,
        "ACID rollback completed cleanly"
    );

    Ok(summary)
}

/// Restore Windows from `baseline_snapshot.json` (used on uninstall `--force-baseline`
/// or when `dirty_state.lock` was truncated/corrupted).
pub fn execute_baseline_restore(baseline: &BaselineSnapshot, lock_path: &Path) -> Result<()> {
    let _ = os_env::ensure_explorer_running();
    let _ = os_env::set_precision_timer(false);

    if let Some(ref guid) = baseline.default_power_plan_guid {
        let _ = os_env::restore_power_plan(guid);
    }

    let svc_records: Vec<_> = baseline
        .default_running_services
        .iter()
        .map(|s| zs_common::journal::PausedServiceRecord {
            service_name: s.clone(),
            was_running: true,
        })
        .collect();
    let _ = os_env::restore_paused_services(&svc_records);

    DirtyStateJournal::clear(lock_path)?;
    Ok(())
}
