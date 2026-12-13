//! Transactional Orchestrator tying together the 5-Stage Safety Engine, ACID Journal,
//! Hardware Topology, Power Governor, Process Control, Smart Standby RAM v2, VRAM Reclamation,
//! Dynamic WFP Firewall, Wi-Fi Suppression, DWM/Timer Hygiene, and Post-Session Reports.

use crate::hardware;
use crate::safety_engine::SafetyEngine;
use anyhow::Result;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tracing::{info, warn};
use zs_common::config_optimizer::{self, ConfigApplyResult, ConfigPresetInfo, ConfigPresetKind};
use zs_common::ipc::{
    CleanReport, DaemonState, DryRunReport, HardwareSummary, IsolationTier, PowerGovernorMode,
    ProcessBucket, SessionReport, VramReclaimMode,
};
use zs_common::journal::{DirtyStateJournal, JournalLoadResult, PausedServiceRecord};
use zs_common::profiles::{FolderWatchRule, GameProfile, ProfileStore};
use zs_common::ruleset::RulesetIndex;
use zs_common::{normalize_exe_name, DIRTY_LOCK_PATH, PROFILES_PATH};
use zs_core::wfp_firewall::DynamicWfpGuard;

/// Thread-safe shared controller accessed by the ETW watcher, Named Pipe IPC server, and CLI.
pub struct Orchestrator {
    inner: Mutex<OrchestratorInner>,
}

struct OrchestratorInner {
    state: DaemonState,
    hardware: HardwareSummary,
    ruleset: RulesetIndex,
    safety: SafetyEngine,
    profiles: ProfileStore,
    profiles_path: PathBuf,
    lock_path: PathBuf,
    backup_dir: PathBuf,

    // Active isolation state
    active_target_name: Option<String>,
    active_target_exe: Option<String>,
    active_target_pid: Option<u32>,
    active_tier: Option<IsolationTier>,
    active_started_at: Option<Instant>,
    active_journal: Option<DirtyStateJournal>,
    active_wfp: Option<DynamicWfpGuard>,
    active_ram_before_mb: u64,
    active_ram_after_arm_mb: u64,
    active_ram_freed_mb: u64,
    active_vram_actions: Vec<String>,
    active_throttled_count: usize,

    // Services paused during on-demand desktop DeepCleanNow (restorable anytime)
    desktop_paused_services: Vec<PausedServiceRecord>,

    // Post-session telemetry report for UI Bottleneck Advisor
    last_session_report: Option<SessionReport>,
}

impl Orchestrator {
    pub fn new(profiles_path: Option<PathBuf>) -> Result<Arc<Self>> {
        let _ = zs_core::privileges::enable_daemon_privileges();
        let hardware = hardware::detect_hardware_summary()?;
        let ruleset = RulesetIndex::load_embedded()?;
        let safety = SafetyEngine::new(ruleset.clone());
        let profiles_path = profiles_path.unwrap_or_else(|| PathBuf::from(PROFILES_PATH));
        let profiles = ProfileStore::load_or_default(&profiles_path).unwrap_or_default();
        let lock_path = PathBuf::from(DIRTY_LOCK_PATH);
        let backup_dir = config_optimizer::default_backup_dir();

        // Automatic startup crash recovery if a previous run died mid-isolation!
        match DirtyStateJournal::load_safe(&lock_path) {
            JournalLoadResult::Clean => {}
            JournalLoadResult::Dirty(journal) => {
                warn!(
                    target = %journal.target_exe,
                    "Startup detected dirty_state.lock — automatically executing ACID recovery"
                );
                let _ = zs_core::rollback::execute_rollback(&journal, &lock_path);
            }
            JournalLoadResult::Corrupt(err) => {
                warn!(%err, "Startup detected corrupt dirty_state.lock — ensuring explorer running & clearing lock");
                let _ = zs_core::os_env::ensure_explorer_running();
                let _ = DirtyStateJournal::clear(&lock_path);
            }
        }

        Ok(Arc::new(Self {
            inner: Mutex::new(OrchestratorInner {
                state: DaemonState::Idle,
                hardware,
                ruleset,
                safety,
                profiles,
                profiles_path,
                lock_path,
                backup_dir,
                active_target_name: None,
                active_target_exe: None,
                active_target_pid: None,
                active_tier: None,
                active_started_at: None,
                active_journal: None,
                active_wfp: None,
                active_ram_before_mb: 0,
                active_ram_after_arm_mb: 0,
                active_ram_freed_mb: 0,
                active_vram_actions: Vec::new(),
                active_throttled_count: 0,
                desktop_paused_services: Vec::new(),
                last_session_report: None,
            }),
        }))
    }

    pub fn get_status(
        &self,
    ) -> (
        DaemonState,
        Option<String>,
        Option<IsolationTier>,
        u64,
        usize,
        usize,
        usize,
        usize,
    ) {
        let g = self.inner.lock().expect("orchestrator mutex");
        let frozen = g
            .active_journal
            .as_ref()
            .map(|j| j.modified_processes.iter().filter(|p| p.suspended).count())
            .unwrap_or(0);
        let wfp = g.active_wfp.as_ref().map(|w| w.rule_count()).unwrap_or(0);
        let live_procs = zs_core::proc_control::count_live_processes();
        let paused_svcs = g
            .active_journal
            .as_ref()
            .map(|j| j.paused_services.len())
            .unwrap_or(0)
            + g.desktop_paused_services.len();
        (
            g.state,
            g.active_target_name.clone(),
            g.active_tier,
            g.active_ram_freed_mb,
            frozen,
            wfp,
            live_procs,
            paused_svcs,
        )
    }

    pub fn get_hardware_summary(&self) -> HardwareSummary {
        self.inner.lock().expect("orchestrator mutex").hardware.clone()
    }

    pub fn get_profiles(&self) -> ProfileStore {
        self.inner.lock().expect("orchestrator mutex").profiles.clone()
    }

    pub fn get_ruleset(&self) -> RulesetIndex {
        self.inner.lock().expect("orchestrator mutex").ruleset.clone()
    }

    pub fn sync_profiles(&self, store: ProfileStore) -> Result<()> {
        let mut g = self.inner.lock().expect("orchestrator mutex");
        store.save_atomic(&g.profiles_path)?;
        g.profiles = store;
        Ok(())
    }

    pub fn add_manual_exe(
        &self,
        display_name: String,
        exe_path: String,
        tier: IsolationTier,
        stubs: Vec<String>,
    ) -> Result<String> {
        let mut g = self.inner.lock().expect("orchestrator mutex");
        let profile = g.profiles.add_manual_exe(display_name, exe_path, tier);
        for stub in stubs {
            let norm = normalize_exe_name(&stub);
            if !profile.launcher_stubs.contains(&norm) {
                profile.launcher_stubs.push(norm);
            }
        }
        let msg = format!(
            "Registered '{}' ({}) at tier {:?}",
            profile.display_name, profile.exe_name, profile.tier
        );
        let path = g.profiles_path.clone();
        g.profiles.save_atomic(&path)?;
        Ok(msg)
    }

    pub fn add_watched_folder(&self, directory: String, default_tier: IsolationTier) -> Result<String> {
        let mut g = self.inner.lock().expect("orchestrator mutex");
        if !g
            .profiles
            .watched_folders
            .iter()
            .any(|f| f.directory.eq_ignore_ascii_case(&directory))
        {
            g.profiles.watched_folders.push(FolderWatchRule {
                directory: directory.clone(),
                default_tier,
                power_mode: PowerGovernorMode::Auto,
                vram_mode: VramReclaimMode::SafePauseOnly,
                enabled: true,
            });
        }
        let path = g.profiles_path.clone();
        g.profiles.save_atomic(&path)?;
        Ok(format!(
            "Added Game Library Folder watch: {directory} ({default_tier:?})"
        ))
    }

    pub fn run_dry_scan(
        &self,
        target_hint: Option<&str>,
        tier: IsolationTier,
    ) -> Result<DryRunReport> {
        let mut g = self.inner.lock().expect("orchestrator mutex");
        let keep_alive = g.profiles.global_keep_alive_apps.clone();
        g.safety.run_dry_scan(target_hint, &keep_alive, tier)
    }

    pub fn get_config_presets(&self) -> Vec<ConfigPresetInfo> {
        let g = self.inner.lock().expect("orchestrator mutex");
        config_optimizer::discover_config_presets(&g.backup_dir)
    }

    pub fn apply_config_preset(
        &self,
        game_id: &str,
        preset: ConfigPresetKind,
    ) -> Result<ConfigApplyResult> {
        let g = self.inner.lock().expect("orchestrator mutex");
        config_optimizer::apply_preset(game_id, preset, None, &g.backup_dir)
    }

    pub fn revert_config_preset(&self, game_id: &str) -> Result<String> {
        let g = self.inner.lock().expect("orchestrator mutex");
        config_optimizer::revert_preset(game_id, None, &g.backup_dir)
    }

    pub fn get_last_session_report(&self) -> Option<SessionReport> {
        self.inner
            .lock()
            .expect("orchestrator mutex")
            .last_session_report
            .clone()
    }

    /// Execute full ACID Isolation (`IDLE -> ARMING -> ISOLATED`).
    pub fn arm_target(
        &self,
        target_pid: u32,
        target_exe_path: String,
        display_name: String,
        tier: IsolationTier,
        profile: Option<&GameProfile>,
    ) -> Result<String> {
        let mut g = self.inner.lock().expect("orchestrator mutex");
        if g.state != DaemonState::Idle {
            return Ok(format!(
                "Already in {:?} state (target: {:?})",
                g.state, g.active_target_name
            ));
        }

        g.state = DaemonState::Arming;
        let target_exe_name = normalize_exe_name(&target_exe_path);

        // Merge global + per-profile Keep-Alive list
        let mut keep_alive = g.profiles.global_keep_alive_apps.clone();
        if let Some(p) = profile {
            keep_alive.extend(p.keep_alive_apps.iter().cloned());
        }

        let power_mode = profile
            .map(|p| p.power_mode)
            .unwrap_or(PowerGovernorMode::Auto);
        let vram_mode = profile
            .map(|p| p.vram_mode)
            .unwrap_or(VramReclaimMode::SafePauseOnly);
        let suppress_wifi = profile.map(|p| p.suppress_wifi_scan).unwrap_or(true);
        let suppress_dwm = profile.map(|p| p.suppress_dwm_effects).unwrap_or(true);
        let precision_timer = profile.map(|p| p.precision_timer).unwrap_or(true);

        let mem_before = zs_core::mem_purge::query_memory_snapshot();
        let report = g
            .safety
            .run_dry_scan(Some(&target_exe_name), &keep_alive, tier)?;

        // Write pre-modification ACID lockfile BEFORE altering any OS state!
        let mut journal = DirtyStateJournal::new(&target_exe_name, target_pid);
        let _ = journal.write_atomic(&g.lock_path);

        // 1. Pause non-essential background services (merge any previously paused via DeepCleanNow)
        journal.paused_services = std::mem::take(&mut g.desktop_paused_services);
        if matches!(tier, IsolationTier::Aggressive | IsolationTier::TotalBlackout) {
            let newly_paused =
                zs_core::os_env::pause_non_essential_services(&g.ruleset.safe_to_pause_services);
            for rec in newly_paused {
                if !journal
                    .paused_services
                    .iter()
                    .any(|p| p.service_name.eq_ignore_ascii_case(&rec.service_name))
                {
                    journal.paused_services.push(rec);
                }
            }
        }

        // 2. Hardware-Aware Power Governor (Laptop Shared-TDP vs. Desktop Unparked)
        journal.original_power_plan_guid = zs_core::os_env::apply_power_governor(
            power_mode,
            g.hardware.form_factor,
            g.hardware.on_ac_power,
        );

        // 3. VRAM Reclamation Engine (Wallpaper pause + optional Session-Safe Browser Hibernate)
        let (hibernated_apps, vram_actions) =
            zs_core::vram_reclaim::reclaim_vram(&report.entries, vram_mode);
        journal.hibernated_apps = hibernated_apps;

        // 4. Dynamic WFP Kernel Network Exclusivity (Tier 2/3 — auto-cleans on crash!)
        let mut active_wfp = None;
        if matches!(tier, IsolationTier::Aggressive | IsolationTier::TotalBlackout) {
            let mut permitted_paths = HashSet::new();
            if Path::new(&target_exe_path).exists() {
                permitted_paths.insert(target_exe_path.clone());
            }
            for e in &report.entries {
                if matches!(
                    e.bucket,
                    ProcessBucket::Target | ProcessBucket::Protected | ProcessBucket::ThrottleOnly
                ) {
                    if let Some(ref p) = e.full_path {
                        permitted_paths.insert(p.clone());
                    }
                }
            }
            let perm_vec: Vec<String> = permitted_paths.into_iter().collect();
            active_wfp = DynamicWfpGuard::activate(&perm_vec);
        }

        // 5. Wi-Fi Background Scan Suppression + DWM Animation Suppression + 0.5 ms Precision Timer
        if suppress_wifi {
            journal.wifi_scan_suppressed_interfaces =
                zs_core::wifi_control::suppress_wifi_background_scans();
        }
        if suppress_dwm {
            journal.dwm_state = zs_core::os_env::suppress_dwm_animations();
        }
        if precision_timer {
            journal.timer_resolution_requested = zs_core::os_env::set_precision_timer(true);
        }

        // 6. Process Control: Terminate stateless bloat helpers (Tier 2/3), Throttle (`ThrottleOnly`),
        //    and Freeze+Trim (`Freeze`) remaining background userspace apps.
        //    Target & Protected buckets (Games, Discord, Headroom, FrameForge, AirLock, VelvetRope, ZeroState) are STRICTLY UNTOUCHED.
        let quarantine_sets = g.hardware.quarantine_cpu_set_ids.clone();
        let mut throttled_count = 0usize;
        let mut terminated_bloat_count = 0usize;
        for entry in &report.entries {
            match entry.bucket {
                ProcessBucket::Protected | ProcessBucket::Target => {}
                ProcessBucket::ThrottleOnly => {
                    if let Some(rec) = zs_core::proc_control::apply_throttle(
                        entry.pid,
                        entry.creation_time_100ns,
                        &entry.exe_name,
                        &quarantine_sets,
                    ) {
                        throttled_count += 1;
                        journal.modified_processes.push(rec);
                    }
                }
                ProcessBucket::Freeze => {
                    let lower = normalize_exe_name(&entry.exe_name);
                    if matches!(tier, IsolationTier::Aggressive | IsolationTier::TotalBlackout)
                        && g.ruleset.safe_to_terminate_stateless.contains(&lower)
                        && zs_core::proc_control::terminate_verified_bloat(
                            entry.pid,
                            entry.creation_time_100ns,
                        )
                    {
                        terminated_bloat_count += 1;
                        continue;
                    }
                    if let Some(rec) = zs_core::proc_control::apply_freeze_and_trim(
                        entry.pid,
                        entry.creation_time_100ns,
                        &entry.exe_name,
                        &quarantine_sets,
                    ) {
                        journal.modified_processes.push(rec);
                    }
                }
            }
        }

        // 7. Full 3-stage Kernel Memory Reclaim (EmptyWorkingSets + FlushModified + PurgeStandby)
        let _ = zs_core::mem_purge::purge_all_safe_memory();

        // 8. Tier 3 Deadlock-Free Shell Blackout (cleanly exit explorer.exe, never suspend)
        if tier == IsolationTier::TotalBlackout {
            journal.explorer_terminated = zs_core::os_env::stop_explorer_gracefully();
        }

        // Persist complete ACID rollback manifest to disk (`fsync` + atomic rename)
        if let Err(err) = journal.write_atomic(&g.lock_path) {
            warn!(%err, "Failed to update dirty_state.lock (may require Administrator/ProgramData write rights)");
        }

        let mem_after = zs_core::mem_purge::query_memory_snapshot();
        let ram_freed = mem_after
            .available_physical_mb
            .saturating_sub(mem_before.available_physical_mb);

        let frozen_count = journal
            .modified_processes
            .iter()
            .filter(|p| p.suspended)
            .count();

        g.active_target_name = Some(display_name.clone());
        g.active_target_exe = Some(target_exe_path);
        g.active_target_pid = Some(target_pid);
        g.active_tier = Some(tier);
        g.active_started_at = Some(Instant::now());
        g.active_journal = Some(journal);
        g.active_wfp = active_wfp;
        g.active_ram_before_mb = mem_before.available_physical_mb;
        g.active_ram_after_arm_mb = mem_after.available_physical_mb;
        g.active_ram_freed_mb = ram_freed;
        g.active_vram_actions = vram_actions;
        g.active_throttled_count = throttled_count;
        g.state = DaemonState::Isolated;

        let summary = format!(
            "ISOLATED for '{display_name}' ({tier:?}): removed {terminated_bloat_count} bloat helpers, froze {frozen_count} apps, throttled {throttled_count}, freed +{ram_freed} MB RAM"
        );
        info!("{summary}");
        Ok(summary)
    }

    /// On-demand desktop & pre-game Deep Clean (`DeepCleanNow`):
    /// - Stops curated non-essential Windows/vendor/DB services cleanly (recorded for 1-click Restore).
    /// - Terminates verified stateless bloat helpers (WebView2, Widgets, Razer bloat, Intel telemetry, NVIDIA Overlay).
    /// - Trims working sets of remaining background apps without closing user apps or touching Games, Discord, Headroom, FrameForge, AirLock, VelvetRope, Steam, or ZeroState.
    /// - Runs 3-stage kernel memory reclaim (`EmptyWorkingSets` + `FlushModified` + `PurgeStandby`).
    pub fn deep_clean_now(
        &self,
        stop_services: bool,
        terminate_bloat: bool,
        purge_ram: bool,
    ) -> Result<CleanReport> {
        let start = Instant::now();
        let mut g = self.inner.lock().expect("orchestrator mutex");

        let processes_before = zs_core::proc_control::count_live_processes();
        let mem_before = zs_core::mem_purge::query_memory_snapshot();

        // 1. Cleanly stop non-essential running Windows, vendor, RGB, telemetry, and idle DB services
        let mut services_stopped = 0usize;
        if stop_services {
            let newly_paused =
                zs_core::os_env::pause_non_essential_services(&g.ruleset.safe_to_pause_services);
            services_stopped = newly_paused.len();
            for rec in newly_paused {
                if !g
                    .desktop_paused_services
                    .iter()
                    .any(|p| p.service_name.eq_ignore_ascii_case(&rec.service_name))
                {
                    g.desktop_paused_services.push(rec);
                }
            }
            // Write paused services into dirty_state.lock if idle so Boot Guard can restore on unexpected shutdown
            if g.state == DaemonState::Idle && !g.desktop_paused_services.is_empty() {
                let mut journal = DirtyStateJournal::new("desktop_clean", 0);
                journal.paused_services = g.desktop_paused_services.clone();
                let _ = journal.write_atomic(&g.lock_path);
            }
            if services_stopped > 0 {
                // Brief grace period so stopped services and child conhost.exe instances exit cleanly
                std::thread::sleep(std::time::Duration::from_millis(350));
            }
        }

        // 2. Run 5-Stage Safety Engine scan and strip ONLY curated stateless bloat helpers + trim remaining background apps
        let keep_alive = g.profiles.global_keep_alive_apps.clone();
        let report = g
            .safety
            .run_dry_scan(None, &keep_alive, IsolationTier::Aggressive)?;

        let mut bloat_terminated = 0usize;
        let mut apps_trimmed = 0usize;

        for entry in &report.entries {
            match entry.bucket {
                ProcessBucket::Protected | ProcessBucket::Target => {}
                ProcessBucket::ThrottleOnly => {
                    if purge_ram
                        && zs_core::proc_control::trim_working_set_verified(
                            entry.pid,
                            entry.creation_time_100ns,
                        )
                    {
                        apps_trimmed += 1;
                    }
                }
                ProcessBucket::Freeze => {
                    let lower = normalize_exe_name(&entry.exe_name);
                    if terminate_bloat && g.ruleset.safe_to_terminate_stateless.contains(&lower) {
                        if zs_core::proc_control::terminate_verified_bloat(
                            entry.pid,
                            entry.creation_time_100ns,
                        ) {
                            bloat_terminated += 1;
                            continue;
                        }
                    }
                    // For general user apps open on desktop: never kill or throttle priority — only trim unused working-set RAM
                    if purge_ram
                        && zs_core::proc_control::trim_working_set_verified(
                            entry.pid,
                            entry.creation_time_100ns,
                        )
                    {
                        apps_trimmed += 1;
                    }
                }
            }
        }

        // 3. Full 3-stage kernel memory reclaim (EmptyWorkingSets -> FlushModified -> PurgeStandby)
        if purge_ram {
            let _ = zs_core::mem_purge::purge_all_safe_memory();
        }

        // Brief settle so OS finishes reaping terminated bloat processes for an honest count
        std::thread::sleep(std::time::Duration::from_millis(250));

        let processes_after = zs_core::proc_control::count_live_processes();
        let mem_after = zs_core::mem_purge::query_memory_snapshot();
        let ram_reclaimed_mb = mem_after
            .available_physical_mb
            .saturating_sub(mem_before.available_physical_mb);

        let clean = CleanReport {
            processes_before,
            processes_after,
            services_stopped,
            bloat_terminated,
            apps_trimmed,
            ram_reclaimed_mb,
            ram_available_after_mb: mem_after.available_physical_mb,
            ram_total_mb: mem_after.total_physical_mb,
            duration_ms: start.elapsed().as_millis() as u64,
        };

        info!(
            before = clean.processes_before,
            after = clean.processes_after,
            services = clean.services_stopped,
            bloat = clean.bloat_terminated,
            ram_mb = clean.ram_reclaimed_mb,
            ms = clean.duration_ms,
            "ZeroState DeepCleanNow completed cleanly"
        );

        Ok(clean)
    }

    /// Handle a background process waking up mid-session while `ISOLATED` (e.g., Windows/Adobe Updater).
    pub fn on_mid_session_spawn(&self, pid: u32, image_name: &str) {
        let mut g = self.inner.lock().expect("orchestrator mutex");
        if g.state != DaemonState::Isolated {
            return;
        }
        let lower = normalize_exe_name(image_name);
        if lower != "msedgewebview2.exe" && g.ruleset.safe_to_terminate_stateless.contains(&lower) {
            if zs_core::proc_control::terminate_verified_bloat(pid, 0) {
                info!(pid, exe = %lower, "Terminated mid-session stateless bloat respawn cleanly");
            }
        } else if g.ruleset.safe_to_freeze_userspace.contains(&lower) {
            let qsets = g.hardware.quarantine_cpu_set_ids.clone();
            if let Some(rec) = zs_core::proc_control::apply_freeze_and_trim(pid, 0, &lower, &qsets) {
                info!(pid, exe = %lower, "Froze mid-session background updater cleanly");
                let lock_path = g.lock_path.clone();
                if let Some(ref mut j) = g.active_journal {
                    j.modified_processes.push(rec);
                    let _ = j.write_atomic(&lock_path);
                }
            }
        }
        // Check <5% Free RAM emergency threshold with Low-Priority Standby Purge (keeps hot game textures!)
        let _ = zs_core::mem_purge::purge_low_priority_standby_if_needed();
    }

    /// Execute strict reverse-order ACID teardown (`ISOLATED -> RESTORING -> IDLE`)
    /// and restore any services paused by `DeepCleanNow`.
    pub fn restore_session(&self) -> Result<String> {
        let mut g = self.inner.lock().expect("orchestrator mutex");
        if g.state == DaemonState::Idle && g.active_journal.is_none() {
            let mut restored_desktop_svcs = 0usize;
            if !g.desktop_paused_services.is_empty() {
                let svcs = std::mem::take(&mut g.desktop_paused_services);
                restored_desktop_svcs = zs_core::os_env::restore_paused_services(&svcs);
                let _ = DirtyStateJournal::clear(&g.lock_path);
            }
            if let JournalLoadResult::Dirty(stale) = DirtyStateJournal::load_safe(&g.lock_path) {
                let summary = zs_core::rollback::execute_rollback(&stale, &g.lock_path)?;
                return Ok(format!(
                    "Restored Windows cleanly ({} services restarted).",
                    summary.services_restarted + restored_desktop_svcs
                ));
            }
            if restored_desktop_svcs > 0 {
                return Ok(format!(
                    "Restored {restored_desktop_svcs} paused background services cleanly."
                ));
            }
            return Ok("ZeroState is already IDLE and clean.".to_string());
        }

        g.state = DaemonState::Restoring;

        // Drop Dynamic WFP session first — atomically vaporizes all firewall filters in microseconds!
        let wfp_was_active = g.active_wfp.take().is_some();

        let (frozen_count, paused_svc_count, wifi_suppressed, timer_active) =
            if let Some(journal) = g.active_journal.take() {
                let f = journal
                    .modified_processes
                    .iter()
                    .filter(|p| p.suspended)
                    .count();
                let s = journal.paused_services.len();
                let w = !journal.wifi_scan_suppressed_interfaces.is_empty();
                let t = journal.timer_resolution_requested;
                let _ = zs_core::rollback::execute_rollback(&journal, &g.lock_path);
                (f, s, w, t)
            } else {
                let _ = DirtyStateJournal::clear(&g.lock_path);
                (0, 0, false, false)
            };

        let duration_secs = g
            .active_started_at
            .take()
            .map(|t| t.elapsed().as_secs())
            .unwrap_or(0);

        // Build Post-Session Bottleneck Advisor Report (Update #10)
        let mut advice = Vec::new();
        if g.active_ram_before_mb < 4096 {
            advice.push(format!(
                "Low pre-launch RAM detected ({} MB free) — ZeroState reclaimed +{} MB. Consider closing heavy browser tabs or enabling Session-Safe VRAM Hibernate.",
                g.active_ram_before_mb, g.active_ram_freed_mb
            ));
        }
        if g.hardware.form_factor == zs_common::ipc::HardwareFormFactor::Laptop {
            advice.push(
                "Laptop Shared-TDP profile active: if GPU stays below 95% or CPU exceeds 90°C, keep LaptopGpuPriorityThermalBoost enabled to route extra wattage to the GPU."
                    .to_string(),
            );
        }
        if g.active_vram_actions.is_empty() {
            advice.push(
                "Tip: For 4–6 GB VRAM GPUs in RDR2/AAA games, apply the RDR2 Optimized Quality or Low-End Max FPS XML preset in the Config Optimizer tab for +25–45% FPS."
                    .to_string(),
            );
        }

        let target_name = g
            .active_target_name
            .take()
            .unwrap_or_else(|| "Unknown Target".to_string());
        let target_exe = g.active_target_exe.take().unwrap_or_default();
        let tier = g.active_tier.take().unwrap_or(IsolationTier::Aggressive);
        g.active_target_pid = None;

        g.last_session_report = Some(SessionReport {
            target_name: target_name.clone(),
            target_exe,
            tier,
            duration_secs,
            ram_available_before_mb: g.active_ram_before_mb,
            ram_available_after_arm_mb: g.active_ram_after_arm_mb,
            ram_reclaimed_mb: g.active_ram_freed_mb,
            frozen_process_count: frozen_count,
            throttled_process_count: g.active_throttled_count,
            paused_service_count: paused_svc_count,
            wfp_active: wfp_was_active,
            wifi_scan_suppressed: wifi_suppressed,
            precision_timer_active: timer_active,
            vram_actions_taken: std::mem::take(&mut g.active_vram_actions),
            bottleneck_advice: advice,
        });

        g.active_ram_freed_mb = 0;
        g.active_throttled_count = 0;
        g.state = DaemonState::Idle;

        let msg = format!(
            "Restored Windows cleanly after '{target_name}' ({duration_secs}s session)."
        );
        info!("{msg}");
        Ok(msg)
    }
}
