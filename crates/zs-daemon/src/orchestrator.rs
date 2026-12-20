//! Transactional Orchestrator v2.0 (Anti-Cheat Hard-Safe + 7-Phase Deep Game Genome Analyzer).
//!
//! Coordinates:
//! - 7-Phase Deep Game Genome Analyzer (`game_analyzer.rs`)
//! - Zero-Handle 5-Stage Safety Engine (`safety_engine.rs`)
//! - ACID Write-Ahead Rollback Journal (`dirty_state.lock`)
//! - Hardware Topology & Transactional Laptop Shared-TDP Power Governor + Thermal Guard
//! - Surgical Per-Process Bloat Freeze/Throttle/Trim (NEVER `SeDebugPrivilege`, NEVER `MEMORY_EMPTY_WORKING_SETS`,
//!   NEVER `OpenProcess` on game/anti-cheat PIDs, NEVER WFP kernel firewall default-block!)
//! - Race-Free DXGI VRAM Reclamation, Wi-Fi Scan Suppression, Focus Assist, Passive Telemetry.

use crate::game_analyzer;
use crate::hardware;
use crate::safety_engine::{GameShieldContext, SafetyEngine};
use anyhow::Result;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tracing::{info, warn};
use zs_common::config_optimizer::{self, ConfigApplyResult, ConfigPresetInfo, ConfigPresetKind};
use zs_common::ipc::{
    CleanReport, DaemonState, DryRunReport, HardwareFormFactor, HardwareSummary, IsolationTier,
    LiveHardwareTelemetry, PowerGovernorMode, ProcessBucket, SessionReport, VramReclaimMode,
};
use zs_common::journal::{
    DirtyStateJournal, JournalLoadResult, PausedServiceRecord, PowerSettingBackup,
};
use zs_common::profiles::{
    FolderWatchRule, GameProfile, GameShieldManifest, ProfileStore, SafetyPosture,
};
use zs_common::ruleset::RulesetIndex;
use zs_common::{normalize_exe_name, normalize_windows_path, DIRTY_LOCK_PATH, PROFILES_PATH};

/// Running read-only OS-wide telemetry & thermal samples collected by the zero-handle session watchdog.
#[derive(Debug, Default)]
struct WatchdogSamples {
    hard_faults_sum: f64,
    hard_faults_count: u64,
    sys_cpu_sum: f64,
    sys_cpu_count: u64,
    peak_cpu_temp_c: Option<f32>,
    peak_gpu_temp_c: Option<f32>,
}

struct WatchdogStats {
    mid_session_standby_purges: AtomicU32,
    thermal_guard_triggered: AtomicBool,
    samples: Mutex<WatchdogSamples>,
    thermal_power_backups: Mutex<Vec<PowerSettingBackup>>,
}

impl WatchdogStats {
    fn new() -> Self {
        Self {
            mid_session_standby_purges: AtomicU32::new(0),
            thermal_guard_triggered: AtomicBool::new(false),
            samples: Mutex::new(WatchdogSamples::default()),
            thermal_power_backups: Mutex::new(Vec::new()),
        }
    }
}

struct ActiveWatchdog {
    cancel: Arc<AtomicBool>,
    stats: Arc<WatchdogStats>,
    join: Option<JoinHandle<()>>,
}

struct WatchdogFinalReport {
    mid_session_standby_purges: u32,
    thermal_guard_triggered: bool,
    hard_page_faults_per_sec_avg: f64,
    system_cpu_percent_during: f64,
    peak_cpu_temp_c: Option<f32>,
    peak_gpu_temp_c: Option<f32>,
    extra_power_backups: Vec<PowerSettingBackup>,
}

/// Thread-safe shared controller accessed by the ETW watcher, Named Pipe IPC server, and CLI.
pub struct Orchestrator {
    inner: Mutex<OrchestratorInner>,
    watchdog: Mutex<Option<ActiveWatchdog>>,
    telemetry_prev_sys_times: Mutex<Option<(u64, u64, u64)>>,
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
    active_hard_safe: bool,
    active_started_at: Option<Instant>,
    active_journal: Option<DirtyStateJournal>,
    active_ram_before_mb: u64,
    active_ram_after_arm_mb: u64,
    active_ram_freed_mb: u64,
    active_vram_reclaimed_mb: u64,
    active_vram_actions: Vec<String>,
    active_throttled_count: usize,
    active_cpu_before: f64,
    active_timer_res_ms: f64,

    // Services paused during on-demand desktop DeepCleanNow (restorable anytime)
    desktop_paused_services: Vec<PausedServiceRecord>,

    // Post-session telemetry report for UI Bottleneck Advisor
    last_session_report: Option<SessionReport>,
}

impl Orchestrator {
    pub fn new(profiles_path: Option<PathBuf>) -> Result<Arc<Self>> {
        // Minimal least-privilege token adjustments (NEVER SeDebugPrivilege!)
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
                active_hard_safe: false,
                active_started_at: None,
                active_journal: None,
                active_ram_before_mb: 0,
                active_ram_after_arm_mb: 0,
                active_ram_freed_mb: 0,
                active_vram_reclaimed_mb: 0,
                active_vram_actions: Vec::new(),
                active_throttled_count: 0,
                active_cpu_before: 0.0,
                active_timer_res_ms: 0.0,
                desktop_paused_services: Vec::new(),
                last_session_report: None,
            }),
            watchdog: Mutex::new(None),
            telemetry_prev_sys_times: Mutex::new(None),
        }))
    }

    /// Collect an on-demand live hardware telemetry snapshot (CPU %, RAM, GPU model, GPU %,
    /// GPU electricity in Watts / Power Limit, GPU Temp, Clocks, VRAM, Power State).
    /// Runs outside `OrchestratorInner` lock so UI telemetry never stalls during game analysis.
    /// ZERO background polling when idle or in-game!
    pub fn get_live_telemetry(&self) -> LiveHardwareTelemetry {
        let mut prev = self
            .telemetry_prev_sys_times
            .lock()
            .expect("telemetry prev_sys_times mutex");
        zs_core::telemetry::collect_live_telemetry_snapshot(&mut prev)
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
        // WFP default-block is permanently disabled in v2.0 (0 rules) for anti-cheat & network safety.
        let wfp = 0usize;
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
        self.inner
            .lock()
            .expect("orchestrator mutex")
            .hardware
            .clone()
    }

    pub fn get_profiles(&self) -> ProfileStore {
        self.inner
            .lock()
            .expect("orchestrator mutex")
            .profiles
            .clone()
    }

    pub fn get_ruleset(&self) -> RulesetIndex {
        self.inner
            .lock()
            .expect("orchestrator mutex")
            .ruleset
            .clone()
    }

    pub fn sync_profiles(&self, store: ProfileStore) -> Result<()> {
        let mut g = self.inner.lock().expect("orchestrator mutex");
        store.save_atomic(&g.profiles_path)?;
        g.profiles = store;
        Ok(())
    }

    /// Run the 7-Phase Deep Game Genome Analyzer on `exe_path` outside the orchestrator mutex,
    /// and optionally persist the resulting `GameShieldManifest` into `profiles.json`.
    pub fn analyze_game(
        &self,
        display_name: String,
        exe_path: String,
        save_to_profile: bool,
        tier: IsolationTier,
    ) -> Result<GameShieldManifest> {
        let manifest = game_analyzer::analyze_game_executable(&display_name, &exe_path);

        if save_to_profile {
            let mut g = self.inner.lock().expect("orchestrator mutex");
            let profile = g.profiles.add_manual_exe(display_name, exe_path, tier);
            for stub in &manifest.discovered_launcher_stubs {
                let norm = normalize_exe_name(stub);
                if !profile.launcher_stubs.contains(&norm) {
                    profile.launcher_stubs.push(norm);
                }
            }
            if manifest.safety_posture == SafetyPosture::AntiCheatHardSafe {
                // Disable global precision timer mutation for kernel anti-cheat games
                profile.precision_timer = false;
            }
            profile.shield = Some(manifest.clone());
            let path = g.profiles_path.clone();
            g.profiles.save_atomic(&path)?;
        }

        Ok(manifest)
    }

    /// Register a manual game `.exe`, automatically running the 7-Phase Deep Game Genome Analyzer
    /// so EVERY component, driver, service, and publisher of the game is immediately shielded!
    pub fn add_manual_exe(
        &self,
        display_name: String,
        exe_path: String,
        tier: IsolationTier,
        stubs: Vec<String>,
    ) -> Result<String> {
        // Run thorough 7-phase static & OS analysis outside lock so IPC stays responsive
        let manifest = game_analyzer::analyze_game_executable(&display_name, &exe_path);

        let mut g = self.inner.lock().expect("orchestrator mutex");
        let profile = g.profiles.add_manual_exe(display_name, exe_path, tier);
        for stub in stubs
            .into_iter()
            .chain(manifest.discovered_launcher_stubs.clone())
        {
            let norm = normalize_exe_name(&stub);
            if !norm.is_empty()
                && !norm.eq_ignore_ascii_case(&profile.exe_name)
                && !profile.launcher_stubs.contains(&norm)
            {
                profile.launcher_stubs.push(norm);
            }
        }
        if manifest.safety_posture == SafetyPosture::AntiCheatHardSafe {
            profile.precision_timer = false;
        }
        let posture_str = match manifest.safety_posture {
            SafetyPosture::AntiCheatHardSafe => "Anti-Cheat Hard-Safe",
            SafetyPosture::StandardSafe => "Standard Safe",
        };
        let msg = format!(
            "Analyzed & shielded '{}' ({}) [{} · {} EXEs · {} drivers · {} services · {} files scanned in {} ms]",
            profile.display_name,
            profile.exe_name,
            posture_str,
            manifest.executables_found,
            manifest.drivers_found,
            manifest.shielded_services.len(),
            manifest.files_scanned,
            manifest.analysis_duration_ms
        );
        profile.shield = Some(manifest);
        let path = g.profiles_path.clone();
        g.profiles.save_atomic(&path)?;
        Ok(msg)
    }

    pub fn add_watched_folder(
        &self,
        directory: String,
        default_tier: IsolationTier,
    ) -> Result<String> {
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
        let never_throttle = g.profiles.never_throttle_apps.clone();
        let shield_ctx = GameShieldContext::build(&g.profiles, target_hint, false);
        g.safety
            .run_dry_scan(target_hint, &keep_alive, &never_throttle, &shield_ctx, tier)
    }

    pub fn get_config_presets(&self) -> Vec<ConfigPresetInfo> {
        let g = self.inner.lock().expect("orchestrator mutex");
        config_optimizer::discover_config_presets(&g.backup_dir)
    }

    pub fn apply_config_preset(
        &self,
        game_id: &str,
        preset: ConfigPresetKind,
        override_path: Option<&std::path::Path>,
    ) -> Result<ConfigApplyResult> {
        let g = self.inner.lock().expect("orchestrator mutex");
        config_optimizer::apply_preset_with_cores(
            game_id,
            preset,
            override_path,
            &g.backup_dir,
            g.hardware.physical_core_count,
        )
    }

    pub fn revert_config_preset(
        &self,
        game_id: &str,
        override_path: Option<&std::path::Path>,
    ) -> Result<String> {
        let g = self.inner.lock().expect("orchestrator mutex");
        config_optimizer::revert_preset(game_id, override_path, &g.backup_dir)
    }

    pub fn get_last_session_report(&self) -> Option<SessionReport> {
        self.inner
            .lock()
            .expect("orchestrator mutex")
            .last_session_report
            .clone()
    }

    /// Execute full Anti-Cheat-Safe ACID Isolation (`IDLE -> ARMING -> ISOLATED`).
    ///
    /// HARD ANTI-CHEAT GUARANTEES:
    /// - Zero `OpenProcess` calls on the target game or anti-cheat PIDs (not even read-only!)
    /// - Zero `SeDebugPrivilege`
    /// - Zero `MEMORY_EMPTY_WORKING_SETS` (`cmd = 2`) and zero `SystemCombinePhysicalMemoryInformation` (`130`)
    /// - Zero WFP kernel firewall default-block rules
    /// - Under `AntiCheatHardSafe`: zero `NtSetSystemInformation`, zero `NtSetTimerResolution`,
    ///   zero `explorer.exe` exit, zero launcher throttling, zero mid-session process termination.
    pub fn arm_target(
        &self,
        target_pid: u32,
        target_exe_path: String,
        display_name: String,
        tier: IsolationTier,
        profile: Option<&GameProfile>,
    ) -> Result<String> {
        // Pure OS-wide passive CPU baseline — ZERO OpenProcess calls on target_pid!
        let sys_cpu_before = zs_core::telemetry::sample_system_cpu_percent(200);

        let mut g = self.inner.lock().expect("orchestrator mutex");
        if g.state != DaemonState::Idle {
            return Ok(format!(
                "Already in {:?} state (target: {:?})",
                g.state, g.active_target_name
            ));
        }

        g.state = DaemonState::Arming;
        let target_exe_name = normalize_exe_name(&target_exe_path);

        // Merge global + per-profile Keep-Alive list & Never-Throttle hardware tools
        let mut keep_alive = g.profiles.global_keep_alive_apps.clone();
        if let Some(p) = profile {
            keep_alive.extend(p.keep_alive_apps.iter().cloned());
        }
        let never_throttle = g.profiles.never_throttle_apps.clone();

        // Determine if target requires AntiCheatHardSafe (from GameShieldManifest, immutable anti-cheat list, or live kernel AC drivers)
        let profile_hard_safe = profile
            .and_then(|p| p.shield.as_ref())
            .is_some_and(|s| s.safety_posture == SafetyPosture::AntiCheatHardSafe)
            || g.ruleset.protected_anticheat.contains(&target_exe_name);

        let shield_ctx =
            GameShieldContext::build(&g.profiles, Some(&target_exe_name), profile_hard_safe);
        let extra_protected_services = g.profiles.collect_all_shielded_services();

        let power_mode = profile
            .map(|p| p.power_mode)
            .unwrap_or(PowerGovernorMode::Auto);
        let vram_mode = profile
            .map(|p| p.vram_mode)
            .unwrap_or(VramReclaimMode::SafePauseOnly);
        let suppress_wifi = profile.map(|p| p.suppress_wifi_scan).unwrap_or(true);
        let suppress_dwm = profile.map(|p| p.suppress_dwm_effects).unwrap_or(true);

        let mem_before = zs_core::mem_purge::query_memory_snapshot();
        let report = g.safety.run_dry_scan(
            Some(&target_exe_name),
            &keep_alive,
            &never_throttle,
            &shield_ctx,
            tier,
        )?;
        let hard_safe = report.anticheat_hard_safe_active;
        // Under AntiCheatHardSafe, never mutate global Windows kernel timer resolution
        let precision_timer = !hard_safe && profile.map(|p| p.precision_timer).unwrap_or(true);

        // Write pre-modification ACID lockfile BEFORE altering any OS state!
        let mut journal = DirtyStateJournal::new(&target_exe_name, target_pid);
        let _ = journal.write_atomic(&g.lock_path);

        // 1. Pause strictly non-essential background bloat services (NEVER security, HVCI/VBS, time, IPsec, or game-shielded services!)
        journal.paused_services = std::mem::take(&mut g.desktop_paused_services);
        if matches!(
            tier,
            IsolationTier::Aggressive | IsolationTier::TotalBlackout
        ) {
            let newly_paused = zs_core::os_env::pause_non_essential_services(
                &g.ruleset.safe_to_pause_services,
                &extra_protected_services,
            );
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

        // 2. Transactional Hardware-Aware Power Governor (backs up every AC index before write!)
        let power_res = zs_core::os_env::apply_power_governor(
            power_mode,
            g.hardware.form_factor,
            g.hardware.on_ac_power,
        );
        journal.original_power_plan_guid = power_res.original_plan_guid;
        journal.power_setting_backups = power_res.setting_backups;
        let effective_power_mode = power_res.effective_mode;

        // 3. Race-Free VRAM Reclamation Engine (only operates on Freeze-bucket VRAM apps!)
        let freeze_vram_entries: Vec<_> = report
            .entries
            .iter()
            .filter(|e| e.bucket == ProcessBucket::Freeze)
            .cloned()
            .collect();
        let vram_outcome = zs_core::vram_reclaim::reclaim_vram(&freeze_vram_entries, vram_mode);
        journal.hibernated_apps = vram_outcome.hibernated_records;

        // 4. WFP Kernel Firewall: PERMANENTLY DISABLED in v2.0 (zero outbound blocking / zero anti-cheat conflict).

        // 5. Wi-Fi Scan Suppression + DWM Animation Suppression + Focus Assist + (Non-AC only) Precision Timer
        if suppress_wifi {
            journal.wifi_scan_suppressed_interfaces =
                zs_core::wifi_control::suppress_wifi_background_scans();
        }
        if suppress_dwm {
            journal.dwm_state = zs_core::os_env::suppress_dwm_animations();
        }
        journal.focus_assist_state = zs_core::os_env::enable_focus_assist_isolation();

        let timer_outcome = if precision_timer {
            zs_core::os_env::set_precision_timer_verified(true)
        } else {
            let cur = zs_core::os_env::query_timer_resolution_100ns().map(|(_, _, c)| c);
            zs_core::os_env::TimerResolutionOutcome {
                requested: false,
                before_100ns: cur,
                after_100ns: cur,
            }
        };
        journal.timer_resolution_requested = timer_outcome.requested;
        let actual_timer_ms = timer_outcome.actual_ms();

        // 6. Surgical Process Control: ONLY touches verified non-game, non-anti-cheat background apps.
        //    - Target & Protected buckets (Games, ALL Game Genome binaries, Anti-Cheat, Launchers in Hard-Safe,
        //      Thermal/Fan Tools, Discord, AMO suite, ZeroState) are STRICTLY UNTOUCHED (zero handles!).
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
                    if zs_core::vram_reclaim::should_skip_freeze_for_hibernated(
                        entry,
                        &vram_outcome.hibernated_exes,
                        &vram_outcome.hibernated_pids,
                    ) {
                        continue;
                    }

                    let lower = normalize_exe_name(&entry.exe_name);
                    // In AntiCheatHardSafe, avoid abruptly terminating processes while the game is initializing;
                    // cleanly freeze + trim background bloat instead (100% reversible & quiet).
                    if !hard_safe
                        && matches!(
                            tier,
                            IsolationTier::Aggressive | IsolationTier::TotalBlackout
                        )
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

        // 7. Safe Memory Hygiene:
        //    - NEVER runs `MEMORY_EMPTY_WORKING_SETS` (cmd 2)!
        //    - Outside AntiCheatHardSafe only: runs gentle low-priority standby purge (cmd 5).
        if !hard_safe {
            let _ = zs_core::mem_purge::purge_low_priority_standby_only();
        }

        // 8. Tier 3 Shell Blackout: NEVER runs under AntiCheatHardSafe!
        if !hard_safe && tier == IsolationTier::TotalBlackout {
            journal.explorer_terminated = zs_core::os_env::stop_explorer_gracefully();
        }

        if let Err(err) = journal.write_atomic(&g.lock_path) {
            warn!(%err, "Failed to update dirty_state.lock");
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

        let form_factor = g.hardware.form_factor;
        let lock_path_clone = g.lock_path.clone();

        g.active_target_name = Some(display_name.clone());
        g.active_target_exe = Some(target_exe_path);
        g.active_target_pid = Some(target_pid);
        g.active_tier = Some(tier);
        g.active_hard_safe = hard_safe;
        g.active_started_at = Some(Instant::now());
        g.active_journal = Some(journal);
        g.active_ram_before_mb = mem_before.available_physical_mb;
        g.active_ram_after_arm_mb = mem_after.available_physical_mb;
        g.active_ram_freed_mb = ram_freed;
        g.active_vram_reclaimed_mb = vram_outcome.vram_reclaimed_mb;
        g.active_vram_actions = vram_outcome.actions;
        g.active_throttled_count = throttled_count;
        g.active_cpu_before = sys_cpu_before;
        g.active_timer_res_ms = actual_timer_ms;
        g.state = DaemonState::Isolated;

        drop(g);

        // 9. Spawn 100% Zero-Handle Passive Watchdog (zero OpenProcess on game PID, zero NtSetSystemInformation under Hard-Safe!)
        self.start_session_watchdog(
            form_factor,
            effective_power_mode,
            hard_safe,
            lock_path_clone,
        );

        let mode_label = if hard_safe {
            "Anti-Cheat Hard-Safe"
        } else {
            "Standard Safe"
        };
        let summary = format!(
            "ISOLATED [{mode_label}] for '{display_name}' ({tier:?}): removed {terminated_bloat_count} bloat, froze {frozen_count} apps, throttled {throttled_count}, freed +{ram_freed} MB RAM, +{} MB VRAM",
            vram_outcome.vram_reclaimed_mb
        );
        info!("{summary}");
        Ok(summary)
    }

    fn start_session_watchdog(
        &self,
        form_factor: HardwareFormFactor,
        effective_power_mode: PowerGovernorMode,
        hard_safe: bool,
        lock_path: PathBuf,
    ) {
        let cancel = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(WatchdogStats::new());

        let cancel_bg = Arc::clone(&cancel);
        let stats_bg = Arc::clone(&stats);

        let handle = std::thread::Builder::new()
            .name("zs-session-watchdog".to_string())
            .spawn(move || {
                // Zero-handle passive OS-wide sampler (NEVER opens target_pid!)
                let mut sampler = zs_core::telemetry::SessionPerfSampler::new();
                let mut last_purge: Option<Instant> = None;
                let mut hot_cpu_streak_secs: u32 = 0;
                let mut half_sec_ticks: u64 = 0;

                while !cancel_bg.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(500));
                    if cancel_bg.load(Ordering::Relaxed) {
                        break;
                    }
                    half_sec_ticks += 1;

                    // Every 5 seconds: strictly passive OS-wide perf & thermal sampling + Laptop Thermal Guard
                    if half_sec_ticks.is_multiple_of(10) {
                        let sample = sampler.sample();
                        if let Ok(mut s) = stats_bg.samples.lock() {
                            if let Some(hf) = sample.hard_page_faults_per_sec {
                                s.hard_faults_sum += hf;
                                s.hard_faults_count += 1;
                            }
                            if let Some(cpu) = sample.system_cpu_percent {
                                s.sys_cpu_sum += cpu;
                                s.sys_cpu_count += 1;
                            }
                            if let Some(ct) = sample.cpu_temp_c {
                                s.peak_cpu_temp_c =
                                    Some(s.peak_cpu_temp_c.map_or(ct, |p| p.max(ct)));
                            }
                            if let Some(gt) = sample.gpu_temp_c {
                                s.peak_gpu_temp_c =
                                    Some(s.peak_gpu_temp_c.map_or(gt, |p| p.max(gt)));
                            }
                        }

                        if form_factor == HardwareFormFactor::Laptop
                            && effective_power_mode == PowerGovernorMode::LaptopEsportsUnparked
                            && !stats_bg.thermal_guard_triggered.load(Ordering::Relaxed)
                        {
                            if sample.cpu_temp_c.is_some_and(|t| t > 92.0) {
                                hot_cpu_streak_secs += 5;
                                if hot_cpu_streak_secs >= 15 {
                                    let mut extra = Vec::new();
                                    if zs_core::os_env::step_down_laptop_thermal_governor(
                                        &mut extra,
                                    ) {
                                        stats_bg
                                            .thermal_guard_triggered
                                            .store(true, Ordering::SeqCst);
                                        if !extra.is_empty() {
                                            if let JournalLoadResult::Dirty(mut disk_journal) =
                                                DirtyStateJournal::load_safe(&lock_path)
                                            {
                                                merge_power_backups(
                                                    &mut disk_journal.power_setting_backups,
                                                    &extra,
                                                );
                                                let _ = disk_journal.write_atomic(&lock_path);
                                            }
                                            if let Ok(mut b) = stats_bg.thermal_power_backups.lock()
                                            {
                                                merge_power_backups(&mut b, &extra);
                                            }
                                        }
                                    }
                                }
                            } else {
                                hot_cpu_streak_secs = 0;
                            }
                        }
                    }

                    // Mid-session low-RAM standby relief: STRICTLY DISABLED under AntiCheatHardSafe!
                    if !hard_safe && half_sec_ticks.is_multiple_of(20) {
                        let mem = zs_core::mem_purge::query_memory_snapshot();
                        let cooldown_ok = last_purge
                            .map(|t| t.elapsed() >= Duration::from_secs(30))
                            .unwrap_or(true);
                        if mem.needs_mid_session_relief() && cooldown_ok {
                            if zs_core::mem_purge::purge_low_priority_standby_only() {
                                stats_bg
                                    .mid_session_standby_purges
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            last_purge = Some(Instant::now());
                        }
                    }
                }
            })
            .ok();

        let mut wg = self.watchdog.lock().expect("watchdog mutex");
        *wg = Some(ActiveWatchdog {
            cancel,
            stats,
            join: handle,
        });
    }

    fn stop_session_watchdog(&self) -> WatchdogFinalReport {
        let active = self.watchdog.lock().expect("watchdog mutex").take();
        let Some(mut wd) = active else {
            return WatchdogFinalReport {
                mid_session_standby_purges: 0,
                thermal_guard_triggered: false,
                hard_page_faults_per_sec_avg: 0.0,
                system_cpu_percent_during: 0.0,
                peak_cpu_temp_c: None,
                peak_gpu_temp_c: None,
                extra_power_backups: Vec::new(),
            };
        };

        wd.cancel.store(true, Ordering::SeqCst);
        if let Some(j) = wd.join.take() {
            let _ = j.join();
        }

        let samples = wd.stats.samples.lock().expect("samples mutex");
        let hard_faults_avg = if samples.hard_faults_count > 0 {
            samples.hard_faults_sum / (samples.hard_faults_count as f64)
        } else {
            0.0
        };
        let cpu_during = if samples.sys_cpu_count > 0 {
            samples.sys_cpu_sum / (samples.sys_cpu_count as f64)
        } else {
            0.0
        };
        let extra_power_backups = wd
            .stats
            .thermal_power_backups
            .lock()
            .expect("thermal backups mutex")
            .clone();

        WatchdogFinalReport {
            mid_session_standby_purges: wd.stats.mid_session_standby_purges.load(Ordering::Relaxed),
            thermal_guard_triggered: wd.stats.thermal_guard_triggered.load(Ordering::Relaxed),
            hard_page_faults_per_sec_avg: (hard_faults_avg * 100.0).round() / 100.0,
            system_cpu_percent_during: (cpu_during * 100.0).round() / 100.0,
            peak_cpu_temp_c: samples.peak_cpu_temp_c,
            peak_gpu_temp_c: samples.peak_gpu_temp_c,
            extra_power_backups,
        }
    }

    /// On-demand desktop & pre-game Deep Clean (`DeepCleanNow` v2.0):
    /// - Builds full `GameShieldContext` across ALL tracked games + live kernel anti-cheat detection!
    /// - NEVER touches any game binary, install root, anti-cheat, security/HVCI/time service, or
    ///   (when Hard-Safe active) any game launcher!
    /// - NEVER executes `MEMORY_EMPTY_WORKING_SETS` (`cmd = 2`) — trims ONLY verified `Freeze` desktop bloat!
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
        let extra_protected_services = g.profiles.collect_all_shielded_services();

        // 1. Cleanly stop strictly safe non-essential bloat services (NEVER security/HVCI/TPM/anti-cheat/game-shielded!)
        let mut services_stopped = 0usize;
        if stop_services {
            let newly_paused = zs_core::os_env::pause_non_essential_services(
                &g.ruleset.safe_to_pause_services,
                &extra_protected_services,
            );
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
            if g.state == DaemonState::Idle && !g.desktop_paused_services.is_empty() {
                let mut journal = DirtyStateJournal::new("desktop_clean", 0);
                journal.paused_services = g.desktop_paused_services.clone();
                let _ = journal.write_atomic(&g.lock_path);
            }
            if services_stopped > 0 {
                std::thread::sleep(Duration::from_millis(350));
            }
        }

        // 2. Run Zero-Handle 5-Stage Safety Engine scan honoring ALL tracked game GameShieldManifests!
        let keep_alive = g.profiles.global_keep_alive_apps.clone();
        let never_throttle = g.profiles.never_throttle_apps.clone();
        let shield_ctx = GameShieldContext::build(&g.profiles, None, false);
        let report = g.safety.run_dry_scan(
            None,
            &keep_alive,
            &never_throttle,
            &shield_ctx,
            IsolationTier::Aggressive,
        )?;
        let hard_safe = report.anticheat_hard_safe_active;

        let mut bloat_terminated = 0usize;
        let mut apps_trimmed = 0usize;

        for entry in &report.entries {
            match entry.bucket {
                ProcessBucket::Protected | ProcessBucket::Target => {}
                ProcessBucket::ThrottleOnly => {
                    // NEVER trim launchers/keep-alive apps when AntiCheatHardSafe is active!
                    if !hard_safe
                        && purge_ram
                        && !zs_core::proc_control::is_realtime_voice_app(&entry.exe_name)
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
                    if terminate_bloat
                        && g.ruleset.safe_to_terminate_stateless.contains(&lower)
                        && zs_core::proc_control::terminate_verified_bloat(
                            entry.pid,
                            entry.creation_time_100ns,
                        )
                    {
                        bloat_terminated += 1;
                        continue;
                    }
                    // Surgical per-process trim ONLY on verified non-game background bloat apps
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

        // 3. Safe low-priority standby hygiene ONLY (cmd 5 — NEVER cmd 2 MemoryEmptyWorkingSets!),
        //    and skipped altogether if any kernel anti-cheat driver/game is actively running!
        let mut notes = Vec::new();
        if purge_ram && !hard_safe {
            let _ = zs_core::mem_purge::purge_low_priority_standby_only();
        } else if hard_safe {
            notes.push(
                "Anti-Cheat Hard-Safe active: skipped standby syscall & kept all game/launcher/anti-cheat processes untouched."
                    .to_string(),
            );
        }

        std::thread::sleep(Duration::from_millis(250));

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
            anticheat_hard_safe_active: hard_safe,
            notes,
        };

        info!(
            before = clean.processes_before,
            after = clean.processes_after,
            services = clean.services_stopped,
            bloat = clean.bloat_terminated,
            trimmed = clean.apps_trimmed,
            ram_mb = clean.ram_reclaimed_mb,
            hard_safe,
            ms = clean.duration_ms,
            "ZeroState v2.0 DeepCleanNow completed cleanly"
        );

        Ok(clean)
    }

    /// Handle a background process waking up mid-session while `ISOLATED`.
    /// STRICTLY NO-OP under `AntiCheatHardSafe`, NEVER touches `msedgewebview2.exe`,
    /// NEVER touches anything inside any tracked game's `install_root`, and ALWAYS verifies `CreationTime`!
    pub fn on_mid_session_spawn(&self, pid: u32, image_name: &str) {
        let mut g = self.inner.lock().expect("orchestrator mutex");
        if g.state != DaemonState::Isolated || g.active_hard_safe {
            return;
        }
        let lower = normalize_exe_name(image_name);
        let norm_path = normalize_windows_path(image_name);

        if lower == "msedgewebview2.exe"
            || lower == "edgewebview2.exe"
            || g.ruleset.protected_os.contains(&lower)
            || g.ruleset.protected_hardware_tools.contains(&lower)
            || g.ruleset.protected_anticheat.contains(&lower)
            || g.ruleset.throttle_only_launchers.contains(&lower)
        {
            return;
        }
        // Never touch any binary inside any tracked game's install root or GameShieldManifest!
        if g.profiles.collect_all_shielded_exes().contains(&lower)
            || g.profiles
                .collect_all_shielded_roots()
                .iter()
                .any(|r| norm_path.starts_with(r))
        {
            return;
        }

        // Only act on verified, non-game curated background bloat after reading exact CreationTime!
        let Some(ctime) = query_pid_creation_time_readonly(pid) else {
            return;
        };

        if g.ruleset.safe_to_terminate_stateless.contains(&lower) {
            if zs_core::proc_control::terminate_verified_bloat(pid, ctime) {
                info!(pid, exe = %lower, "Terminated mid-session stateless bloat respawn cleanly");
            }
        } else if g.ruleset.safe_to_freeze_userspace.contains(&lower) {
            let qsets = g.hardware.quarantine_cpu_set_ids.clone();
            if let Some(rec) =
                zs_core::proc_control::apply_freeze_and_trim(pid, ctime, &lower, &qsets)
            {
                info!(pid, exe = %lower, "Froze mid-session background updater cleanly");
                let lock_path = g.lock_path.clone();
                if let Some(ref mut j) = g.active_journal {
                    j.modified_processes.push(rec);
                    let _ = j.write_atomic(&lock_path);
                }
            }
        }
    }

    /// Execute strict reverse-order ACID teardown (`ISOLATED -> RESTORING -> IDLE`)
    /// and restore any services paused by `DeepCleanNow`.
    pub fn restore_session(&self) -> Result<String> {
        let wd_report = self.stop_session_watchdog();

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

        let (frozen_count, paused_svc_count, wifi_suppressed, timer_active) =
            if let Some(mut journal) = g.active_journal.take() {
                merge_power_backups(
                    &mut journal.power_setting_backups,
                    &wd_report.extra_power_backups,
                );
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

        let (bottleneck_verdict, advice) = diagnose_session_bottleneck(
            g.hardware.form_factor,
            g.active_ram_before_mb,
            g.active_ram_freed_mb,
            g.active_vram_reclaimed_mb,
            wd_report.mid_session_standby_purges,
            wd_report.hard_page_faults_per_sec_avg,
            g.active_cpu_before,
            wd_report.system_cpu_percent_during,
            g.active_timer_res_ms,
            wd_report.thermal_guard_triggered,
            wd_report.peak_cpu_temp_c,
            wd_report.peak_gpu_temp_c,
            g.active_hard_safe,
        );

        let target_name = g
            .active_target_name
            .take()
            .unwrap_or_else(|| "Unknown Target".to_string());
        let target_exe = g.active_target_exe.take().unwrap_or_default();
        let tier = g.active_tier.take().unwrap_or(IsolationTier::Aggressive);
        let hard_safe_was_active = g.active_hard_safe;
        g.active_target_pid = None;
        g.active_hard_safe = false;

        g.last_session_report = Some(SessionReport {
            target_name: target_name.clone(),
            target_exe,
            tier,
            duration_secs,
            ram_available_before_mb: g.active_ram_before_mb,
            ram_available_after_arm_mb: g.active_ram_after_arm_mb,
            ram_reclaimed_mb: g.active_ram_freed_mb,
            vram_reclaimed_mb: g.active_vram_reclaimed_mb,
            mid_session_standby_purges: wd_report.mid_session_standby_purges,
            hard_page_faults_per_sec_avg: wd_report.hard_page_faults_per_sec_avg,
            background_cpu_percent_before: (g.active_cpu_before * 100.0).round() / 100.0,
            background_cpu_percent_during: wd_report.system_cpu_percent_during,
            actual_timer_resolution_ms: (g.active_timer_res_ms * 1000.0).round() / 1000.0,
            thermal_guard_triggered: wd_report.thermal_guard_triggered,
            peak_cpu_temp_c: wd_report.peak_cpu_temp_c,
            peak_gpu_temp_c: wd_report.peak_gpu_temp_c,
            bottleneck_verdict,
            frozen_process_count: frozen_count,
            throttled_process_count: g.active_throttled_count,
            paused_service_count: paused_svc_count,
            wfp_active: false,
            wifi_scan_suppressed: wifi_suppressed,
            precision_timer_active: timer_active,
            anticheat_hard_safe_active: hard_safe_was_active,
            vram_actions_taken: std::mem::take(&mut g.active_vram_actions),
            bottleneck_advice: advice,
        });

        g.active_ram_freed_mb = 0;
        g.active_vram_reclaimed_mb = 0;
        g.active_throttled_count = 0;
        g.active_cpu_before = 0.0;
        g.active_timer_res_ms = 0.0;
        g.state = DaemonState::Idle;

        let msg =
            format!("Restored Windows cleanly after '{target_name}' ({duration_secs}s session).");
        info!("{msg}");
        Ok(msg)
    }
}

fn query_pid_creation_time_readonly(pid: u32) -> Option<u64> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    if pid <= 4 {
        return None;
    }
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let ctime = zs_core::proc_control::query_creation_time_100ns(h);
    let _ = unsafe { CloseHandle(h) };
    ctime
}

fn merge_power_backups(dst: &mut Vec<PowerSettingBackup>, extra: &[PowerSettingBackup]) {
    for rec in extra {
        let exists = dst.iter().any(|b| {
            b.scheme_guid.eq_ignore_ascii_case(&rec.scheme_guid)
                && b.subgroup_guid.eq_ignore_ascii_case(&rec.subgroup_guid)
                && b.setting_guid.eq_ignore_ascii_case(&rec.setting_guid)
        });
        if !exists {
            dst.push(rec.clone());
        }
    }
}

/// Produce an honest, data-backed post-session Bottleneck Verdict & Advice list.
#[allow(clippy::too_many_arguments)]
pub fn diagnose_session_bottleneck(
    form_factor: HardwareFormFactor,
    ram_before_mb: u64,
    ram_reclaimed_mb: u64,
    vram_reclaimed_mb: u64,
    mid_session_standby_purges: u32,
    hard_page_faults_per_sec_avg: f64,
    cpu_before: f64,
    cpu_during: f64,
    actual_timer_ms: f64,
    thermal_guard_triggered: bool,
    peak_cpu_temp_c: Option<f32>,
    peak_gpu_temp_c: Option<f32>,
    hard_safe_active: bool,
) -> (String, Vec<String>) {
    let mut advice = Vec::new();

    let thermally_limited = thermal_guard_triggered
        || peak_cpu_temp_c.is_some_and(|t| t >= 92.0)
        || peak_gpu_temp_c.is_some_and(|t| t >= 86.0);
    let ram_bound = hard_page_faults_per_sec_avg >= 25.0
        || mid_session_standby_purges > 0
        || ram_before_mb < 3072;
    let gpu_bound = peak_gpu_temp_c.is_some_and(|t| t >= 78.0) && !thermally_limited;

    let verdict = if thermally_limited {
        "Thermal-Limited".to_string()
    } else if ram_bound {
        "RAM-Bound".to_string()
    } else if gpu_bound {
        "GPU-Bound".to_string()
    } else {
        "Balanced / Clean".to_string()
    };

    if hard_safe_active {
        advice.push(
            "Ran in Anti-Cheat Hard-Safe mode: 0 OpenProcess handles on game/anti-cheat, 0 WFP rules, 0 global memory stripping."
                .to_string(),
        );
    }

    if thermal_guard_triggered {
        advice.push(format!(
            "Thermal Guard stepped power down to LaptopGpuPriorityThermalBoost after sustained >92°C CPU load (peak CPU: {}).",
            peak_cpu_temp_c.map(|t| format!("{t:.0}°C")).unwrap_or_else(|| ">92°C".into())
        ));
    } else if thermally_limited {
        advice.push(format!(
            "Elevated thermals observed (CPU: {}, GPU: {}) — laptop shared TDP may throttle sustained clocks.",
            peak_cpu_temp_c.map(|t| format!("{t:.0}°C")).unwrap_or_else(|| "n/a".into()),
            peak_gpu_temp_c.map(|t| format!("{t:.0}°C")).unwrap_or_else(|| "n/a".into())
        ));
    }

    if ram_bound {
        advice.push(format!(
            "Memory pressure observed (pre-match free RAM: {ram_before_mb} MB, reclaimed +{ram_reclaimed_mb} MB, avg hard page faults: {hard_page_faults_per_sec_avg:.1}/s). Run 'Clean now' before launching and enable SvcHost Grouping in Optimizer."
        ));
    } else {
        advice.push(format!(
            "Memory & CPU clean: reclaimed +{ram_reclaimed_mb} MB RAM, +{vram_reclaimed_mb} MB DXGI VRAM (system CPU {cpu_before:.1}% pre-arm -> {cpu_during:.1}% match avg)."
        ));
    }

    if actual_timer_ms > 0.0 && !hard_safe_active {
        advice.push(format!(
            "Verified kernel timer resolution: {actual_timer_ms:.2} ms."
        ));
    }

    if form_factor == HardwareFormFactor::Laptop && !thermal_guard_triggered && !thermally_limited {
        advice.push(
            "Laptop shared-TDP thermal profile ran cleanly within safe thermal bounds.".to_string(),
        );
    }

    (verdict, advice)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bottleneck_advisor_reports_hard_safe_and_thermals_honestly() {
        let (v_clean, a_clean) = diagnose_session_bottleneck(
            HardwareFormFactor::Laptop,
            7500,
            2100,
            640,
            0,
            1.1,
            12.0,
            45.0,
            1.0,
            false,
            Some(74.0),
            Some(69.0),
            true,
        );
        assert_eq!(v_clean, "Balanced / Clean");
        assert!(a_clean.iter().any(|s| s.contains("Anti-Cheat Hard-Safe")));
    }
}
