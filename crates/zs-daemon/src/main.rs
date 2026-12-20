//! `ZeroStateCore.exe` v2.0 — Unified Native Rust Engine for ZeroState.
//!
//! Consolidates the Windows Service Daemon (`--service`), 7-Phase Deep Game Genome Analyzer (`analyze`),
//! Boot/Crash ACID Guard (`guard`), Zero-Overhead Win32 Tray & Global Hotkey Shield (`tray`),
//! Interactive Server (`serve`), and Diagnostics CLI into ONE lean native Windows executable.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod etw_monitor;
mod game_analyzer;
mod guard;
mod hardware;
mod ipc_server;
mod orchestrator;
mod safety_engine;
mod service_host;
mod state_machine;
mod tray;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use tracing_subscriber::EnvFilter;
use windows::Win32::System::Console::{
    AttachConsole, GetStdHandle, ATTACH_PARENT_PROCESS, STD_OUTPUT_HANDLE,
};
use zs_common::config_optimizer::ConfigPresetKind;
use zs_common::ipc::{IsolationTier, ProcessBucket};
use zs_common::PROFILES_PATH;

#[derive(Parser, Debug)]
#[command(
    name = "ZeroStateCore",
    version,
    about = "ZeroState v2.0 Unified Native Anti-Cheat-Safe Isolation Service, Deep Game Analyzer, Guard & CLI"
)]
struct Cli {
    /// Run as a native Windows Service under SCM (`NT AUTHORITY\SYSTEM`).
    #[arg(long)]
    service: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CliTier {
    Balanced,
    Aggressive,
    TotalBlackout,
}

impl From<CliTier> for IsolationTier {
    fn from(value: CliTier) -> Self {
        match value {
            CliTier::Balanced => IsolationTier::Balanced,
            CliTier::Aggressive => IsolationTier::Aggressive,
            CliTier::TotalBlackout => IsolationTier::TotalBlackout,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CliPreset {
    OptimizedQuality,
    LowEndMaxFps,
}

impl From<CliPreset> for ConfigPresetKind {
    fn from(value: CliPreset) -> Self {
        match value {
            CliPreset::OptimizedQuality => ConfigPresetKind::OptimizedQuality,
            CliPreset::LowEndMaxFps => ConfigPresetKind::LowEndMaxFps,
        }
    }
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run the zero-overhead Win32 System Tray & Global Hotkey Shield (<2 MB RAM, 0.0% idle CPU).
    Tray,
    /// Boot-time & SCM 3rd-failure ACID Crash Recovery Guard.
    Guard {
        /// Inspect lockfile status without modifying anything.
        #[arg(long)]
        check: bool,
        /// Capture current Power Plan and running services to `baseline_snapshot.json` (used during install).
        #[arg(long)]
        capture_baseline: bool,
        /// Restore from `baseline_snapshot.json` (used during uninstall or corrupt lockfile recovery).
        #[arg(long)]
        force_baseline: bool,
    },
    /// Run the interactive foreground daemon (Named Pipe IPC server + ETW game detector).
    Serve {
        #[arg(long)]
        profiles_path: Option<PathBuf>,
    },
    /// Detect Laptop vs. Desktop form factor, CPU topology (P/E, X3D CCD, SMT), and Quarantine CPU Sets.
    Topology {
        #[arg(long)]
        json: bool,
    },
    /// Read one on-demand live hardware telemetry snapshot (CPU %, RAM, GPU model/usage/Watts/temp/clocks, VRAM).
    Telemetry {
        #[arg(long)]
        json: bool,
    },
    /// Run the 14-point read-only PC Gaming Diagnostics & Shader Cache inventory.
    Diagnostics {
        #[arg(long)]
        json: bool,
    },
    /// Scan Windows Event Logs natively for gaming crashes, GPU TDR resets, BSODs, WHEA & OOM errors.
    Errors {
        #[arg(long, default_value_t = 14)]
        days: u32,
        #[arg(long)]
        json: bool,
    },
    /// Run a read-only real-time OS timer & scheduling wake-up jitter probe (zero drivers, zero game handles).
    Latency {
        #[arg(long, default_value_t = 5)]
        secs: u32,
        #[arg(long)]
        json: bool,
    },
    /// Safely clean NVIDIA DXCache/GLCache, DirectX Shader Cache, AMD DxCache, and stale Temp files.
    CleanCaches {
        #[arg(long)]
        json: bool,
    },
    /// Send a clean True Zero-Resource Shutdown command to the running `ZeroStateCore` service.
    StopService,
    /// Run a 100% read-only Zero-Handle 5-stage Safety Engine audit across all running processes.
    DryRun {
        #[arg(long)]
        target: Option<String>,
        #[arg(long, value_enum, default_value_t = CliTier::Aggressive)]
        tier: CliTier,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        verbose: bool,
    },
    /// Run the 7-Phase Deep Game Genome Analyzer (read-only) on a game executable.
    Analyze {
        #[arg(long)]
        exe: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        save: bool,
        #[arg(long, value_enum, default_value_t = CliTier::Aggressive)]
        tier: CliTier,
        #[arg(long)]
        json: bool,
    },
    /// Manually register a game `.exe` (automatically runs 7-Phase Deep Game Genome Analyzer).
    AddGame {
        #[arg(long)]
        name: String,
        #[arg(long)]
        exe: String,
        #[arg(long, value_enum, default_value_t = CliTier::Aggressive)]
        tier: CliTier,
        #[arg(long)]
        stub: Vec<String>,
        #[arg(long)]
        profiles_path: Option<PathBuf>,
    },
    /// Register an entire game directory for automatic Folder Watch detection.
    AddFolder {
        #[arg(long)]
        dir: String,
        #[arg(long, value_enum, default_value_t = CliTier::Aggressive)]
        tier: CliTier,
        #[arg(long)]
        profiles_path: Option<PathBuf>,
    },
    /// Apply a non-invasive single-player XML config preset (`rdr2` or `gtav` ONLY; never CoD).
    OptimizeConfig {
        #[arg(long)]
        game: String,
        #[arg(long, value_enum, default_value_t = CliPreset::OptimizedQuality)]
        preset: CliPreset,
    },
    /// Revert a previously optimized single-player XML config back to the exact original backup.
    RevertConfig {
        #[arg(long)]
        game: String,
    },
    /// Manually arm ZeroState isolation for testing or custom workloads.
    Arm {
        #[arg(long)]
        target: String,
        #[arg(long, value_enum, default_value_t = CliTier::Balanced)]
        tier: CliTier,
    },
    /// Execute on-demand Deep Process & Memory Clean (strictly protects games, anti-cheats & OS).
    Clean {
        #[arg(long)]
        json: bool,
    },
    /// Execute transactional rollback and restore Windows cleanly.
    Restore,
    /// Assign High-Performance Discrete GPU (`GpuPreference=2`) for a game `.exe` (Optimus laptop fixer).
    SetHighPerfGpu {
        #[arg(long)]
        exe: String,
    },
    /// Disable Windows Xbox Game DVR background recording.
    DisableGameDvr,
}

fn attach_parent_console_if_cli() {
    let mut args = std::env::args().skip(1);
    let first = args.next();
    let is_silent = matches!(
        first.as_deref(),
        Some("--service") | Some("tray") | Some("guard")
    );
    if !is_silent {
        let has_stdout = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) }
            .map(|h| !h.is_invalid() && !h.0.is_null())
            .unwrap_or(false);
        if !has_stdout {
            let _ = unsafe { AttachConsole(ATTACH_PARENT_PROCESS) };
        }
    }
}

fn main() -> Result<()> {
    attach_parent_console_if_cli();

    // Always write tracing logs strictly to STDERR with ANSI disabled so `--json` STDOUT is 100% pure JSON!
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let cli = Cli::parse();

    if cli.service {
        return service_host::run_windows_service();
    }

    match cli.command {
        Some(Commands::Tray) => tray::run_tray(),
        Some(Commands::Guard {
            check,
            capture_baseline,
            force_baseline,
        }) => guard::run_guard(check, capture_baseline, force_baseline),
        Some(Commands::Serve { profiles_path }) => {
            let orch = orchestrator::Orchestrator::new(profiles_path)?;
            let stop_flag = Arc::new(AtomicBool::new(false));
            service_host::run_daemon_runtime(orch, stop_flag);
            Ok(())
        }
        Some(Commands::Topology { json }) => cmd_topology(json),
        Some(Commands::Telemetry { json }) => cmd_telemetry(json),
        Some(Commands::Diagnostics { json }) => cmd_diagnostics(json),
        Some(Commands::Errors { days, json }) => cmd_errors(days, json),
        Some(Commands::Latency { secs, json }) => cmd_latency(secs, json),
        Some(Commands::CleanCaches { json }) => cmd_clean_caches(json),
        Some(Commands::StopService) => {
            match tray::send_ipc_command(&zs_common::ipc::IpcCommand::ShutdownService) {
                Ok(zs_common::ipc::IpcResponse::Ack { message }) => println!("{message}"),
                Ok(other) => println!("{other:?}"),
                Err(e) => println!("ZeroStateCore service is already stopped ({e})."),
            }
            Ok(())
        }
        Some(Commands::DryRun {
            target,
            tier,
            json,
            verbose,
        }) => cmd_dry_run(target.as_deref(), tier.into(), json, verbose),
        Some(Commands::Analyze {
            exe,
            name,
            save,
            tier,
            json,
        }) => cmd_analyze(exe, name, save, tier.into(), json),
        Some(Commands::AddGame {
            name,
            exe,
            tier,
            stub,
            profiles_path,
        }) => {
            let orch = orchestrator::Orchestrator::new(profiles_path)?;
            let msg = orch.add_manual_exe(name, exe, tier.into(), stub)?;
            println!("{msg}");
            Ok(())
        }
        Some(Commands::AddFolder {
            dir,
            tier,
            profiles_path,
        }) => {
            let orch = orchestrator::Orchestrator::new(profiles_path)?;
            let msg = orch.add_watched_folder(dir, tier.into())?;
            println!("{msg}");
            Ok(())
        }
        Some(Commands::OptimizeConfig { game, preset }) => {
            let orch = orchestrator::Orchestrator::new(None)?;
            let res = orch.apply_config_preset(&game, preset.into(), None)?;
            println!("{}", res.summary);
            Ok(())
        }
        Some(Commands::RevertConfig { game }) => {
            let orch = orchestrator::Orchestrator::new(None)?;
            let msg = orch.revert_config_preset(&game, None)?;
            println!("{msg}");
            Ok(())
        }
        Some(Commands::Arm { target, tier }) => {
            let orch = orchestrator::Orchestrator::new(None)?;
            let name = zs_common::normalize_exe_name(&target);
            let msg = orch.arm_target(0, target, name, tier.into(), None)?;
            println!("{msg}");
            Ok(())
        }
        Some(Commands::Clean { json }) => {
            let orch = orchestrator::Orchestrator::new(None)?;
            let rep = orch.deep_clean_now(true, true, true)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "ZeroState Deep Clean: {} -> {} processes (-{}), stopped {} services, removed {} bloat helpers, trimmed {} apps, reclaimed +{} MB RAM (Hard-Safe: {}, {} ms)",
                    rep.processes_before,
                    rep.processes_after,
                    rep.processes_before.saturating_sub(rep.processes_after),
                    rep.services_stopped,
                    rep.bloat_terminated,
                    rep.apps_trimmed,
                    rep.ram_reclaimed_mb,
                    rep.anticheat_hard_safe_active,
                    rep.duration_ms
                );
            }
            Ok(())
        }
        Some(Commands::Restore) => {
            let orch = orchestrator::Orchestrator::new(None)?;
            let msg = orch.restore_session()?;
            println!("{msg}");
            Ok(())
        }
        Some(Commands::SetHighPerfGpu { exe }) => {
            let msg = zs_core::os_env::set_high_performance_gpu_preference(&exe)?;
            println!("{msg}");
            Ok(())
        }
        Some(Commands::DisableGameDvr) => {
            let msg = zs_core::os_env::disable_xbox_game_dvr()?;
            println!("{msg}");
            Ok(())
        }
        None => {
            let orch = orchestrator::Orchestrator::new(Some(PathBuf::from(PROFILES_PATH)))?;
            let stop_flag = Arc::new(AtomicBool::new(false));
            service_host::run_daemon_runtime(orch, stop_flag);
            Ok(())
        }
    }
}

fn cmd_analyze(
    exe: String,
    name: Option<String>,
    save: bool,
    tier: IsolationTier,
    json: bool,
) -> Result<()> {
    let display = name.unwrap_or_else(|| {
        let base = zs_common::normalize_exe_name(&exe);
        base.strip_suffix(".exe").unwrap_or(&base).to_string()
    });
    let orch = orchestrator::Orchestrator::new(None)?;
    let manifest = orch.analyze_game(display, exe, save, tier)?;

    if json {
        println!("{}", serde_json::to_string_pretty(&manifest)?);
        return Ok(());
    }

    println!("=== ZeroState v2.0 7-Phase Deep Game Genome Analysis ===");
    println!("Install Root      : {}", manifest.install_root);
    println!("Store Ecosystem   : {}", manifest.detected_store);
    println!("Engine & API      : {}", manifest.detected_engine);
    println!("Anti-Cheat Risk   : {:?}", manifest.anticheat_risk);
    println!("Safety Posture    : {:?}", manifest.safety_posture);
    println!(
        "Files Scanned     : {} ({} ms)",
        manifest.files_scanned, manifest.analysis_duration_ms
    );
    println!(
        "Detected AC       : {}",
        if manifest.detected_anticheats.is_empty() {
            "None".into()
        } else {
            manifest.detected_anticheats.join("; ")
        }
    );
    println!(
        "Shielded EXEs ({}) : {}",
        manifest.shielded_executables.len(),
        manifest.shielded_executables.join(", ")
    );
    println!(
        "Shielded Drivers  : {}",
        if manifest.shielded_drivers.is_empty() {
            "None".into()
        } else {
            manifest.shielded_drivers.join(", ")
        }
    );
    println!(
        "Shielded Services : {}",
        if manifest.shielded_services.is_empty() {
            "None".into()
        } else {
            manifest.shielded_services.join(", ")
        }
    );
    println!(
        "Verified Signers  : {}",
        if manifest.shielded_signers.is_empty() {
            "None".into()
        } else {
            manifest.shielded_signers.join(", ")
        }
    );
    println!(
        "Launcher Stubs    : {}",
        if manifest.discovered_launcher_stubs.is_empty() {
            "None".into()
        } else {
            manifest.discovered_launcher_stubs.join(", ")
        }
    );
    println!("\n--- 7-Phase Audit Trail ---");
    for s in &manifest.analysis_steps {
        println!("  • {s}");
    }
    Ok(())
}

fn cmd_diagnostics(json: bool) -> Result<()> {
    let rep = zs_core::diagnostics::run_pc_diagnostics();
    if json {
        println!("{}", serde_json::to_string_pretty(&rep)?);
    } else {
        println!("{}", rep.plain_text_summary);
    }
    Ok(())
}

fn cmd_errors(days: u32, json: bool) -> Result<()> {
    let rep = zs_core::diagnostics::read_windows_gaming_errors(days);
    if json {
        println!("{}", serde_json::to_string_pretty(&rep)?);
    } else {
        println!(
            "=== ZeroState Windows Gaming Errors (Last {} days, {} events in {} ms) ===",
            rep.lookback_days, rep.total_events_matched, rep.scan_duration_ms
        );
        if rep.entries.is_empty() {
            println!("  No critical crashes, GPU TDR resets, BSODs, or WHEA errors recorded.");
        } else {
            for e in &rep.entries {
                println!(
                    "  [{:?}] {} ({}x) | {} | {}",
                    e.severity, e.category, e.count, e.latest_utc, e.headline
                );
            }
        }
    }
    Ok(())
}

fn cmd_latency(secs: u32, json: bool) -> Result<()> {
    let rep = zs_core::diagnostics::run_latency_jitter_probe(secs);
    if json {
        println!("{}", serde_json::to_string_pretty(&rep)?);
    } else {
        println!(
            "=== ZeroState Read-Only Timer & Latency Probe ({}s, {} samples) ===",
            rep.duration_secs, rep.sample_count
        );
        println!("Timer Resolution : {:.3} ms", rep.timer_resolution_ms);
        println!(
            "Wake-Up Jitter   : p50={:.1} us | p95={:.1} us | p99={:.1} us | Max={:.1} us",
            rep.p50_jitter_us, rep.p95_jitter_us, rep.p99_jitter_us, rep.max_jitter_us
        );
        println!(
            "Stalls           : >500us={} | >2000us={}",
            rep.stalls_over_500us, rep.stalls_over_2000us
        );
        println!("Verdict          : {}", rep.verdict);
        println!("Advice           : {}", rep.advice);
    }
    Ok(())
}

fn cmd_clean_caches(json: bool) -> Result<()> {
    let rep = zs_core::diagnostics::clean_caches_safe();
    if json {
        println!("{}", serde_json::to_string_pretty(&rep)?);
    } else {
        println!(
            "Cleaned {} MB ({} files deleted, {} in-use skipped) in {} ms.",
            rep.freed_mb, rep.files_deleted, rep.skipped_locked, rep.duration_ms
        );
        for n in &rep.per_cache_notes {
            println!("  - {n}");
        }
    }
    Ok(())
}

fn cmd_telemetry(json: bool) -> Result<()> {
    let mut prev = None;
    let snap = zs_core::telemetry::collect_live_telemetry_snapshot(&mut prev);
    if json {
        println!("{}", serde_json::to_string_pretty(&snap)?);
        return Ok(());
    }

    println!(
        "=== ZeroState v2.0 Live Hardware Telemetry ({}) ===",
        snap.sensor_source
    );
    println!(
        "CPU Usage   : {:.1}%{}",
        snap.cpu_usage_percent,
        snap.cpu_temp_c
            .map(|t| format!(" ({t:.0}°C)"))
            .unwrap_or_default()
    );
    println!(
        "RAM Usage   : {:.2} / {:.2} GB ({}% used, {:.2} GB free)",
        snap.ram_used_mb as f64 / 1024.0,
        snap.ram_total_mb as f64 / 1024.0,
        snap.ram_load_percent,
        snap.ram_available_mb as f64 / 1024.0
    );
    println!("Processes   : {}", snap.live_process_count);
    println!(
        "GPU         : {}",
        snap.gpu_name.as_deref().unwrap_or("Unknown GPU")
    );
    println!(
        "GPU Usage   : {}  |  Temp: {}  |  Clock: {}",
        snap.gpu_usage_percent
            .map(|u| format!("{u}%"))
            .unwrap_or_else(|| "n/a".into()),
        snap.gpu_temp_c
            .map(|t| format!("{t:.0}°C"))
            .unwrap_or_else(|| "n/a".into()),
        snap.gpu_clock_mhz
            .map(|c| format!("{c} MHz"))
            .unwrap_or_else(|| "n/a".into()),
    );
    println!(
        "GPU Power   : {} / {}",
        snap.gpu_power_watts
            .map(|w| format!("{w:.1} W"))
            .unwrap_or_else(|| "n/a".into()),
        snap.gpu_power_limit_watts
            .map(|l| format!("{l:.0} W limit"))
            .unwrap_or_else(|| "n/a".into()),
    );
    if let (Some(used), Some(total)) = (snap.vram_used_mb, snap.vram_total_mb) {
        let pct = if total > 0 {
            (used as f64 / total as f64) * 100.0
        } else {
            0.0
        };
        println!(
            "VRAM Usage  : {:.2} / {:.2} GB ({:.1}%)",
            used as f64 / 1024.0,
            total as f64 / 1024.0,
            pct
        );
    }
    Ok(())
}

fn cmd_topology(json: bool) -> Result<()> {
    let summary = hardware::detect_hardware_summary()?;
    if json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
        return Ok(());
    }

    println!("=== ZeroState Hardware & Topology Audit ===");
    println!("Form Factor       : {:?}", summary.form_factor);
    println!(
        "Power Status      : {} (Battery: {})",
        if summary.on_ac_power {
            "AC Online"
        } else {
            "On Battery"
        },
        summary
            .battery_percent
            .map(|p| format!("{p}%"))
            .unwrap_or_else(|| "None".to_string())
    );
    println!("CPU Topology      : {:?}", summary.topology_kind);
    println!(
        "Cores             : {} Physical / {} Logical (P-logical: {}, E-logical: {}, L3 groups: {})",
        summary.physical_core_count,
        summary.logical_core_count,
        summary.p_core_logical_count,
        summary.e_core_logical_count,
        summary.l3_cache_group_count
    );
    println!("Quarantine Sets   : {:?}", summary.quarantine_cpu_set_ids);
    println!("Recommended Power : {:?}", summary.recommended_power_mode);
    println!("Analysis          : {}", summary.explanation);
    Ok(())
}

fn cmd_dry_run(target: Option<&str>, tier: IsolationTier, json: bool, verbose: bool) -> Result<()> {
    let orch = orchestrator::Orchestrator::new(None)?;
    let report = orch.run_dry_scan(target, tier)?;

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    println!("=== ZeroState v2.0 Zero-Handle 5-Stage Safety Engine Dry-Run ===");
    println!("Scan Latency      : {} ms", report.scan_duration_ms);
    println!("Hard-Safe Active  : {}", report.anticheat_hard_safe_active);
    println!("Static Shields    : {}", report.static_shields.len());
    println!("Tier Preview      : {:?}", tier);
    println!("Total Processes   : {}", report.total_processes);
    println!("  PROTECTED       : {}", report.protected_count);
    println!("  THROTTLE_ONLY   : {}", report.throttle_count);
    println!("  FREEZE          : {}", report.freeze_count);
    println!(
        "Est. Reclaim RAM  : {} MB (surgical bloat working sets)",
        report.estimated_reclaimable_ram_mb
    );

    println!("\n--- Sample Candidates to FREEZE (Top 15 by RAM) ---");
    let mut freeze_entries: Vec<_> = report
        .entries
        .iter()
        .filter(|e| e.bucket == ProcessBucket::Freeze)
        .collect();
    freeze_entries.sort_by_key(|e| std::cmp::Reverse(e.working_set_mb));
    for e in freeze_entries
        .iter()
        .take(if verbose { usize::MAX } else { 15 })
    {
        let vram_tag = if e.vram_heavy_flag { " [VRAM]" } else { "" };
        println!(
            "  PID {:>6} | {:>5} MB | {:<28}{} | {}",
            e.pid, e.working_set_mb, e.exe_name, vram_tag, e.reason
        );
    }

    if verbose {
        println!("\n--- PROTECTED Processes ---");
        for e in report
            .entries
            .iter()
            .filter(|e| matches!(e.bucket, ProcessBucket::Protected | ProcessBucket::Target))
        {
            println!(
                "  PID {:>6} | {:>5} MB | {:<28} | {}",
                e.pid, e.working_set_mb, e.exe_name, e.reason
            );
        }
    }

    Ok(())
}
