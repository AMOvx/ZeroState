//! `ZeroStateCore.exe` — Unified Native Rust Engine for ZeroState.
//!
//! Consolidates the Windows Service Daemon (`--service`), Boot/Crash ACID Guard (`guard`),
//! Zero-Overhead Win32 Tray & Global Hotkey Shield (`tray`), Interactive Server (`serve`),
//! and Diagnostics/Optimizer CLI into ONE lean (~1.3 MB) native Windows executable.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod etw_monitor;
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
    about = "ZeroState Unified Native Isolation Service, Boot Guard, Tray Shield & CLI"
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
    /// Run a 100% read-only 5-stage Safety Engine audit across all running processes.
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
    /// Manually register a game `.exe` (with optional launcher stubs like `PlayRDR2.exe`).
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
    /// Apply a non-invasive XML config optimization preset (`rdr2` or `gtav`) with atomic backup.
    OptimizeConfig {
        #[arg(long)]
        game: String,
        #[arg(long, value_enum, default_value_t = CliPreset::OptimizedQuality)]
        preset: CliPreset,
    },
    /// Revert a previously optimized game XML config back to the exact original backup.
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
    /// Execute on-demand Deep Process & Memory Clean (stops non-essential services, trims bloat & RAM).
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
    let is_silent = matches!(first.as_deref(), Some("--service") | Some("tray") | Some("guard"));
    if !is_silent {
        let has_stdout = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) }
            .map(|h| !h.is_invalid() && !h.0.is_null())
            .unwrap_or(false);
        if !has_stdout {
            // SAFETY: Only attach to parent console when stdout was not already redirected by a caller pipe.
            let _ = unsafe { AttachConsole(ATTACH_PARENT_PROCESS) };
        }
    }
}

fn main() -> Result<()> {
    attach_parent_console_if_cli();

    tracing_subscriber::fmt()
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
        Some(Commands::DryRun {
            target,
            tier,
            json,
            verbose,
        }) => cmd_dry_run(target.as_deref(), tier.into(), json, verbose),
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
            let res = orch.apply_config_preset(&game, preset.into())?;
            println!("{}", res.summary);
            Ok(())
        }
        Some(Commands::RevertConfig { game }) => {
            let orch = orchestrator::Orchestrator::new(None)?;
            let msg = orch.revert_config_preset(&game)?;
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
                    "ZeroState Deep Clean: {} -> {} processes (-{}), stopped {} services, removed {} bloat helpers, trimmed {} apps, reclaimed +{} MB RAM ({} ms)",
                    rep.processes_before,
                    rep.processes_after,
                    rep.processes_before.saturating_sub(rep.processes_after),
                    rep.services_stopped,
                    rep.bloat_terminated,
                    rep.apps_trimmed,
                    rep.ram_reclaimed_mb,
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
        if summary.on_ac_power { "AC Online" } else { "On Battery" },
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

fn cmd_dry_run(
    target: Option<&str>,
    tier: IsolationTier,
    json: bool,
    verbose: bool,
) -> Result<()> {
    let orch = orchestrator::Orchestrator::new(None)?;
    let report = orch.run_dry_scan(target, tier)?;

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    println!("=== ZeroState 5-Stage Safety Engine Dry-Run ===");
    println!("Scan Latency      : {} ms (cached local Authenticode)", report.scan_duration_ms);
    println!("Tier Preview      : {:?}", tier);
    println!("Total Processes   : {}", report.total_processes);
    println!("  PROTECTED       : {}", report.protected_count);
    println!("  THROTTLE_ONLY   : {}", report.throttle_count);
    println!("  FREEZE          : {}", report.freeze_count);
    println!(
        "Est. Reclaim RAM  : {} MB (working sets before Standby Purge)",
        report.estimated_reclaimable_ram_mb
    );
    println!(
        "VRAM-Heavy Apps   : {}",
        if report.vram_heavy_candidates.is_empty() {
            "None currently running".to_string()
        } else {
            report.vram_heavy_candidates.join(", ")
        }
    );

    println!("\n--- Sample Candidates to FREEZE (Top 15 by RAM) ---");
    let mut freeze_entries: Vec<_> = report
        .entries
        .iter()
        .filter(|e| e.bucket == ProcessBucket::Freeze)
        .collect();
    freeze_entries.sort_by(|a, b| b.working_set_mb.cmp(&a.working_set_mb));
    for e in freeze_entries.iter().take(if verbose { usize::MAX } else { 15 }) {
        let vram_tag = if e.vram_heavy_flag { " [VRAM]" } else { "" };
        println!(
            "  PID {:>6} | {:>5} MB | {:<28}{} | {}",
            e.pid, e.working_set_mb, e.exe_name, vram_tag, e.reason
        );
    }

    println!("\n--- Sample THROTTLE_ONLY (EcoQoS + Core Quarantine + Low I/O) ---");
    for e in report
        .entries
        .iter()
        .filter(|e| e.bucket == ProcessBucket::ThrottleOnly)
        .take(if verbose { usize::MAX } else { 10 })
    {
        println!(
            "  PID {:>6} | {:>5} MB | {:<28} | {}",
            e.pid, e.working_set_mb, e.exe_name, e.reason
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
