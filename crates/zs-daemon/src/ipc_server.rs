//! SDDL-Secured Windows Named Pipe IPC Server (`\\.\pipe\ZeroState_IPC_v1`).
//!
//! Security Boundary Law (Section 1.4):
//! - Enforces SDDL `D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)` allowing strictly:
//!   `NT AUTHORITY\SYSTEM`, `BUILTIN\Administrators`, and the active `Interactive User`.
//! - Never opens a localhost HTTP/WebSocket port (zero CSRF / DNS-rebinding attack surface).

use crate::orchestrator::Orchestrator;
use anyhow::{bail, Result};
use std::ffi::OsStr;
use std::fs::File;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tracing::{debug, info};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_PIPE_CONNECTED, HANDLE, HLOCAL, INVALID_HANDLE_VALUE,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::{FlushFileBuffers, PIPE_ACCESS_DUPLEX};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use zs_common::ipc::{
    read_framed_message, write_framed_message, IpcCommand, IpcResponse, IsolationTier,
};
use zs_common::{normalize_exe_name, PIPE_NAME};

/// SDDL granting Full Access to SYSTEM + Administrators and Read/Write to active Interactive User.
const PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";

/// Run the multi-client Named Pipe server loop until `stop_flag` becomes `true`.
pub fn run_ipc_server(orchestrator: Arc<Orchestrator>, stop_flag: Arc<AtomicBool>) -> Result<()> {
    let pipe_wide = to_wide_nul(PIPE_NAME);
    info!(
        pipe = PIPE_NAME,
        "Named Pipe IPC server listening (SDDL ACL enforced)"
    );

    while !stop_flag.load(Ordering::SeqCst) {
        let pipe_handle = create_secured_pipe_instance(&pipe_wide)?;

        // SAFETY: `pipe_handle` is a valid Named Pipe server instance; waits for a client to connect.
        let connect_res = unsafe { ConnectNamedPipe(pipe_handle, None) };
        let connected = match connect_res {
            Ok(()) => true,
            Err(err) => err.code() == ERROR_PIPE_CONNECTED.to_hresult(),
        };

        if !connected {
            // SAFETY: Cleaning up unconnected pipe handle.
            let _ = unsafe { CloseHandle(pipe_handle) };
            continue;
        }

        if stop_flag.load(Ordering::SeqCst) {
            let _ = unsafe { DisconnectNamedPipe(pipe_handle) };
            let _ = unsafe { CloseHandle(pipe_handle) };
            break;
        }

        let orch = Arc::clone(&orchestrator);
        let stop = Arc::clone(&stop_flag);
        let raw_handle = pipe_handle.0 as usize;
        std::thread::spawn(move || {
            let handle = HANDLE(raw_handle as *mut core::ffi::c_void);
            handle_client_connection(handle, orch, stop);
        });
    }

    Ok(())
}

fn create_secured_pipe_instance(pipe_wide: &[u16]) -> Result<HANDLE> {
    let sddl_wide = to_wide_nul(PIPE_SDDL);
    let mut sd = PSECURITY_DESCRIPTOR::default();

    // SAFETY: Converting constant SDDL string into a Win32 `SECURITY_DESCRIPTOR`.
    let sd_ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_wide.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
    }
    .is_ok();

    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: if sd_ok { sd.0 } else { std::ptr::null_mut() },
        bInheritHandle: false.into(),
    };

    // SAFETY: Creating a byte-stream duplex Named Pipe rejecting all remote network clients.
    let handle = unsafe {
        CreateNamedPipeW(
            PCWSTR(pipe_wide.as_ptr()),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            65536,
            65536,
            0,
            if sd_ok { Some(&sa) } else { None },
        )
    };

    if sd_ok && !sd.0.is_null() {
        // SAFETY: Freeing `SECURITY_DESCRIPTOR` allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
        let _ = unsafe { LocalFree(HLOCAL(sd.0)) };
    }

    if handle == INVALID_HANDLE_VALUE || handle.is_invalid() {
        bail!(
            "CreateNamedPipeW failed: {}",
            windows::core::Error::from_win32()
        );
    }

    Ok(handle)
}

fn handle_client_connection(handle: HANDLE, orch: Arc<Orchestrator>, stop_flag: Arc<AtomicBool>) {
    // Wrap the raw handle in `std::fs::File` for ergonomic framed Read/Write; it closes on drop.
    // SAFETY: `handle` is exclusively owned by this worker thread.
    let mut stream = unsafe { File::from_raw_handle(handle.0) };

    while let Ok(cmd) = read_framed_message::<_, IpcCommand>(&mut stream) {
        debug!(?cmd, "IPC command received");
        let is_shutdown = matches!(cmd, IpcCommand::ShutdownService);
        let response = dispatch_command(cmd, &orch, &stop_flag);
        if let Err(err) = write_framed_message(&mut stream, &response) {
            debug!(%err, "IPC client disconnected before receiving response");
            break;
        }
        if is_shutdown {
            break;
        }
    }

    // SAFETY: Flushing and disconnecting server end before `File::drop` closes the handle.
    unsafe {
        let _ = FlushFileBuffers(handle);
        let _ = DisconnectNamedPipe(handle);
    }
}

fn dispatch_command(
    cmd: IpcCommand,
    orch: &Orchestrator,
    stop_flag: &Arc<AtomicBool>,
) -> IpcResponse {
    match cmd {
        IpcCommand::GetStatus => {
            let (
                state,
                active_target,
                active_tier,
                ram_freed_mb,
                frozen_process_count,
                wfp_rule_count,
                live_process_count,
                paused_service_count,
            ) = orch.get_status();
            IpcResponse::Status {
                state,
                active_target,
                active_tier,
                ram_freed_mb,
                frozen_process_count,
                wfp_rule_count,
                live_process_count,
                paused_service_count,
            }
        }
        IpcCommand::GetHardwareSummary => IpcResponse::Hardware(orch.get_hardware_summary()),
        IpcCommand::GetLiveTelemetry => IpcResponse::LiveTelemetry(orch.get_live_telemetry()),
        IpcCommand::RunPcDiagnostics => {
            IpcResponse::PcDiagnostics(zs_core::diagnostics::run_pc_diagnostics())
        }
        IpcCommand::GetWindowsErrors { lookback_days } => IpcResponse::WindowsErrors(
            zs_core::diagnostics::read_windows_gaming_errors(lookback_days),
        ),
        IpcCommand::RunLatencyProbe { duration_secs } => IpcResponse::LatencyProbe(
            zs_core::diagnostics::run_latency_jitter_probe(duration_secs),
        ),
        IpcCommand::CleanShaderCaches => {
            IpcResponse::CacheCleaned(zs_core::diagnostics::clean_caches_safe())
        }
        IpcCommand::GetProfiles => IpcResponse::Profiles(orch.get_profiles()),
        IpcCommand::DryRunScan {
            target_exe_hint,
            tier,
        } => match orch.run_dry_scan(target_exe_hint.as_deref(), tier) {
            Ok(report) => IpcResponse::DryRun(report),
            Err(e) => IpcResponse::Error {
                message: e.to_string(),
            },
        },
        IpcCommand::DeepCleanNow {
            stop_services,
            terminate_bloat,
            purge_ram,
        } => match orch.deep_clean_now(stop_services, terminate_bloat, purge_ram) {
            Ok(report) => IpcResponse::CleanResult(report),
            Err(e) => IpcResponse::Error {
                message: e.to_string(),
            },
        },
        IpcCommand::SyncProfiles(store) => match orch.sync_profiles(store) {
            Ok(()) => IpcResponse::Ack {
                message: "Profiles synchronized atomically.".to_string(),
            },
            Err(e) => IpcResponse::Error {
                message: e.to_string(),
            },
        },
        IpcCommand::AddManualExe {
            display_name,
            exe_path,
            tier,
            launcher_stubs,
        } => match orch.add_manual_exe(display_name, exe_path, tier, launcher_stubs) {
            Ok(message) => IpcResponse::Ack { message },
            Err(e) => IpcResponse::Error {
                message: e.to_string(),
            },
        },
        IpcCommand::AnalyzeGame {
            display_name,
            exe_path,
            save_to_profile,
            tier,
        } => match orch.analyze_game(display_name, exe_path, save_to_profile, tier) {
            Ok(manifest) => IpcResponse::GameAnalyzed(manifest),
            Err(e) => IpcResponse::Error {
                message: e.to_string(),
            },
        },
        IpcCommand::AddWatchedFolder {
            directory,
            default_tier,
        } => match orch.add_watched_folder(directory, default_tier) {
            Ok(message) => IpcResponse::Ack { message },
            Err(e) => IpcResponse::Error {
                message: e.to_string(),
            },
        },
        IpcCommand::CaptureForegroundTarget {
            pid,
            exe_path,
            arm_immediately,
        } => {
            let exe_name = normalize_exe_name(&exe_path);
            let display = exe_name
                .strip_suffix(".exe")
                .unwrap_or(&exe_name)
                .to_string();
            let _ = orch.add_manual_exe(
                display.clone(),
                exe_path.clone(),
                IsolationTier::Aggressive,
                Vec::new(),
            );
            if arm_immediately {
                match orch.arm_target(pid, exe_path, display, IsolationTier::Aggressive, None) {
                    Ok(message) => IpcResponse::Ack { message },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                }
            } else {
                IpcResponse::Ack {
                    message: format!("Registered captured foreground game '{display}'."),
                }
            }
        }
        IpcCommand::ForceArm { target_path, tier } => {
            let name = normalize_exe_name(&target_path);
            match orch.arm_target(0, target_path, name, tier, None) {
                Ok(message) => IpcResponse::Ack { message },
                Err(e) => IpcResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        IpcCommand::EmergencyRestore => match orch.restore_session() {
            Ok(message) => IpcResponse::Ack { message },
            Err(e) => IpcResponse::Error {
                message: e.to_string(),
            },
        },
        IpcCommand::GetConfigPresets => IpcResponse::ConfigPresets(orch.get_config_presets()),
        IpcCommand::ApplyConfigPreset {
            game_id,
            preset,
            config_path,
        } => {
            let override_p = config_path.as_deref().map(std::path::Path::new);
            match orch.apply_config_preset(&game_id, preset, override_p) {
                Ok(res) => IpcResponse::ConfigApplied(res),
                Err(e) => IpcResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        IpcCommand::RevertConfigPreset {
            game_id,
            config_path,
        } => {
            let override_p = config_path.as_deref().map(std::path::Path::new);
            match orch.revert_config_preset(&game_id, override_p) {
                Ok(message) => IpcResponse::Ack { message },
                Err(e) => IpcResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        IpcCommand::SetHighPerfGpu { exe_path } => {
            match zs_core::os_env::set_high_performance_gpu_preference(&exe_path) {
                Ok(message) => IpcResponse::Ack { message },
                Err(e) => IpcResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        IpcCommand::AddDefenderExclusion { folder_path } => {
            match zs_core::os_env::add_defender_game_folder_exclusion(&folder_path) {
                Ok(message) => IpcResponse::Ack { message },
                Err(e) => IpcResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        IpcCommand::DisableGameDvr => match zs_core::os_env::disable_xbox_game_dvr() {
            Ok(message) => IpcResponse::Ack { message },
            Err(e) => IpcResponse::Error {
                message: e.to_string(),
            },
        },
        IpcCommand::GetLastSessionReport => {
            IpcResponse::SessionReport(orch.get_last_session_report())
        }
        IpcCommand::ShutdownService => {
            info!("True Zero-Resource Exit requested via IPC — restoring Windows state & shutting down ZeroStateCore cleanly");
            let restore_msg = orch.restore_session().unwrap_or_else(|e| e.to_string());
            stop_flag.store(true, Ordering::SeqCst);
            let _ = crate::etw_monitor::stop_named_session();
            // Let the Ack frame flush back to the caller before nudging ConnectNamedPipe to break.
            std::thread::spawn(|| {
                std::thread::sleep(std::time::Duration::from_millis(80));
                nudge_pipe_shutdown();
            });
            IpcResponse::Ack {
                message: format!("ZeroStateCore stopped cleanly (0% resources). {restore_msg}"),
            }
        }
    }
}

/// Wake up a blocking `ConnectNamedPipe` call cleanly during shutdown.
pub fn nudge_pipe_shutdown() {
    let _ = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(PIPE_NAME);
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    let mut w: Vec<u16> = OsStr::new(s).encode_wide().collect();
    w.push(0);
    w
}
