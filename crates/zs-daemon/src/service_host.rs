//! Native Windows Service Control Manager (SCM) Host for `ZeroStateDaemon.exe --service`.
//!
//! Runs under `NT AUTHORITY\SYSTEM` (`SERVICE_AUTO_START`) and cleanly restores Windows state
//! before reporting `SERVICE_STOPPED` on service stop or OS shutdown.

use crate::orchestrator::Orchestrator;
use crate::{etw_monitor, ipc_server, state_machine};
use anyhow::{bail, Result};
use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, OnceLock};
use tracing::{error, info, warn};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};

pub const SERVICE_NAME: &str = "ZeroStateCore";

static STOP_FLAG: OnceLock<Arc<AtomicBool>> = OnceLock::new();
static STATUS_HANDLE: OnceLock<usize> = OnceLock::new();

/// Start `ZeroStateDaemon` as a Windows Service managed by SCM.
pub fn run_windows_service() -> Result<()> {
    let mut name_w: Vec<u16> = OsStr::new(SERVICE_NAME).encode_wide().collect();
    name_w.push(0);

    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(name_w.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];

    // SAFETY: Standard Windows SCM service dispatcher entry point.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }.is_err() {
        bail!(
            "StartServiceCtrlDispatcherW failed (launch with `serve` instead of `--service` for interactive console mode): {}",
            windows::core::Error::from_win32()
        );
    }

    Ok(())
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
    let name_w: Vec<u16> = OsStr::new(SERVICE_NAME)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let stop_flag = STOP_FLAG
        .get_or_init(|| Arc::new(AtomicBool::new(false)))
        .clone();

    // SAFETY: Registering SCM control handler for `ZeroStateDaemon`.
    let Ok(handle) = (unsafe {
        RegisterServiceCtrlHandlerExW(
            PCWSTR(name_w.as_ptr()),
            Some(service_ctrl_handler),
            None,
        )
    }) else {
        return;
    };

    let _ = STATUS_HANDLE.set(handle.0 as usize);
    report_service_status(handle, SERVICE_START_PENDING, 0, 3000);

    let orch = match Orchestrator::new(None) {
        Ok(o) => o,
        Err(err) => {
            error!(%err, "ZeroStateDaemon service initialization failed");
            report_service_status(handle, SERVICE_STOPPED, 1, 0);
            return;
        }
    };

    report_service_status(handle, SERVICE_RUNNING, 0, 0);
    info!("ZeroStateDaemon Windows Service is RUNNING");

    run_daemon_runtime(orch, stop_flag);

    report_service_status(handle, SERVICE_STOPPED, 0, 0);
}

unsafe extern "system" fn service_ctrl_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            if let Some(&raw) = STATUS_HANDLE.get() {
                report_service_status(
                    SERVICE_STATUS_HANDLE(raw as *mut c_void),
                    SERVICE_STOP_PENDING,
                    0,
                    5000,
                );
            }
            if let Some(flag) = STOP_FLAG.get() {
                flag.store(true, Ordering::SeqCst);
            }
            let _ = etw_monitor::stop_named_session();
            ipc_server::nudge_pipe_shutdown();
            0
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        _ => 120, // ERROR_CALL_NOT_IMPLEMENTED
    }
}

fn report_service_status(
    handle: SERVICE_STATUS_HANDLE,
    state: windows::Win32::System::Services::SERVICE_STATUS_CURRENT_STATE,
    exit_code: u32,
    wait_hint: u32,
) {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: wait_hint,
    };
    // SAFETY: Reporting lifecycle status to Windows SCM.
    let _ = unsafe { SetServiceStatus(handle, &status) };
}

/// Unified daemon runtime shared identically between `--service` mode and interactive `serve` mode.
pub fn run_daemon_runtime(orch: Arc<Orchestrator>, stop_flag: Arc<AtomicBool>) {
    let (tx, rx) = mpsc::channel();

    // Thread 1: Kernel ETW Zero-Polling Process Listener
    let etw_stop = Arc::clone(&stop_flag);
    let etw_thread = std::thread::spawn(move || {
        if let Err(err) = etw_monitor::run_kernel_process_listener(tx) {
            if !etw_stop.load(Ordering::SeqCst) {
                warn!(%err, "ETW automatic game detection inactive (run elevated or as Windows Service for auto-detection); manual/IPC mode remains fully functional");
            }
        }
    });

    // Thread 2: FSM + Smart Launcher-Stub + Orchestrator event consumer
    let fsm_orch = Arc::clone(&orch);
    let fsm_thread = std::thread::spawn(move || {
        let mut fsm = state_machine::IsolationStateMachine::new();
        while let Ok(evt) = rx.recv() {
            let profiles = fsm_orch.get_profiles();
            let ruleset = fsm_orch.get_ruleset();
            match fsm.on_process_event(&evt, &profiles, &ruleset) {
                state_machine::StateAction::None => {}
                state_machine::StateAction::ArmTarget {
                    pid,
                    exe_path,
                    display_name,
                    tier,
                } => {
                    let matched_profile = profiles
                        .profiles
                        .iter()
                        .find(|p| p.display_name == display_name)
                        .cloned();
                    if let Err(err) = fsm_orch.arm_target(
                        pid,
                        exe_path,
                        display_name,
                        tier,
                        matched_profile.as_ref(),
                    ) {
                        warn!(%err, "ArmTarget failed");
                    }
                }
                state_machine::StateAction::MidSessionProcessSpawned { pid, image_name } => {
                    fsm_orch.on_mid_session_spawn(pid, &image_name);
                }
                state_machine::StateAction::RestoreSession { previous } => {
                    info!(
                        pid = previous.target_pid,
                        target = %previous.display_name,
                        exe = %previous.target_exe,
                        tier = ?previous.tier,
                        elapsed_secs = previous.started_at.elapsed().as_secs(),
                        "Target exited — initiating ACID restore"
                    );
                    let _ = fsm_orch.restore_session();
                }
            }
        }
    });

    // Main thread: SDDL-Secured Named Pipe IPC Server
    if let Err(err) = ipc_server::run_ipc_server(Arc::clone(&orch), Arc::clone(&stop_flag)) {
        error!(%err, "Named Pipe IPC server exited with error");
    }

    // Guarantee clean restoration before shutdown!
    let _ = orch.restore_session();
    let _ = etw_monitor::stop_named_session();
    let _ = etw_thread.join();
    let _ = fsm_thread.join();
}
