//! Zero-Polling Kernel Process Monitor via ETW (`Microsoft-Windows-Kernel-Process`).
//!
//! Subscribes directly to kernel push notifications (`EventID 1` = ProcessStart,
//! `EventID 2` = ProcessStop) with 0.0% idle polling CPU and zero `OpenProcess` handles
//! opened against anti-cheat protected game targets.

use anyhow::{bail, Result};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::OnceLock;
use tracing::{debug, info, warn};
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SUCCESS, WIN32_ERROR};
use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    CONTROLTRACE_HANDLE, ENABLE_TRACE_PARAMETERS, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD,
    EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_LOGFILEW_0, EVENT_TRACE_LOGFILEW_1,
    EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, PROCESSTRACE_HANDLE,
    PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, TRACE_LEVEL_INFORMATION,
    WNODE_FLAG_TRACED_GUID,
};

/// `Microsoft-Windows-Kernel-Process` provider GUID `{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}`.
const KERNEL_PROCESS_PROVIDER_GUID: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);

/// `WINEVENT_KEYWORD_PROCESS` (0x10) — only process lifecycle events, minimizing kernel callback rate.
const WINEVENT_KEYWORD_PROCESS: u64 = 0x10;

const SESSION_NAME: &str = "ZeroStateKernelProcSession";

/// Lightweight kernel process lifecycle notification pushed from ETW.
#[derive(Debug, Clone)]
pub enum ProcessLifecycleEvent {
    Started {
        pid: u32,
        parent_pid: u32,
        image_name: String,
    },
    Stopped {
        pid: u32,
    },
}

static ETW_SENDER: OnceLock<std::sync::Mutex<Option<Sender<ProcessLifecycleEvent>>>> =
    OnceLock::new();
static ETW_STOP_FLAG: AtomicBool = AtomicBool::new(false);

/// Start the real-time ETW kernel process consumer and block until `stop_session()` is called.
/// Requires Administrator / `LocalSystem` privileges.
pub fn run_kernel_process_listener(sender: Sender<ProcessLifecycleEvent>) -> Result<()> {
    ETW_STOP_FLAG.store(false, Ordering::SeqCst);
    let slot = ETW_SENDER.get_or_init(|| std::sync::Mutex::new(None));
    *slot.lock().expect("etw sender mutex") = Some(sender);

    // Clean up any orphaned session from a prior unexpected crash before creating a fresh one.
    let _ = stop_named_session();

    let mut session_name_w: Vec<u16> = OsStr::new(SESSION_NAME).encode_wide().collect();
    session_name_w.push(0);

    let props_size =
        std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + (session_name_w.len() * 2) + 64;
    let mut props_buf = vec![0u8; props_size];

    {
        // SAFETY: `props_buf` is large enough to hold `EVENT_TRACE_PROPERTIES` + trailing session name.
        let props = unsafe { &mut *(props_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES) };
        props.Wnode.BufferSize = props_size as u32;
        props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props.Wnode.ClientContext = 1; // QPC clock resolution
        props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        props.LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
    }

    let mut session_handle = CONTROLTRACE_HANDLE::default();
    // SAFETY: `props_buf` is properly sized and `session_name_w` is NUL-terminated UTF-16.
    let start_err = unsafe {
        StartTraceW(
            &mut session_handle,
            PCWSTR(session_name_w.as_ptr()),
            props_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
        )
    };

    if start_err == ERROR_ACCESS_DENIED {
        bail!(
            "ETW kernel session requires Administrator or LocalSystem privileges (ERROR_ACCESS_DENIED)."
        );
    }
    if start_err != ERROR_SUCCESS {
        bail!("StartTraceW failed with Win32 error {}", start_err.0);
    }

    let enable_params = ENABLE_TRACE_PARAMETERS {
        Version: 2,
        ..Default::default()
    };

    // SAFETY: Valid `session_handle` returned by `StartTraceW`.
    let enable_err = unsafe {
        EnableTraceEx2(
            session_handle,
            &KERNEL_PROCESS_PROVIDER_GUID,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
            TRACE_LEVEL_INFORMATION as u8,
            WINEVENT_KEYWORD_PROCESS,
            0,
            0,
            Some(&enable_params),
        )
    };
    if enable_err != ERROR_SUCCESS {
        let _ = stop_named_session();
        bail!("EnableTraceEx2 failed with Win32 error {}", enable_err.0);
    }

    let mut logfile = EVENT_TRACE_LOGFILEW {
        LoggerName: PWSTR(session_name_w.as_mut_ptr()),
        Anonymous1: EVENT_TRACE_LOGFILEW_0 {
            ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD,
        },
        Anonymous2: EVENT_TRACE_LOGFILEW_1 {
            EventRecordCallback: Some(etw_event_record_callback),
        },
        ..Default::default()
    };

    // SAFETY: `logfile` references live `session_name_w` and valid extern "system" callback.
    let trace_handle: PROCESSTRACE_HANDLE = unsafe { OpenTraceW(&mut logfile) };
    if trace_handle.Value == u64::MAX {
        let _ = stop_named_session();
        bail!("OpenTraceW failed with INVALID_PROCESSTRACE_HANDLE");
    }

    info!("ETW kernel process listener active on session '{SESSION_NAME}' (0% polling CPU)");

    // SAFETY: `trace_handle` is a single valid handle; blocks until `stop_named_session()` is called.
    let process_err = unsafe { ProcessTrace(&[trace_handle], None, None) };
    if process_err != ERROR_SUCCESS && !ETW_STOP_FLAG.load(Ordering::SeqCst) {
        warn!("ProcessTrace exited with Win32 error {}", process_err.0);
    }

    // SAFETY: Always close the opened trace handle before stopping the session.
    let _ = unsafe { CloseTrace(trace_handle) };
    let _ = stop_named_session();

    if let Some(lock) = ETW_SENDER.get() {
        *lock.lock().expect("etw sender mutex") = None;
    }

    Ok(())
}

/// Signal the active ETW real-time trace session to stop cleanly.
pub fn stop_named_session() -> WIN32_ERROR {
    ETW_STOP_FLAG.store(true, Ordering::SeqCst);

    let mut session_name_w: Vec<u16> = OsStr::new(SESSION_NAME).encode_wide().collect();
    session_name_w.push(0);

    let props_size =
        std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + (session_name_w.len() * 2) + 64;
    let mut props_buf = vec![0u8; props_size];
    {
        // SAFETY: `props_buf` holds `EVENT_TRACE_PROPERTIES` + trailing session name space.
        let props = unsafe { &mut *(props_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES) };
        props.Wnode.BufferSize = props_size as u32;
        props.LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
    }

    // SAFETY: Stopping session by name with properly initialized properties buffer.
    unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            PCWSTR(session_name_w.as_ptr()),
            props_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
            EVENT_TRACE_CONTROL_STOP,
        )
    }
}

/// Native ETW callback invoked by Windows when `Microsoft-Windows-Kernel-Process` fires.
unsafe extern "system" fn etw_event_record_callback(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    // SAFETY: Windows guarantees `record` is valid for the duration of the callback.
    let rec = unsafe { &*record };
    let event_id = rec.EventHeader.EventDescriptor.Id;

    // EventID 1 = ProcessStart, EventID 2 = ProcessStop
    if event_id != 1 && event_id != 2 {
        return;
    }

    let user_data_len = rec.UserDataLength as usize;
    if rec.UserData.is_null() || user_data_len < 4 {
        return;
    }

    // SAFETY: `UserData` points to `UserDataLength` bytes of event payload.
    let data = unsafe { std::slice::from_raw_parts(rec.UserData as *const u8, user_data_len) };
    let pid = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);

    let event = if event_id == 1 {
        // ProcessStart (Version >= 1):
        // Offset 0: ProcessID (u32), Offset 4: CreateTime (u64), Offset 12: ParentProcessID (u32),
        // Offset 16: SessionID (u32), Offset 20: Flags (u32), then UTF-16 NUL-terminated ImageName
        // (exact header offsets vary slightly by Windows build; scan reliably for UTF-16 `.exe` / path).
        let parent_pid = if data.len() >= 16 {
            u32::from_le_bytes([data[12], data[13], data[14], data[15]])
        } else {
            rec.EventHeader.ProcessId
        };
        let raw_image = extract_utf16_image_name(data).unwrap_or_default();
        if raw_image.is_empty() {
            debug!(pid, "ETW ProcessStart had empty image name");
            return;
        }
        let image_name = nt_device_path_to_win32(&raw_image);
        ProcessLifecycleEvent::Started {
            pid,
            parent_pid,
            image_name,
        }
    } else {
        ProcessLifecycleEvent::Stopped { pid }
    };

    if let Some(lock) = ETW_SENDER.get() {
        if let Ok(guard) = lock.lock() {
            if let Some(ref tx) = *guard {
                let _ = tx.send(event);
            }
        }
    }
}

/// Extract the UTF-16 NUL-terminated ImageName field from a Kernel-Process Start payload cleanly
/// across Windows 10 1903+ and Windows 11 builds.
fn extract_utf16_image_name(data: &[u8]) -> Option<String> {
    // Try standard offsets first (24 on Win10/11 ProcessStart v1/v2/v3, 28/32 on newer builds).
    for &start_offset in &[24usize, 28, 32, 20] {
        if start_offset + 4 >= data.len() {
            continue;
        }
        let slice = &data[start_offset..];
        let mut units = Vec::new();
        for chunk in slice.as_chunks::<2>().0 {
            let u = u16::from_le_bytes(*chunk);
            if u == 0 {
                break;
            }
            units.push(u);
        }
        if units.len() >= 5 {
            let candidate = String::from_utf16_lossy(&units);
            let lower = candidate.to_ascii_lowercase();
            if lower.contains('\\') || lower.ends_with(".exe") {
                return Some(candidate);
            }
        }
    }
    None
}

static DOS_DEVICE_MAP: OnceLock<Vec<(String, String)>> = OnceLock::new();

/// Convert kernel NT device paths (`\Device\HarddiskVolume3\...`) emitted by ETW
/// into standard Win32 DOS paths (`C:\...`) for exact install-root matching.
fn nt_device_path_to_win32(path: &str) -> String {
    if !path.starts_with(r"\Device\") && !path.starts_with(r"\device\") {
        return path.to_string();
    }
    let map = DOS_DEVICE_MAP.get_or_init(|| {
        let mut pairs = Vec::new();
        let mut target = vec![0u16; 512];
        for drive in b'A'..=b'Z' {
            let letter = format!("{}:", drive as char);
            let mut wide: Vec<u16> = OsStr::new(&letter).encode_wide().collect();
            wide.push(0);
            let len = unsafe { QueryDosDeviceW(PCWSTR(wide.as_ptr()), Some(&mut target)) } as usize;
            if len > 0 {
                let end = target[..len].iter().position(|&c| c == 0).unwrap_or(len);
                let dev = String::from_utf16_lossy(&target[..end]);
                if !dev.is_empty() {
                    pairs.push((dev.to_ascii_lowercase(), letter));
                }
            }
        }
        pairs.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        pairs
    });

    let low = path.to_ascii_lowercase();
    for (dev_prefix, drive_letter) in map {
        if low.starts_with(dev_prefix) {
            return format!("{}{}", drive_letter, &path[dev_prefix.len()..]);
        }
    }
    path.to_string()
}
