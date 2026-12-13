//! Process Freezing, EcoQoS Throttling, Disk I/O Priority Throttling, and Topology-Aware
//! CPU Set Quarantine — strictly guarded by `(PID, CreationTime)` anti-reuse verification.
//!
//! ZeroState NEVER invokes any function in this module on a `Protected` or `Target` process.

use crate::OwnedHandle;
use std::ffi::c_void;
use std::sync::OnceLock;
use tracing::debug;
use windows::core::PCSTR;
use windows::Win32::Foundation::{FILETIME, HANDLE};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, ProcessPowerThrottling, SetProcessDefaultCpuSets,
    SetProcessInformation, TerminateProcess, PROCESS_ACCESS_RIGHTS,
    PROCESS_POWER_THROTTLING_CURRENT_VERSION, PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
    PROCESS_POWER_THROTTLING_STATE, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_INFORMATION,
    PROCESS_SET_QUOTA, PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE,
};
use zs_common::journal::ModifiedProcessRecord;

type NtSuspendResumeFn = unsafe extern "system" fn(HANDLE) -> i32;
type NtSetInformationProcessFn = unsafe extern "system" fn(HANDLE, u32, *const c_void, u32) -> i32;

/// `ProcessIoPriority` class in `ntdll!NtSetInformationProcess`.
const PROCESS_IO_PRIORITY_CLASS: u32 = 33;
/// `IoPriorityVeryLow = 0`, `IoPriorityNormal = 2`.
const IO_PRIORITY_VERY_LOW: u32 = 0;
const IO_PRIORITY_NORMAL: u32 = 2;

struct NtdllProcApi {
    suspend: Option<NtSuspendResumeFn>,
    resume: Option<NtSuspendResumeFn>,
    set_info: Option<NtSetInformationProcessFn>,
}

static NTDLL_API: OnceLock<NtdllProcApi> = OnceLock::new();

fn ntdll_api() -> &'static NtdllProcApi {
    NTDLL_API.get_or_init(|| {
        // SAFETY: `ntdll.dll` is permanently loaded in every Windows process.
        let module = unsafe { GetModuleHandleA(PCSTR(c"ntdll.dll".as_ptr().cast())) }.ok();
        let Some(hmod) = module else {
            return NtdllProcApi {
                suspend: None,
                resume: None,
                set_info: None,
            };
        };

        // SAFETY: Function signatures match documented/standard Windows NT syscall exports in `ntdll.dll`.
        unsafe {
            let suspend = GetProcAddress(hmod, PCSTR(c"NtSuspendProcess".as_ptr().cast()))
                .map(|f| std::mem::transmute::<_, NtSuspendResumeFn>(f));
            let resume = GetProcAddress(hmod, PCSTR(c"NtResumeProcess".as_ptr().cast()))
                .map(|f| std::mem::transmute::<_, NtSuspendResumeFn>(f));
            let set_info = GetProcAddress(hmod, PCSTR(c"NtSetInformationProcess".as_ptr().cast()))
                .map(|f| std::mem::transmute::<_, NtSetInformationProcessFn>(f));
            NtdllProcApi {
                suspend,
                resume,
                set_info,
            }
        }
    })
}

/// Open a process and verify its `CreationTime` matches `expected_creation_time_100ns`
/// (if non-zero) so PID reuse can never modify the wrong process.
fn open_verified_process(
    pid: u32,
    expected_creation_time_100ns: u64,
    rights: PROCESS_ACCESS_RIGHTS,
) -> Option<OwnedHandle> {
    if pid <= 4 {
        return None;
    }
    // SAFETY: Opening process with strictly minimal required access rights.
    let raw = unsafe { OpenProcess(rights | PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let handle = OwnedHandle(raw);

    if expected_creation_time_100ns != 0 {
        let actual = query_creation_time_100ns(handle.0)?;
        if actual != expected_creation_time_100ns {
            debug!(
                pid,
                expected = expected_creation_time_100ns,
                actual,
                "Skipping process action due to PID reuse detection"
            );
            return None;
        }
    }

    Some(handle)
}

/// Query a process's exact creation timestamp in 100ns intervals since 1601.
pub fn query_creation_time_100ns(handle: HANDLE) -> Option<u64> {
    let (mut create_ft, mut exit_ft, mut kernel_ft, mut user_ft) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    // SAFETY: Valid process handle and stack-allocated `FILETIME` outputs.
    unsafe {
        GetProcessTimes(
            handle,
            &mut create_ft,
            &mut exit_ft,
            &mut kernel_ft,
            &mut user_ft,
        )
    }
    .ok()?;
    Some(((create_ft.dwHighDateTime as u64) << 32) | (create_ft.dwLowDateTime as u64))
}

/// Apply EcoQoS (`ProcessPowerThrottling`), Topology-Aware CPU Set Quarantine, and VeryLow Disk I/O
/// to a `ThrottleOnly` process (e.g., Steam, Discord, Rockstar Launcher, or Tier-1 balanced apps).
pub fn apply_throttle(
    pid: u32,
    creation_time_100ns: u64,
    exe_name: &str,
    quarantine_cpu_sets: &[u32],
) -> Option<ModifiedProcessRecord> {
    let handle = open_verified_process(pid, creation_time_100ns, PROCESS_SET_INFORMATION)?;

    let eco_qos_applied = set_eco_qos(handle.0, true);
    let cpu_set_quarantined = if !quarantine_cpu_sets.is_empty() {
        set_cpu_sets(handle.0, Some(quarantine_cpu_sets))
    } else {
        false
    };
    let low_io_priority_applied = set_io_priority(handle.0, IO_PRIORITY_VERY_LOW);

    if !eco_qos_applied && !cpu_set_quarantined && !low_io_priority_applied {
        return None;
    }

    Some(ModifiedProcessRecord {
        pid,
        creation_time_100ns,
        exe_name: exe_name.to_string(),
        suspended: false,
        eco_qos_applied,
        cpu_set_quarantined,
        low_io_priority_applied,
    })
}

/// Freeze a verified non-critical userspace process: trim working set, apply VeryLow I/O +
/// CPU Quarantine, and suspend all threads via `NtSuspendProcess`.
pub fn apply_freeze_and_trim(
    pid: u32,
    creation_time_100ns: u64,
    exe_name: &str,
    quarantine_cpu_sets: &[u32],
) -> Option<ModifiedProcessRecord> {
    let rights = PROCESS_SET_INFORMATION | PROCESS_SUSPEND_RESUME | PROCESS_SET_QUOTA;
    let handle = open_verified_process(pid, creation_time_100ns, rights)?;

    let eco_qos_applied = set_eco_qos(handle.0, true);
    let cpu_set_quarantined = if !quarantine_cpu_sets.is_empty() {
        set_cpu_sets(handle.0, Some(quarantine_cpu_sets))
    } else {
        false
    };
    let low_io_priority_applied = set_io_priority(handle.0, IO_PRIORITY_VERY_LOW);

    // Flush physical RAM pages before freezing so the game can claim contiguous physical RAM.
    let _ = crate::mem_purge::empty_working_set_handle(handle.0);

    let suspended = suspend_handle(handle.0);

    if !suspended && !eco_qos_applied && !cpu_set_quarantined {
        return None;
    }

    Some(ModifiedProcessRecord {
        pid,
        creation_time_100ns,
        exe_name: exe_name.to_string(),
        suspended,
        eco_qos_applied,
        cpu_set_quarantined,
        low_io_priority_applied,
    })
}

/// Idempotently restore a single modified process strictly verified by `(PID, CreationTime)`.
/// Safe to call twice or after the process has already exited.
pub fn restore_process(record: &ModifiedProcessRecord) -> bool {
    let rights = PROCESS_SET_INFORMATION | PROCESS_SUSPEND_RESUME;
    let Some(handle) = open_verified_process(record.pid, record.creation_time_100ns, rights) else {
        return false;
    };

    if record.cpu_set_quarantined {
        let _ = set_cpu_sets(handle.0, None);
    }
    if record.low_io_priority_applied {
        let _ = set_io_priority(handle.0, IO_PRIORITY_NORMAL);
    }
    if record.eco_qos_applied {
        let _ = set_eco_qos(handle.0, false);
    }
    if record.suspended {
        let _ = resume_handle(handle.0);
    }
    true
}

/// Cleanly terminate a verified stateless bloat helper process (`safe_to_terminate_stateless` ONLY).
/// Strictly guarded by `(PID, CreationTime)` anti-reuse verification so PID reuse never kills the wrong app.
pub fn terminate_verified_bloat(pid: u32, creation_time_100ns: u64) -> bool {
    let Some(handle) = open_verified_process(pid, creation_time_100ns, PROCESS_TERMINATE) else {
        return false;
    };
    // SAFETY: Valid process handle opened with `PROCESS_TERMINATE` after `(PID, CreationTime)` check.
    unsafe { TerminateProcess(handle.0, 0) }.is_ok()
}

/// Trim physical working set of a verified process without suspending or terminating it.
pub fn trim_working_set_verified(pid: u32, creation_time_100ns: u64) -> bool {
    let Some(handle) = open_verified_process(pid, creation_time_100ns, PROCESS_SET_QUOTA) else {
        return false;
    };
    crate::mem_purge::empty_working_set_handle(handle.0)
}

/// Fast read-only count of currently live Windows processes via `CreateToolhelp32Snapshot`.
pub fn count_live_processes() -> usize {
    let Ok(raw) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return 0;
    };
    let _guard = OwnedHandle(raw);
    let mut pe = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    if unsafe { Process32FirstW(raw, &mut pe) }.is_err() {
        return 0;
    }
    let mut count = 0usize;
    loop {
        count += 1;
        if unsafe { Process32NextW(raw, &mut pe) }.is_err() {
            break;
        }
    }
    count
}

fn set_eco_qos(handle: HANDLE, enable: bool) -> bool {
    let state = PROCESS_POWER_THROTTLING_STATE {
        Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
        StateMask: if enable {
            PROCESS_POWER_THROTTLING_EXECUTION_SPEED
        } else {
            0
        },
    };
    // SAFETY: `state` matches `ProcessPowerThrottling` struct layout and size.
    unsafe {
        SetProcessInformation(
            handle,
            ProcessPowerThrottling,
            (&state as *const PROCESS_POWER_THROTTLING_STATE).cast(),
            std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        )
    }
    .is_ok()
}

fn set_cpu_sets(handle: HANDLE, cpu_set_ids: Option<&[u32]>) -> bool {
    // SAFETY: Valid handle; passing `None` clears default CPU sets cleanly per MSDN.
    unsafe { SetProcessDefaultCpuSets(handle, cpu_set_ids) }.as_bool()
}

fn set_io_priority(handle: HANDLE, priority: u32) -> bool {
    let Some(func) = ntdll_api().set_info else {
        return false;
    };
    // SAFETY: `priority` is a valid 4-byte `IO_PRIORITY_HINT` (`u32`) for `ProcessIoPriority`.
    let status = unsafe {
        func(
            handle,
            PROCESS_IO_PRIORITY_CLASS,
            (&priority as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        )
    };
    status == 0
}

fn suspend_handle(handle: HANDLE) -> bool {
    let Some(func) = ntdll_api().suspend else {
        return false;
    };
    // SAFETY: `handle` has `PROCESS_SUSPEND_RESUME` access and was validated by Safety Engine.
    unsafe { func(handle) == 0 }
}

fn resume_handle(handle: HANDLE) -> bool {
    let Some(func) = ntdll_api().resume else {
        return false;
    };
    // SAFETY: `handle` has `PROCESS_SUSPEND_RESUME` access and passed `(PID, CreationTime)` verification.
    unsafe { func(handle) == 0 }
}
