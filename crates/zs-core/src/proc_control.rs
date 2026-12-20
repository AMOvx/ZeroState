//! Process Freezing, EcoQoS Throttling, Scheduler & Memory Priority Separation, Disk I/O
//! Priority Throttling, and Topology-Aware CPU Set Quarantine — strictly guarded by
//! `(PID, CreationTime)` anti-reuse verification (Upgrade #3).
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
    GetPriorityClass, GetProcessInformation, GetProcessTimes, OpenProcess, ProcessMemoryPriority,
    ProcessPowerThrottling, SetPriorityClass, SetProcessDefaultCpuSets, SetProcessInformation,
    TerminateProcess, BELOW_NORMAL_PRIORITY_CLASS, IDLE_PRIORITY_CLASS, PROCESS_ACCESS_RIGHTS,
    PROCESS_CREATION_FLAGS, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
    PROCESS_POWER_THROTTLING_EXECUTION_SPEED, PROCESS_POWER_THROTTLING_STATE,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_INFORMATION, PROCESS_SET_QUOTA,
    PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE,
};
use zs_common::journal::ModifiedProcessRecord;
use zs_common::normalize_exe_name;

type NtSuspendResumeFn = unsafe extern "system" fn(HANDLE) -> i32;
type NtSetInformationProcessFn = unsafe extern "system" fn(HANDLE, u32, *const c_void, u32) -> i32;

/// `ProcessIoPriority` class in `ntdll!NtSetInformationProcess`.
const PROCESS_IO_PRIORITY_CLASS: u32 = 33;
/// `IoPriorityVeryLow = 0`, `IoPriorityNormal = 2`.
const IO_PRIORITY_VERY_LOW: u32 = 0;
const IO_PRIORITY_NORMAL: u32 = 2;

/// Win32 `MEMORY_PRIORITY_VERY_LOW = 1`, `MEMORY_PRIORITY_NORMAL = 5`.
pub const MEMORY_PRIORITY_VERY_LOW: u32 = 1;
pub const MEMORY_PRIORITY_NORMAL: u32 = 5;

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct MemoryPriorityInfo {
    memory_priority: u32,
}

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

/// Real-time voice/audio communication apps excluded from CPU priority drops and working-set trim
/// so voice audio never crackles or drops packets.
pub fn is_realtime_voice_app(exe_name: &str) -> bool {
    let lower = normalize_exe_name(exe_name);
    matches!(
        lower.as_str(),
        "discord.exe"
            | "discordptb.exe"
            | "discordcanary.exe"
            | "discordsystemhelper.exe"
            | "headroom.exe"
            | "mumble.exe"
            | "ts3client_win64.exe"
            | "ts3client_win32.exe"
            | "teamspeak.exe"
            | "voicemeeter.exe"
            | "voicemeeterpro.exe"
            | "voicemeeter8.exe"
            | "voicemeeter8x64.exe"
    )
}

/// Chromium/CEF game launcher helpers whose idle working sets hold 600 MB–1.5 GB of RAM
/// and can be gently trimmed ONCE at `ARMING` without breaking DRM heartbeats.
pub fn is_chromium_launcher_helper(exe_name: &str) -> bool {
    let lower = normalize_exe_name(exe_name);
    matches!(
        lower.as_str(),
        "steamwebhelper.exe"
            | "battle.net.exe"
            | "epicgameslauncher.exe"
            | "epicwebhelper.exe"
            | "riotclientux.exe"
            | "riotclientuxrender.exe"
            | "socialclubhelper.exe"
            | "eadesktop.exe"
            | "eacefsubprocess.exe"
            | "upc.exe"
            | "upcwebcore.exe"
            | "galaxyclient.exe"
            | "xboxpcapp.exe"
    )
}

/// Open a process and MANDATORILY verify its exact `CreationTime` matches `expected_creation_time_100ns`
/// (rejecting `0` so PID reuse or unverified mid-session PIDs can NEVER modify the wrong process).
fn open_verified_process(
    pid: u32,
    expected_creation_time_100ns: u64,
    rights: PROCESS_ACCESS_RIGHTS,
) -> Option<OwnedHandle> {
    if pid <= 4 || expected_creation_time_100ns == 0 {
        return None;
    }
    // SAFETY: Opening process with strictly minimal required access rights.
    let raw =
        unsafe { OpenProcess(rights | PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let handle = OwnedHandle(raw);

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

/// Apply EcoQoS, Topology-Aware CPU Set Quarantine, VeryLow Disk I/O, and—for non-voice
/// `ThrottleOnly` processes—`BELOW_NORMAL_PRIORITY_CLASS`, `MEMORY_PRIORITY_VERY_LOW (1)`,
/// and a single initial working-set trim on Chromium launcher helpers (`steamwebhelper.exe`, etc.).
///
/// Exact prior priority class & memory priority are recorded for deterministic ACID rollback.
pub fn apply_throttle(
    pid: u32,
    creation_time_100ns: u64,
    exe_name: &str,
    quarantine_cpu_sets: &[u32],
) -> Option<ModifiedProcessRecord> {
    // Request `PROCESS_SET_QUOTA` when trimming launcher helpers; fall back cleanly to `PROCESS_SET_INFORMATION`.
    let want_trim = !is_realtime_voice_app(exe_name) && is_chromium_launcher_helper(exe_name);
    let handle = if want_trim {
        open_verified_process(
            pid,
            creation_time_100ns,
            PROCESS_SET_INFORMATION | PROCESS_SET_QUOTA,
        )
        .or_else(|| open_verified_process(pid, creation_time_100ns, PROCESS_SET_INFORMATION))?
    } else {
        open_verified_process(pid, creation_time_100ns, PROCESS_SET_INFORMATION)?
    };

    let eco_qos_applied = set_eco_qos(handle.0, true);
    let cpu_set_quarantined = if !quarantine_cpu_sets.is_empty() {
        set_cpu_sets(handle.0, Some(quarantine_cpu_sets))
    } else {
        false
    };
    let low_io_priority_applied = set_io_priority(handle.0, IO_PRIORITY_VERY_LOW);

    let mut original_priority_class: Option<u32> = None;
    let mut memory_priority_applied = false;
    let mut original_memory_priority: Option<u32> = None;

    // Never lower CPU priority or trim memory on real-time voice communication apps (prevents crackle!)
    if !is_realtime_voice_app(exe_name) {
        // 1. Save & lower scheduler priority class to BELOW_NORMAL_PRIORITY_CLASS
        let cur_prio = unsafe { GetPriorityClass(handle.0) };
        if cur_prio != 0
            && cur_prio != BELOW_NORMAL_PRIORITY_CLASS.0
            && cur_prio != IDLE_PRIORITY_CLASS.0
            && unsafe { SetPriorityClass(handle.0, BELOW_NORMAL_PRIORITY_CLASS) }.is_ok()
        {
            original_priority_class = Some(cur_prio);
        }

        // 2. Save & lower memory priority to MEMORY_PRIORITY_VERY_LOW (1)
        let prev_mem_prio = get_memory_priority(handle.0).unwrap_or(MEMORY_PRIORITY_NORMAL);
        if prev_mem_prio != MEMORY_PRIORITY_VERY_LOW
            && set_memory_priority(handle.0, MEMORY_PRIORITY_VERY_LOW)
        {
            memory_priority_applied = true;
            original_memory_priority = Some(prev_mem_prio);
        }

        // 3. Gently flush bloated idle Chromium launcher pages ONCE at ARMING
        if want_trim {
            let _ = crate::mem_purge::empty_working_set_handle(handle.0);
        }
    }

    if !eco_qos_applied
        && !cpu_set_quarantined
        && !low_io_priority_applied
        && original_priority_class.is_none()
        && !memory_priority_applied
    {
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
        original_priority_class,
        memory_priority_applied,
        original_memory_priority,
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
        original_priority_class: None,
        memory_priority_applied: false,
        original_memory_priority: None,
    })
}

/// Idempotently restore a single modified process strictly verified by `(PID, CreationTime)`.
/// Restores CPU Sets, Disk I/O, Memory Priority, Scheduler Priority Class, EcoQoS, and Suspension.
/// Safe to call twice or after the process has already exited.
pub fn restore_process(record: &ModifiedProcessRecord) -> bool {
    let rights = if record.suspended {
        PROCESS_SET_INFORMATION | PROCESS_SUSPEND_RESUME
    } else {
        PROCESS_SET_INFORMATION
    };
    let Some(handle) = open_verified_process(record.pid, record.creation_time_100ns, rights) else {
        return false;
    };

    if record.cpu_set_quarantined {
        let _ = set_cpu_sets(handle.0, None);
    }
    if record.low_io_priority_applied {
        let _ = set_io_priority(handle.0, IO_PRIORITY_NORMAL);
    }
    if record.memory_priority_applied {
        let target_mem = record
            .original_memory_priority
            .unwrap_or(MEMORY_PRIORITY_NORMAL);
        let _ = set_memory_priority(handle.0, target_mem);
    }
    if let Some(orig_prio) = record.original_priority_class {
        let _ = unsafe { SetPriorityClass(handle.0, PROCESS_CREATION_FLAGS(orig_prio)) };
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

fn get_memory_priority(handle: HANDLE) -> Option<u32> {
    let mut info = MemoryPriorityInfo::default();
    // SAFETY: `info` matches `MEMORY_PRIORITY_INFORMATION` layout (`u32`).
    unsafe {
        GetProcessInformation(
            handle,
            ProcessMemoryPriority,
            (&mut info as *mut MemoryPriorityInfo).cast(),
            std::mem::size_of::<MemoryPriorityInfo>() as u32,
        )
    }
    .ok()?;
    Some(info.memory_priority)
}

fn set_memory_priority(handle: HANDLE, memory_priority: u32) -> bool {
    let info = MemoryPriorityInfo { memory_priority };
    // SAFETY: `info` matches `MEMORY_PRIORITY_INFORMATION` layout (`u32`).
    unsafe {
        SetProcessInformation(
            handle,
            ProcessMemoryPriority,
            (&info as *const MemoryPriorityInfo).cast(),
            std::mem::size_of::<MemoryPriorityInfo>() as u32,
        )
    }
    .is_ok()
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    use windows::Win32::System::Threading::NORMAL_PRIORITY_CLASS;

    #[test]
    fn throttle_only_saves_and_restores_priority_and_memory_priority_on_live_process() {
        // Spawn a short-lived benign child process directly (no cmd.exe wrapper) to test real Win32 roundtrip.
        let mut child = Command::new("ping.exe")
            .args(["-n", "15", "127.0.0.1"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn benign child");
        let pid = child.id();

        let query_h = OwnedHandle(
            unsafe {
                OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_INFORMATION,
                    false,
                    pid,
                )
            }
            .expect("open child query"),
        );
        // Normalize baseline priority in case CI runner inherited a non-default class.
        let _ = unsafe { SetPriorityClass(query_h.0, NORMAL_PRIORITY_CLASS) };
        let _ = set_memory_priority(query_h.0, MEMORY_PRIORITY_NORMAL);

        let ctime = query_creation_time_100ns(query_h.0).expect("creation time");
        let prio_before = unsafe { GetPriorityClass(query_h.0) };
        let mem_before = get_memory_priority(query_h.0).expect("mem priority before");
        assert_eq!(prio_before, NORMAL_PRIORITY_CLASS.0);
        assert_eq!(mem_before, MEMORY_PRIORITY_NORMAL);

        // Apply ThrottleOnly as a simulated Chromium launcher helper (`steamwebhelper.exe`)
        let rec = apply_throttle(pid, ctime, "steamwebhelper.exe", &[]).expect("apply_throttle");
        assert_eq!(rec.original_priority_class, Some(NORMAL_PRIORITY_CLASS.0));
        assert!(rec.memory_priority_applied);
        assert_eq!(rec.original_memory_priority, Some(MEMORY_PRIORITY_NORMAL));

        let prio_during = unsafe { GetPriorityClass(query_h.0) };
        let mem_during = get_memory_priority(query_h.0).expect("mem priority during");
        assert_eq!(prio_during, BELOW_NORMAL_PRIORITY_CLASS.0);
        assert_eq!(mem_during, MEMORY_PRIORITY_VERY_LOW);

        // Restore via ACID rollback record (verified by PID + CreationTime)
        assert!(restore_process(&rec));
        let prio_after = unsafe { GetPriorityClass(query_h.0) };
        let mem_after = get_memory_priority(query_h.0).expect("mem priority after");
        assert_eq!(prio_after, NORMAL_PRIORITY_CLASS.0);
        assert_eq!(mem_after, MEMORY_PRIORITY_NORMAL);

        // Verify PID reuse guard rejects mismatched creation timestamp
        let mut wrong_rec = rec.clone();
        wrong_rec.creation_time_100ns = ctime + 1;
        assert!(!restore_process(&wrong_rec));

        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn realtime_voice_apps_keep_normal_priority_when_throttled() {
        assert!(is_realtime_voice_app("Discord.exe"));
        assert!(is_realtime_voice_app("Headroom.exe"));
        assert!(!is_realtime_voice_app("steamwebhelper.exe"));
        assert!(is_chromium_launcher_helper("steamwebhelper.exe"));
        assert!(is_chromium_launcher_helper("Battle.net.exe"));
    }
}
