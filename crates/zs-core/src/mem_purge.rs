//! Smart Memory Reclaim v2 (Update #4).
//!
//! - `K32EmptyWorkingSet` flushes idle working-set pages of frozen apps.
//! - `MemoryPurgeStandbyList` (Cmd 4) runs ONCE at `ARMING` before game asset load.
//! - `MemoryPurgeLowPriorityStandbyList` (Cmd 5) runs ONLY if Free RAM drops below 5%
//!   mid-session so hot game textures & shaders stay cached in standby RAM!

use std::ffi::c_void;
use std::sync::OnceLock;
use tracing::{debug, info, warn};
use windows::core::PCSTR;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
use windows::Win32::System::ProcessStatus::K32EmptyWorkingSet;
use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

/// `SystemMemoryListInformation = 80` in `ntdll!NtSetSystemInformation`.
const SYSTEM_MEMORY_LIST_INFORMATION: u32 = 80;
/// Empty working sets across all user/system processes cleanly (`cmd = 2`).
const MEMORY_EMPTY_WORKING_SETS: u32 = 2;
/// Flush modified page list to backing store (`cmd = 3`).
const MEMORY_FLUSH_MODIFIED_LIST: u32 = 3;
/// Full standby list purge (used at `ARMING` and on-demand `DeepCleanNow`, `cmd = 4`).
const MEMORY_PURGE_STANDBY_LIST: u32 = 4;
/// Low-priority standby purge (preserves hot game pages during mid-session low-RAM fallback, `cmd = 5`).
const MEMORY_PURGE_LOW_PRIORITY_STANDBY_LIST: u32 = 5;

type NtSetSystemInformationFn = unsafe extern "system" fn(u32, *const c_void, u32) -> i32;

static NT_SET_SYS_INFO: OnceLock<Option<NtSetSystemInformationFn>> = OnceLock::new();

fn nt_set_system_information() -> Option<NtSetSystemInformationFn> {
    *NT_SET_SYS_INFO.get_or_init(|| {
        // SAFETY: `ntdll.dll` is loaded in every process.
        let hmod = unsafe { GetModuleHandleA(PCSTR(c"ntdll.dll".as_ptr().cast())) }.ok()?;
        // SAFETY: Standard Windows NT export signature for `NtSetSystemInformation`.
        unsafe {
            GetProcAddress(hmod, PCSTR(c"NtSetSystemInformation".as_ptr().cast()))
                .map(|f| std::mem::transmute::<_, NtSetSystemInformationFn>(f))
        }
    })
}

/// Snapshot of system physical memory (in MB).
#[derive(Debug, Clone, Copy, Default)]
pub struct MemorySnapshotMb {
    pub total_physical_mb: u64,
    pub available_physical_mb: u64,
    pub memory_load_percent: u32,
}

impl MemorySnapshotMb {
    /// Returns true if available physical RAM is below the 5% emergency threshold.
    pub fn is_critically_low(&self) -> bool {
        self.total_physical_mb > 0
            && (self.available_physical_mb * 100) / self.total_physical_mb < 5
    }
}

/// Query current physical RAM status via `GlobalMemoryStatusEx`.
pub fn query_memory_snapshot() -> MemorySnapshotMb {
    let mut status = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // SAFETY: `status.dwLength` is initialized to the exact struct size.
    if unsafe { GlobalMemoryStatusEx(&mut status) }.is_ok() {
        MemorySnapshotMb {
            total_physical_mb: status.ullTotalPhys / (1024 * 1024),
            available_physical_mb: status.ullAvailPhys / (1024 * 1024),
            memory_load_percent: status.dwMemoryLoad,
        }
    } else {
        MemorySnapshotMb::default()
    }
}

/// Trim physical working set of a process handle (`PROCESS_SET_QUOTA | PROCESS_QUERY_LIMITED_INFORMATION`).
pub fn empty_working_set_handle(handle: HANDLE) -> bool {
    // SAFETY: Caller passes a valid process handle opened with `PROCESS_SET_QUOTA`.
    unsafe { K32EmptyWorkingSet(handle) }.as_bool()
}

/// Execute the full 3-stage kernel memory reclaim (EmptyWorkingSets -> FlushModified -> PurgeStandby).
/// Requires `SeProfileSingleProcessPrivilege` (enabled automatically under SYSTEM service / Admin).
pub fn purge_all_safe_memory() -> bool {
    let ws = invoke_memory_list_command(MEMORY_EMPTY_WORKING_SETS);
    let mod_flush = invoke_memory_list_command(MEMORY_FLUSH_MODIFIED_LIST);
    let standby = invoke_memory_list_command(MEMORY_PURGE_STANDBY_LIST);
    if ws || standby {
        info!(
            working_sets = ws,
            modified_flush = mod_flush,
            standby_purge = standby,
            "Executed 3-stage kernel memory reclaim"
        );
        true
    } else {
        debug!("Kernel memory reclaim skipped (requires SeProfileSingleProcessPrivilege / Admin)");
        false
    }
}

/// Purge the full Standby Memory List ONCE at `ARMING` time.
/// Requires `SeProfileSingleProcessPrivilege` (enabled via `privileges::enable_daemon_privileges`).
pub fn purge_standby_list_arm() -> bool {
    purge_all_safe_memory()
}

/// Mid-session gentle purge: only clears low-priority standby pages if Free RAM drops below 5%,
/// keeping hot game textures and shader caches intact.
pub fn purge_low_priority_standby_if_needed() -> bool {
    let snap = query_memory_snapshot();
    if !snap.is_critically_low() {
        return false;
    }
    warn!(
        avail_mb = snap.available_physical_mb,
        total_mb = snap.total_physical_mb,
        "Free RAM below 5% threshold — executing low-priority standby purge"
    );
    invoke_memory_list_command(MEMORY_PURGE_LOW_PRIORITY_STANDBY_LIST)
}

fn invoke_memory_list_command(command: u32) -> bool {
    let Some(func) = nt_set_system_information() else {
        return false;
    };
    // SAFETY: `command` is a valid `SYSTEM_MEMORY_LIST_COMMAND` (`u32`) for class 80.
    let status = unsafe {
        func(
            SYSTEM_MEMORY_LIST_INFORMATION,
            (&command as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        )
    };
    status == 0
}
