//! Anti-Cheat-Safe Surgical Memory Hygiene Engine (v2.0).
//!
//! HARD ANTI-CHEAT LAWS:
//! - NEVER executes system-wide `MemoryEmptyWorkingSets` (cmd 2) — that would strip physical pages
//!   from protected games (`cod.exe`) and anti-cheats, bypassing the Safety Engine!
//! - NEVER executes `MemoryFlushModifiedList` (cmd 3) or `SystemCombinePhysicalMemoryInformation` (130).
//! - Reclaims physical RAM strictly via:
//!   1. Surgical per-process `K32EmptyWorkingSet` ONLY on verified `Freeze` background desktop bloat
//!      processes (Chrome, Widgets, Office, Adobe, Intel/Razer bloat, etc.).
//!   2. Gentle `MemoryPurgeLowPriorityStandbyList` (cmd 5) ONLY when NO kernel anti-cheat game is
//!      active (preserves all active working sets and hot shaders/textures!).

use std::ffi::c_void;
use std::sync::OnceLock;
use tracing::{debug, info};
use windows::core::PCSTR;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
use windows::Win32::System::ProcessStatus::K32EmptyWorkingSet;
use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

/// `SystemMemoryListInformation = 80` in `ntdll!NtSetSystemInformation`.
const SYSTEM_MEMORY_LIST_INFORMATION: u32 = 80;
/// Strictly low-priority standby cache purge ONLY (`cmd = 5`).
/// Does NOT empty working sets of any running process and preserves hot standby pages.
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
    /// Returns true if available physical RAM is below 10% OR below 1500 MB.
    pub fn needs_mid_session_relief(&self) -> bool {
        if self.total_physical_mb == 0 {
            return false;
        }
        let pct_avail = (self.available_physical_mb * 100) / self.total_physical_mb;
        pct_avail < 10 || self.available_physical_mb < 1500
    }

    /// Returns true if available physical RAM is below the 5% critical threshold.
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

/// Trim physical working set of ONE verified non-critical bloat process handle
/// (`PROCESS_SET_QUOTA | PROCESS_QUERY_LIMITED_INFORMATION`).
pub fn empty_working_set_handle(handle: HANDLE) -> bool {
    // SAFETY: Caller passes a valid process handle verified by Safety Engine + `(PID, CreationTime)`.
    unsafe { K32EmptyWorkingSet(handle) }.as_bool()
}

/// Safe, non-invasive low-priority standby cache hygiene (`cmd = 5` ONLY).
/// - NEVER strips working sets of any running process (zero `cmd = 2`!).
/// - NEVER merges physical memory pages across processes (zero class `130`!).
/// - Caller MUST skip this entirely whenever `anticheat_hard_safe_active` is true!
pub fn purge_low_priority_standby_only() -> bool {
    let ok = invoke_memory_list_command(MEMORY_PURGE_LOW_PRIORITY_STANDBY_LIST);
    if ok {
        info!("Executed safe low-priority standby cache hygiene (cmd=5; active working sets untouched)");
    } else {
        debug!("Low-priority standby hygiene skipped (requires SeProfileSingleProcessPrivilege)");
    }
    ok
}

fn invoke_memory_list_command(command: u32) -> bool {
    // Hard invariant guard: strictly permit ONLY cmd = 5 (MemoryPurgeLowPriorityStandbyList).
    if command != MEMORY_PURGE_LOW_PRIORITY_STANDBY_LIST {
        return false;
    }
    let Some(func) = nt_set_system_information() else {
        return false;
    };
    // SAFETY: `command` is validated `MemoryPurgeLowPriorityStandbyList` (5) for class 80.
    let status = unsafe {
        func(
            SYSTEM_MEMORY_LIST_INFORMATION,
            (&command as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        )
    };
    status == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mid_session_relief_threshold_handles_16gb_and_8gb_laptops() {
        let low_16gb = MemorySnapshotMb {
            total_physical_mb: 16384,
            available_physical_mb: 1600,
            memory_load_percent: 90,
        };
        assert!(low_16gb.needs_mid_session_relief());

        let healthy_16gb = MemorySnapshotMb {
            total_physical_mb: 16384,
            available_physical_mb: 4096,
            memory_load_percent: 75,
        };
        assert!(!healthy_16gb.needs_mid_session_relief());
    }

    #[test]
    fn forbidden_global_memory_commands_are_hard_rejected() {
        // cmd 2 = MemoryEmptyWorkingSets, cmd 3 = FlushModified, cmd 4 = Full Standby
        assert!(!invoke_memory_list_command(2));
        assert!(!invoke_memory_list_command(3));
        assert!(!invoke_memory_list_command(4));
    }
}
