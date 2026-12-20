//! Safe RAII-wrapped Win32 OS resource actuators & ACID transactional rollback engine
//! shared identically between `ZeroStateDaemon.exe` and `ZeroStateGuard.exe`.

pub mod diagnostics;
pub mod mem_purge;
pub mod os_env;
pub mod privileges;
pub mod proc_control;
pub mod rollback;
pub mod telemetry;
pub mod vram_reclaim;
pub mod wfp_firewall;
pub mod wifi_control;

use windows::Win32::Foundation::{CloseHandle, HANDLE};

/// RAII wrapper around a Win32 `HANDLE` guaranteeing deterministic `CloseHandle` on drop.
pub struct OwnedHandle(pub HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` is an exclusively owned valid Win32 handle.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}
