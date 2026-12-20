//! Minimal Least-Privilege Startup Token Configuration for `ZeroStateCore.exe` (v2.0 Anti-Cheat Safe).
//!
//! HARD ANTI-CHEAT LAW:
//! - NEVER enables `SeDebugPrivilege`! ZeroState strictly operates on non-critical user-session
//!   background bloat apps and safe Windows services — never elevated/PPL/game/anti-cheat processes.
//! - Enables only:
//!   - `SeProfileSingleProcessPrivilege` (strictly for safe low-priority standby cache hygiene when idle)
//!   - `SeIncreaseBasePriorityPrivilege` (clean scheduler transitions on non-protected background apps)

use crate::OwnedHandle;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use tracing::{debug, warn};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{HANDLE, LUID};
use windows::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

pub const REQUIRED_PRIVILEGES: &[&str] = &[
    "SeProfileSingleProcessPrivilege",
    "SeIncreaseBasePriorityPrivilege",
];

/// Best-effort enablement of minimal non-debug privileges on the current process token.
/// Explicitly NEVER enables `SeDebugPrivilege`.
pub fn enable_daemon_privileges() -> Vec<String> {
    let mut token = HANDLE::default();
    // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `token` is a valid out pointer.
    let ok = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    };
    if ok.is_err() {
        warn!("OpenProcessToken failed; running without elevated token adjustments");
        return Vec::new();
    }
    let token_guard = OwnedHandle(token);

    let mut enabled = Vec::new();
    for &priv_name in REQUIRED_PRIVILEGES {
        if enable_single_privilege(token_guard.0, priv_name) {
            debug!(
                privilege = priv_name,
                "Enabled minimal Windows token privilege"
            );
            enabled.push(priv_name.to_string());
        } else {
            debug!(
                privilege = priv_name,
                "Privilege not held by current token (expected if not elevated/SYSTEM)"
            );
        }
    }
    enabled
}

fn enable_single_privilege(token: HANDLE, name: &str) -> bool {
    let mut wide: Vec<u16> = OsStr::new(name).encode_wide().collect();
    wide.push(0);

    let mut luid = LUID::default();
    // SAFETY: `wide` is NUL-terminated UTF-16 and `luid` is stack-allocated.
    if unsafe { LookupPrivilegeValueW(PCWSTR::null(), PCWSTR(wide.as_ptr()), &mut luid) }.is_err() {
        return false;
    }

    let tp = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };

    // SAFETY: `token` is a valid process token handle and `tp` is initialized with PrivilegeCount = 1.
    unsafe { AdjustTokenPrivileges(token, false, Some(&tp), 0, None, None) }.is_ok()
        && windows::core::Error::from_win32().code().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn se_debug_privilege_is_strictly_forbidden() {
        assert!(
            !REQUIRED_PRIVILEGES
                .iter()
                .any(|p| p.eq_ignore_ascii_case("SeDebugPrivilege")),
            "ZeroState v2.0 must NEVER request SeDebugPrivilege"
        );
    }
}
