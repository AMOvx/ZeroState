//! Startup token privilege escalation for `ZeroStateDaemon.exe` and `ZeroStateGuard.exe`.
//!
//! Enables:
//! - `SeDebugPrivilege` (cross-session EcoQoS / CPU Set / suspension control)
//! - `SeProfileSingleProcessPrivilege` (Standby Memory List purge)
//! - `SeIncreaseBasePriorityPrivilege` (clean scheduler transitions)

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

const REQUIRED_PRIVILEGES: &[&str] = &[
    "SeDebugPrivilege",
    "SeProfileSingleProcessPrivilege",
    "SeIncreaseBasePriorityPrivilege",
];

/// Best-effort enablement of administrative privileges on the current process token.
/// Returns the list of privileges successfully enabled.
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
            debug!(privilege = priv_name, "Enabled Windows token privilege");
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
    if unsafe { LookupPrivilegeValueW(PCWSTR::null(), PCWSTR(wide.as_ptr()), &mut luid) }.is_err()
    {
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
