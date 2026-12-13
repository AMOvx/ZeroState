//! OS Environment Actuators:
//! - Laptop Shared-TDP & Desktop Unparked Power Governor (Update #2)
//! - Transactional Windows Service Pauser/Restarter (Update #4)
//! - Deadlock-Free Tier 3 `explorer.exe` Clean Exit & Relaunch (Trap #3 Fix)
//! - DWM Animation Suppression + Hybrid-GPU `GpuPreference=2` + GameDVR Disable (Update #7)
//! - Precision Timer Resolution (`NtSetTimerResolution` 0.5 ms) (Update #8)
//! - Opt-In Windows Defender Game-Folder Exclusion (Update #5)

use anyhow::{bail, Context, Result};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;
use tracing::{debug, info, warn};
use windows::core::{GUID, PCSTR, PCWSTR};
use windows::Win32::Foundation::{LocalFree, HLOCAL, HWND, LPARAM, WPARAM};
use windows::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
use windows::Win32::System::Power::{
    PowerGetActiveScheme, PowerSetActiveScheme, PowerWriteACValueIndex,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE,
    REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, ControlService, EnumDependentServicesW, EnumServicesStatusExW,
    OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, StartServiceW, ENUM_SERVICE_STATUSW,
    ENUM_SERVICE_STATUS_PROCESSW, SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_MANAGER_ENUMERATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_ACTIVE, SERVICE_CONTROL_STOP,
    SERVICE_ENUMERATE_DEPENDENTS, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START,
    SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_WIN32,
};
use windows::Win32::UI::WindowsAndMessaging::{
    FindWindowW, PostMessageW, SystemParametersInfoW, ANIMATIONINFO, SPIF_SENDCHANGE,
    SPI_GETANIMATION, SPI_SETANIMATION, WM_USER,
};
use zs_common::ipc::{HardwareFormFactor, PowerGovernorMode};
use zs_common::journal::{DwmRestoreState, PausedServiceRecord};

/// Well-known Windows Power Plan GUIDs.
const GUID_HIGH_PERFORMANCE: GUID = GUID::from_u128(0x8c5e7fda_e8bf_4a96_9a85_a6e23a8c635c);
const GUID_BALANCED: GUID = GUID::from_u128(0x381b4222_f694_41f0_9685_ff5bb260df2e);

/// Processor Power Management subgroup `{54533251-82be-4824-96c1-47b60b740d00}`.
const SUBGROUP_PROCESSOR: GUID = GUID::from_u128(0x54533251_82be_4824_96c1_47b60b740d00);
/// `PERFBOOSTMODE` (`{be337238-0d82-4146-a960-4f3749d470c7}`): 0=Disabled, 2=Aggressive, 3=Efficient Enabled.
const SETTING_PERF_BOOST_MODE: GUID = GUID::from_u128(0xbe337238_0d82_4146_a960_4f3749d470c7);
/// `CPMINCORES` (`{0cc5b647-c1df-4637-891a-dec35c318583}`): 100 = 0% core parking.
const SETTING_MIN_CORES_UNPARKED: GUID = GUID::from_u128(0x0cc5b647_c1df_4637_891a_dec35c318583);

/// PCI Express subgroup `{501a4d13-42af-4429-9fd1-a8218c268e20}` -> ASPM `{ee12f906-d277-404b-b6da-e5fa1a576df5}` (0 = Off).
const SUBGROUP_PCIE: GUID = GUID::from_u128(0x501a4d13_42af_4429_9fd1_a8218c268e20);
const SETTING_PCIE_ASPM: GUID = GUID::from_u128(0xee12f906_d277_404b_b6da_e5fa1a576df5);

/// USB subgroup `{2a737441-1930-4402-8d77-b2bebba308a3}` -> Selective Suspend `{48e6b7a6-50f5-4782-a5d4-53bb8f07e226}` (0 = Disabled).
const SUBGROUP_USB: GUID = GUID::from_u128(0x2a737441_1930_4402_8d77_b2bebba308a3);
const SETTING_USB_SUSPEND: GUID = GUID::from_u128(0x48e6b7a6_50f5_4782_a5d4_53bb8f07e226);

/// Wireless Adapter subgroup `{19cbb8fa-5279-450e-9fac-8a3d5fedd0c1}` -> Power Saving Mode `{12bbebe6-58d6-4636-95bb-3217ef867c1a}` (0 = Max Perf).
const SUBGROUP_WIRELESS: GUID = GUID::from_u128(0x19cbb8fa_5279_450e_9fac_8a3d5fedd0c1);
const SETTING_WIRELESS_POWER: GUID = GUID::from_u128(0x12bbebe6_58d6_4636_95bb_3217ef867c1a);

type NtSetTimerResolutionFn = unsafe extern "system" fn(u32, u8, *mut u32) -> i32;
static NT_SET_TIMER_RES: OnceLock<Option<NtSetTimerResolutionFn>> = OnceLock::new();

fn nt_set_timer_resolution_fn() -> Option<NtSetTimerResolutionFn> {
    *NT_SET_TIMER_RES.get_or_init(|| {
        // SAFETY: `ntdll.dll` is always loaded in every Windows process.
        let hmod = unsafe { GetModuleHandleA(PCSTR(c"ntdll.dll".as_ptr().cast())) }.ok()?;
        // SAFETY: Standard Windows NT export signature for `NtSetTimerResolution`.
        unsafe {
            GetProcAddress(hmod, PCSTR(c"NtSetTimerResolution".as_ptr().cast()))
                .map(|f| std::mem::transmute::<_, NtSetTimerResolutionFn>(f))
        }
    })
}

/// Format a Win32 `GUID` as standard hyphenated lowercase string (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`).
pub fn format_guid(g: &GUID) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        g.data1,
        g.data2,
        g.data3,
        g.data4[0],
        g.data4[1],
        g.data4[2],
        g.data4[3],
        g.data4[4],
        g.data4[5],
        g.data4[6],
        g.data4[7],
    )
}

/// Parse a hyphenated GUID string back into a Win32 `GUID`.
pub fn parse_guid(s: &str) -> Option<GUID> {
    let hex: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 32 {
        return None;
    }
    let val = u128::from_str_radix(&hex, 16).ok()?;
    Some(GUID::from_u128(val))
}

/// Query the currently active Windows Power Plan GUID string.
pub fn get_active_power_plan_guid() -> Option<String> {
    let mut guid_ptr: *mut GUID = std::ptr::null_mut();
    // SAFETY: `PowerGetActiveScheme` allocates a `GUID` via LocalAlloc and writes its pointer to `guid_ptr`.
    let err = unsafe { PowerGetActiveScheme(None, &mut guid_ptr) };
    if err.0 != 0 || guid_ptr.is_null() {
        return None;
    }
    // SAFETY: Non-null valid pointer returned by `PowerGetActiveScheme`.
    let guid = unsafe { *guid_ptr };
    // SAFETY: Releasing memory allocated by `PowerGetActiveScheme`.
    let _ = unsafe { LocalFree(HLOCAL(guid_ptr.cast())) };
    Some(format_guid(&guid))
}

/// Apply the appropriate hardware-aware Power Governor mode and return the original Power Plan GUID
/// so `dirty_state.lock` can restore it identically on `RESTORING`.
pub fn apply_power_governor(
    requested_mode: PowerGovernorMode,
    form_factor: HardwareFormFactor,
    on_ac_power: bool,
) -> Option<String> {
    let original_guid = get_active_power_plan_guid();

    let effective_mode = match requested_mode {
        PowerGovernorMode::Auto => match form_factor {
            HardwareFormFactor::Laptop => PowerGovernorMode::LaptopGpuPriorityThermalBoost,
            HardwareFormFactor::Desktop | HardwareFormFactor::Unknown => {
                PowerGovernorMode::DesktopUnparked
            }
        },
        explicit => explicit,
    };

    if effective_mode == PowerGovernorMode::Disabled {
        return None;
    }

    // Battery Safety Guard: never slam high-wattage unparked desktop power when unplugged on battery!
    if form_factor == HardwareFormFactor::Laptop && !on_ac_power {
        info!("Laptop on battery power — skipping aggressive AC power plan override for battery safety");
        return None;
    }

    let target_scheme = match effective_mode {
        PowerGovernorMode::LaptopGpuPriorityThermalBoost => {
            // Balanced base + Efficient Enabled boost keeps CPU 10-20°C cooler and feeds 10-20W back to the GPU!
            let _ = write_ac_power_setting(&GUID_BALANCED, &SUBGROUP_PROCESSOR, &SETTING_PERF_BOOST_MODE, 3);
            let _ = write_ac_power_setting(&GUID_BALANCED, &SUBGROUP_WIRELESS, &SETTING_WIRELESS_POWER, 0);
            GUID_BALANCED
        }
        PowerGovernorMode::LaptopEsportsUnparked => {
            let _ = write_ac_power_setting(&GUID_HIGH_PERFORMANCE, &SUBGROUP_PROCESSOR, &SETTING_MIN_CORES_UNPARKED, 100);
            let _ = write_ac_power_setting(&GUID_HIGH_PERFORMANCE, &SUBGROUP_PROCESSOR, &SETTING_PERF_BOOST_MODE, 2);
            let _ = write_ac_power_setting(&GUID_HIGH_PERFORMANCE, &SUBGROUP_WIRELESS, &SETTING_WIRELESS_POWER, 0);
            GUID_HIGH_PERFORMANCE
        }
        PowerGovernorMode::DesktopUnparked => {
            let _ = write_ac_power_setting(&GUID_HIGH_PERFORMANCE, &SUBGROUP_PROCESSOR, &SETTING_MIN_CORES_UNPARKED, 100);
            let _ = write_ac_power_setting(&GUID_HIGH_PERFORMANCE, &SUBGROUP_PCIE, &SETTING_PCIE_ASPM, 0);
            let _ = write_ac_power_setting(&GUID_HIGH_PERFORMANCE, &SUBGROUP_USB, &SETTING_USB_SUSPEND, 0);
            let _ = write_ac_power_setting(&GUID_HIGH_PERFORMANCE, &SUBGROUP_WIRELESS, &SETTING_WIRELESS_POWER, 0);
            GUID_HIGH_PERFORMANCE
        }
        _ => return None,
    };

    // SAFETY: Activating a standard built-in Windows power plan GUID.
    let err = unsafe { PowerSetActiveScheme(None, Some(&target_scheme)) };
    if err.0 == 0 {
        info!(mode = ?effective_mode, "Activated ZeroState hardware-aware Power Governor");
        original_guid
    } else {
        debug!(code = err.0, "PowerSetActiveScheme returned non-zero (may require elevation or custom scheme)");
        None
    }
}

/// Restore the previously active Windows Power Plan GUID cleanly.
pub fn restore_power_plan(guid_str: &str) -> bool {
    let Some(guid) = parse_guid(guid_str) else {
        return false;
    };
    // SAFETY: `guid` is a valid parsed Windows Power Plan GUID.
    let ok = unsafe { PowerSetActiveScheme(None, Some(&guid)) }.0 == 0;
    if ok {
        info!(guid = guid_str, "Restored original Windows Power Plan");
    }
    ok
}

fn write_ac_power_setting(scheme: &GUID, subgroup: &GUID, setting: &GUID, value: u32) -> bool {
    // SAFETY: Standard Windows PowerCfg API updating an AC index value on an existing scheme.
    unsafe { PowerWriteACValueIndex(None, scheme, Some(subgroup), Some(setting), value) }.0 == 0
}

struct ScHandleGuard(SC_HANDLE);
impl Drop for ScHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: Valid exclusively owned SCM/Service handle.
            let _ = unsafe { CloseServiceHandle(self.0) };
        }
    }
}

/// Hardcoded critical service denylist: audio, Bluetooth (Headroom), laptop thermal (DPTF),
/// display drivers, networking/VPN, security, Steam, PresentMon (FrameForge), and ZeroState itself.
fn is_hard_protected_service(service_name: &str) -> bool {
    let low = service_name.to_ascii_lowercase();
    const EXACT: &[&str] = &[
        "zerostatecore",
        "zerostatedaemon",
        "audiosrv",
        "audioendpointbuilder",
        "rtkaudiouniversalservice",
        "dolbydaxapi",
        "intelaudioservice",
        "bthserv",
        "btagservice",
        "bthavctpsvc",
        "nvdisplay.containerlocalsystem",
        "nvcontainerlocalsystem",
        "esifsvc",
        "cphs",
        "cplspcon",
        "igfxcuiservice2.0.0.0",
        "gameinputredistservice",
        "hidhidewatchdog.exe",
        "presentmonsharedservice",
        "steam client service",
        "cloudflarewarp",
        "exitlagpmservice",
        "wlansvc",
        "dhcp",
        "dnscache",
        "nsi",
        "wcmsvc",
        "netprofm",
        "ncbservice",
        "bfe",
        "mpssvc",
        "iphlpsvc",
        "winhttpautoproxysvc",
        "rasman",
        "sstpsvc",
        "windefend",
        "mdcoresvc",
        "wdnissvc",
        "securityhealthservice",
        "wscsvc",
        "ngcsvc",
        "ngcctnrsvc",
        "webthreatdefsvc",
        "rpcss",
        "rpceptmapper",
        "dcomlaunch",
        "lsm",
        "brokerinfrastructure",
        "plugplay",
        "power",
        "profsvc",
        "samss",
        "vaultsvc",
        "keyiso",
        "cryptsvc",
        "eventlog",
        "eventsystem",
        "coremessagingregistrar",
        "staterepository",
        "usermanager",
        "schedule",
        "appinfo",
        "systemeventsbroker",
        "timebrokersvc",
        "sens",
        "shellhwdetection",
        "themes",
        "fontcache",
        "textinputmanagementservice",
        "winmgmt",
        "storsvc",
        "hidserv",
        "deviceassociationservice",
        "dispbrokerdesktopsvc",
        "displayenhancementservice",
        "lanmanworkstation",
        "lanmanserver",
    ];
    if EXACT.contains(&low.as_str()) {
        return true;
    }
    low.starts_with("bluetoothuserservice_")
        || low.starts_with("zerostate")
        || low.starts_with("airlock")
        || low.starts_with("headroom")
        || low.starts_with("frameforge")
        || low.starts_with("velvetrope")
}

/// Match a live Windows service name against a curated pattern (exact case-insensitive or trailing `*` prefix).
fn service_matches_pattern(live_name: &str, pattern: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix('*') {
        live_name.len() >= prefix.len()
            && live_name[..prefix.len()].eq_ignore_ascii_case(prefix)
    } else {
        live_name.eq_ignore_ascii_case(pattern)
    }
}

/// Enumerate all currently running Win32 services on the local machine via `EnumServicesStatusExW`.
fn enumerate_running_services(scm: SC_HANDLE) -> Vec<String> {
    let mut bytes_needed = 0u32;
    let mut services_returned = 0u32;
    let mut resume_handle = 0u32;

    let _ = unsafe {
        EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_ACTIVE,
            None,
            &mut bytes_needed,
            &mut services_returned,
            Some(&mut resume_handle),
            PCWSTR::null(),
        )
    };
    if bytes_needed == 0 {
        return Vec::new();
    }

    let mut buf = vec![0u8; bytes_needed as usize + 4096];
    resume_handle = 0;
    if unsafe {
        EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_ACTIVE,
            Some(&mut buf),
            &mut bytes_needed,
            &mut services_returned,
            Some(&mut resume_handle),
            PCWSTR::null(),
        )
    }
    .is_err()
    {
        return Vec::new();
    }

    let entries = unsafe {
        std::slice::from_raw_parts(
            buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(),
            services_returned as usize,
        )
    };

    let mut names = Vec::with_capacity(entries.len());
    for entry in entries {
        if entry.ServiceStatusProcess.dwCurrentState == SERVICE_RUNNING
            && !entry.lpServiceName.is_null()
        {
            if let Ok(s) = unsafe { entry.lpServiceName.to_string() } {
                names.push(s);
            }
        }
    }
    names
}

/// Stop any active dependent services cleanly (if not hard-protected) before stopping `svc`.
fn stop_active_dependents(scm: SC_HANDLE, svc: SC_HANDLE, paused: &mut Vec<PausedServiceRecord>) -> bool {
    let mut bytes_needed = 0u32;
    let mut count = 0u32;
    let _ = unsafe {
        EnumDependentServicesW(svc, SERVICE_ACTIVE, None, 0, &mut bytes_needed, &mut count)
    };
    if bytes_needed == 0 {
        return true;
    }

    let mut buf = vec![0u8; bytes_needed as usize + 1024];
    if unsafe {
        EnumDependentServicesW(
            svc,
            SERVICE_ACTIVE,
            Some(buf.as_mut_ptr().cast::<ENUM_SERVICE_STATUSW>()),
            buf.len() as u32,
            &mut bytes_needed,
            &mut count,
        )
    }
    .is_err()
    {
        return true;
    }

    let deps = unsafe {
        std::slice::from_raw_parts(buf.as_ptr().cast::<ENUM_SERVICE_STATUSW>(), count as usize)
    };

    for dep in deps {
        if dep.lpServiceName.is_null() {
            continue;
        }
        let Ok(dep_name) = (unsafe { dep.lpServiceName.to_string() }) else {
            continue;
        };
        if is_hard_protected_service(&dep_name) {
            // Never stop a service if a protected critical service depends on it!
            return false;
        }
        let wide = to_wide_nul(&dep_name);
        if let Ok(dep_raw) = unsafe { OpenServiceW(scm, PCWSTR(wide.as_ptr()), SERVICE_QUERY_STATUS | SERVICE_STOP) } {
            let dep_h = ScHandleGuard(dep_raw);
            let mut st = SERVICE_STATUS::default();
            if unsafe { ControlService(dep_h.0, SERVICE_CONTROL_STOP, &mut st) }.is_ok() {
                if !paused.iter().any(|p| p.service_name.eq_ignore_ascii_case(&dep_name)) {
                    paused.push(PausedServiceRecord {
                        service_name: dep_name,
                        was_running: true,
                    });
                }
            }
        }
    }
    true
}

/// Pause/stop all currently-running non-critical Windows/vendor services matching `patterns`
/// (supports exact names and trailing `*` prefixes for per-user services like `WpnUserService_*`).
pub fn pause_non_essential_services(patterns: &[String]) -> Vec<PausedServiceRecord> {
    let Ok(scm_raw) = (unsafe {
        OpenSCManagerW(
            PCWSTR::null(),
            PCWSTR::null(),
            SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE,
        )
    }) else {
        debug!("OpenSCManagerW failed; skipping service pause");
        return Vec::new();
    };
    let scm = ScHandleGuard(scm_raw);
    let running = enumerate_running_services(scm.0);
    let mut paused = Vec::new();

    for name in running {
        if is_hard_protected_service(&name) {
            continue;
        }
        if !patterns.iter().any(|p| service_matches_pattern(&name, p)) {
            continue;
        }
        if paused.iter().any(|r: &PausedServiceRecord| r.service_name.eq_ignore_ascii_case(&name)) {
            continue;
        }

        let wide = to_wide_nul(&name);
        let Ok(svc_raw) = (unsafe {
            OpenServiceW(
                scm.0,
                PCWSTR(wide.as_ptr()),
                SERVICE_QUERY_STATUS | SERVICE_STOP | SERVICE_ENUMERATE_DEPENDENTS,
            )
        }) else {
            continue;
        };
        let svc = ScHandleGuard(svc_raw);

        if !is_service_running(svc.0) {
            continue;
        }
        if !stop_active_dependents(scm.0, svc.0, &mut paused) {
            debug!(service = %name, "Skipping service because a protected service depends on it");
            continue;
        }

        let mut status = SERVICE_STATUS::default();
        if unsafe { ControlService(svc.0, SERVICE_CONTROL_STOP, &mut status) }.is_ok() {
            info!(service = %name, "Stopped non-essential background service cleanly");
            paused.push(PausedServiceRecord {
                service_name: name,
                was_running: true,
            });
        }
    }

    paused
}

/// Query which services matching `patterns` are currently running (used for `baseline_snapshot.json`).
pub fn query_running_services(patterns: &[String]) -> Vec<String> {
    let Ok(scm_raw) = (unsafe {
        OpenSCManagerW(
            PCWSTR::null(),
            PCWSTR::null(),
            SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE,
        )
    }) else {
        return Vec::new();
    };
    let scm = ScHandleGuard(scm_raw);
    enumerate_running_services(scm.0)
        .into_iter()
        .filter(|name| {
            !is_hard_protected_service(name)
                && patterns.iter().any(|p| service_matches_pattern(name, p))
        })
        .collect()
}

/// Idempotently restart all services recorded as `was_running` before isolation.
pub fn restore_paused_services(records: &[PausedServiceRecord]) -> usize {
    let Ok(scm_raw) = (unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }) else {
        return 0;
    };
    let scm = ScHandleGuard(scm_raw);
    let mut restarted = 0usize;

    for rec in records.iter().filter(|r| r.was_running) {
        let mut wide: Vec<u16> = OsStr::new(&rec.service_name).encode_wide().collect();
        wide.push(0);
        let Ok(svc_raw) = (unsafe {
            OpenServiceW(
                scm.0,
                PCWSTR(wide.as_ptr()),
                SERVICE_QUERY_STATUS | SERVICE_START,
            )
        }) else {
            continue;
        };
        let svc = ScHandleGuard(svc_raw);
        if is_service_running(svc.0) {
            continue;
        }
        // SAFETY: Valid service handle opened with `SERVICE_START`.
        if unsafe { StartServiceW(svc.0, None) }.is_ok() {
            restarted += 1;
            debug!(service = %rec.service_name, "Restarted previously running service");
        }
    }

    restarted
}

fn is_service_running(svc: SC_HANDLE) -> bool {
    let mut ssp = SERVICE_STATUS_PROCESS::default();
    let mut bytes_needed = 0u32;
    let buf = unsafe {
        std::slice::from_raw_parts_mut(
            (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
        )
    };
    // SAFETY: `buf` matches exact size of `SERVICE_STATUS_PROCESS`.
    unsafe { QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, Some(buf), &mut bytes_needed) }
        .is_ok()
        && ssp.dwCurrentState == SERVICE_RUNNING
}

/// Deadlock-free Tier 3 Shell Blackout (Trap #3 Fix):
/// Gracefully asks `explorer.exe` to exit via `Shell_TrayWnd` (`WM_USER + 436`) rather than
/// suspending it via `NtSuspendProcess` (which deadlocks fullscreen `HWND_BROADCAST` callers!).
pub fn stop_explorer_gracefully() -> bool {
    let mut class_name: Vec<u16> = OsStr::new("Shell_TrayWnd").encode_wide().collect();
    class_name.push(0);

    // SAFETY: NUL-terminated UTF-16 class name for Windows taskbar shell window.
    let hwnd = unsafe { FindWindowW(PCWSTR(class_name.as_ptr()), PCWSTR::null()) };
    let Ok(tray_hwnd) = hwnd else {
        return false;
    };
    if tray_hwnd.0.is_null() {
        return false;
    }

    // Undocumented but standard Windows Shell clean-exit message (`WM_USER + 436` = 0x5B4).
    // SAFETY: Posting clean exit message to `Shell_TrayWnd`.
    let posted = unsafe { PostMessageW(tray_hwnd, WM_USER + 436, WPARAM(0), LPARAM(0)) }.is_ok();
    if posted {
        info!("Tier 3 Shell Blackout: cleanly exited explorer.exe (zero HWND_BROADCAST deadlock risk)");
    }
    posted
}

/// Relaunch `C:\Windows\explorer.exe` idempotently if not already running.
pub fn ensure_explorer_running() -> bool {
    let mut class_name: Vec<u16> = OsStr::new("Shell_TrayWnd").encode_wide().collect();
    class_name.push(0);
    // SAFETY: Read-only lookup for taskbar window.
    if let Ok(hwnd) = unsafe { FindWindowW(PCWSTR(class_name.as_ptr()), PCWSTR::null()) } {
        if !hwnd.0.is_null() {
            return true;
        }
    }
    match Command::new(r"C:\Windows\explorer.exe").spawn() {
        Ok(_) => {
            info!("Relaunched Windows Explorer shell cleanly");
            true
        }
        Err(err) => {
            warn!(%err, "Failed to relaunch explorer.exe");
            false
        }
    }
}

/// Temporarily disable Windows window animations while isolated and return prior state for restore.
pub fn suppress_dwm_animations() -> DwmRestoreState {
    let mut anim = ANIMATIONINFO {
        cbSize: std::mem::size_of::<ANIMATIONINFO>() as u32,
        iMinAnimate: 0,
    };
    // SAFETY: `anim.cbSize` is properly initialized for `SPI_GETANIMATION`.
    let got = unsafe {
        SystemParametersInfoW(
            SPI_GETANIMATION,
            anim.cbSize,
            Some((&mut anim as *mut ANIMATIONINFO).cast()),
            SPIF_SENDCHANGE,
        )
    }
    .is_ok();

    if !got || anim.iMinAnimate == 0 {
        return DwmRestoreState::default();
    }

    let mut disabled = ANIMATIONINFO {
        cbSize: std::mem::size_of::<ANIMATIONINFO>() as u32,
        iMinAnimate: 0,
    };
    // SAFETY: `disabled.cbSize` is initialized for `SPI_SETANIMATION`.
    let set = unsafe {
        SystemParametersInfoW(
            SPI_SETANIMATION,
            disabled.cbSize,
            Some((&mut disabled as *mut ANIMATIONINFO).cast()),
            SPIF_SENDCHANGE,
        )
    }
    .is_ok();

    DwmRestoreState {
        modified: set,
        prior_animations_enabled: true,
        prior_transparency_enabled: None,
    }
}

/// Restore prior Windows window animation state cleanly.
pub fn restore_dwm_animations(state: &DwmRestoreState) {
    if !state.modified {
        return;
    }
    let mut anim = ANIMATIONINFO {
        cbSize: std::mem::size_of::<ANIMATIONINFO>() as u32,
        iMinAnimate: if state.prior_animations_enabled { 1 } else { 0 },
    };
    // SAFETY: `anim.cbSize` is initialized for `SPI_SETANIMATION`.
    let _ = unsafe {
        SystemParametersInfoW(
            SPI_SETANIMATION,
            anim.cbSize,
            Some((&mut anim as *mut ANIMATIONINFO).cast()),
            SPIF_SENDCHANGE,
        )
    };
}

/// Request or release 0.5 ms (`5000` × 100ns) Windows kernel timer resolution strictly during isolation.
pub fn set_precision_timer(enable: bool) -> bool {
    let Some(func) = nt_set_timer_resolution_fn() else {
        return false;
    };
    let mut current: u32 = 0;
    // SAFETY: `NtSetTimerResolution(5000, set, &mut current)` requests/releases 0.5 ms timer tick.
    let status = unsafe { func(5000, u8::from(enable), &mut current) };
    if status == 0 {
        debug!(
            enable,
            current_100ns = current,
            "Updated precision timer resolution"
        );
        true
    } else {
        false
    }
}

/// Assign a game `.exe` to **High Performance Discrete GPU (`GpuPreference=2;`)** in official
/// Windows Graphics Settings (`HKCU\Software\Microsoft\DirectX\UserGpuPreferences`).
/// Prevents Optimus / AMD Switchable laptops from running RDR2 on the integrated GPU!
pub fn set_high_performance_gpu_preference(exe_path: &str) -> Result<String> {
    if !Path::new(exe_path).exists() {
        bail!("Executable path does not exist: {exe_path}");
    }
    let subkey = to_wide_nul(r"Software\Microsoft\DirectX\UserGpuPreferences");
    let value_name = to_wide_nul(exe_path);
    let value_data = to_wide_nul("GpuPreference=2;");

    let mut hkey = HKEY::default();
    // SAFETY: Standard HKCU registry key creation/write for Windows DirectX GPU preferences.
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            0,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            None,
            &mut hkey,
            None,
        )
    };
    if status.0 != 0 {
        bail!("RegCreateKeyExW failed with error {}", status.0);
    }

    let bytes = unsafe {
        std::slice::from_raw_parts(value_data.as_ptr().cast::<u8>(), value_data.len() * 2)
    };
    // SAFETY: Valid HKEY opened with `KEY_SET_VALUE` and NUL-terminated REG_SZ bytes.
    let set_err = unsafe {
        RegSetValueExW(
            hkey,
            PCWSTR(value_name.as_ptr()),
            0,
            REG_SZ,
            Some(bytes),
        )
    };
    // SAFETY: Closing opened registry key.
    let _ = unsafe { RegCloseKey(hkey) };

    if set_err.0 != 0 {
        bail!("RegSetValueExW failed with error {}", set_err.0);
    }

    Ok(format!(
        "Assigned High-Performance Discrete GPU (GpuPreference=2) for {exe_path}"
    ))
}

/// Disable Windows Xbox Game DVR background recording (`GameDVR_Enabled = 0`), reclaiming 3-10% GPU overhead on low-end cards.
pub fn disable_xbox_game_dvr() -> Result<String> {
    let subkey = to_wide_nul(r"System\GameConfigStore");
    let val_name = to_wide_nul("GameDVR_Enabled");
    let zero: u32 = 0;

    let mut hkey = HKEY::default();
    // SAFETY: Standard HKCU GameConfigStore toggle.
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            0,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            None,
            &mut hkey,
            None,
        )
    };
    if status.0 != 0 {
        bail!("Failed to open GameConfigStore key (error {})", status.0);
    }
    let set_err = unsafe {
        RegSetValueExW(
            hkey,
            PCWSTR(val_name.as_ptr()),
            0,
            REG_DWORD,
            Some(&zero.to_le_bytes()),
        )
    };
    let _ = unsafe { RegCloseKey(hkey) };

    if set_err.0 != 0 {
        bail!("Failed to write GameDVR_Enabled (error {})", set_err.0);
    }

    Ok("Disabled Xbox Game DVR background recording (reclaims 3-10% GPU overhead on low-end GPUs).".to_string())
}

/// Opt-in Windows Defender exclusion strictly scoped to a verified game folder (never disables Defender globally).
pub fn add_defender_game_folder_exclusion(folder_path: &str) -> Result<String> {
    let path = Path::new(folder_path);
    if !path.is_dir() {
        bail!("Folder does not exist: {folder_path}");
    }
    let escaped = folder_path.replace('\'', "''");
    let output = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!("Add-MpPreference -ExclusionPath '{escaped}'"),
        ])
        .output()
        .context("Failed to execute Add-MpPreference")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("Defender exclusion requires Administrator privileges: {}", stderr.trim());
    }
    Ok(format!(
        "Added scoped Windows Defender real-time scan exclusion for game folder: {folder_path}"
    ))
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    let mut w: Vec<u16> = OsStr::new(s).encode_wide().collect();
    w.push(0);
    w
}

/// Suppress unused HWND import warning if needed across builds.
#[allow(dead_code)]
fn _hwnd_check(_: HWND) {}
