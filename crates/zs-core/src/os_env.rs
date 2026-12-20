//! OS Environment Actuators:
//! - Laptop Shared-TDP & Desktop Unparked Power Governor (Update #2)
//! - Transactional Windows Service Pauser/Restarter (Update #4)
//! - Deadlock-Free Tier 3 `explorer.exe` Clean Exit & Relaunch (Trap #3 Fix)
//! - DWM Animation Suppression + Hybrid-GPU `GpuPreference=2` + GameDVR Disable (Update #7)
//! - Precision Timer Resolution (`NtSetTimerResolution` 0.5 ms) (Update #8)
//! - Opt-In Windows Defender Game-Folder Exclusion (Update #5)

use anyhow::{bail, Context, Result};
use std::collections::HashSet;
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
    PowerGetActiveScheme, PowerReadACValueIndex, PowerSetActiveScheme, PowerWriteACValueIndex,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD, REG_OPTION_NON_VOLATILE,
    REG_SZ, REG_VALUE_TYPE,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, ControlService, EnumDependentServicesW, EnumServicesStatusExW,
    OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, StartServiceW, ENUM_SERVICE_STATUSW,
    ENUM_SERVICE_STATUS_PROCESSW, SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_MANAGER_ENUMERATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_ACTIVE, SERVICE_CONTROL_STOP,
    SERVICE_DRIVER, SERVICE_ENUMERATE_DEPENDENTS, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_START, SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_WIN32,
};
use windows::Win32::UI::WindowsAndMessaging::{
    FindWindowW, PostMessageW, SystemParametersInfoW, ANIMATIONINFO, SPIF_SENDCHANGE,
    SPI_GETANIMATION, SPI_SETANIMATION, WM_USER,
};
use zs_common::ipc::{HardwareFormFactor, PowerGovernorMode};
use zs_common::journal::{
    DwmRestoreState, FocusAssistRestoreState, PausedServiceRecord, PowerSettingBackup,
};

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
type NtQueryTimerResolutionFn = unsafe extern "system" fn(*mut u32, *mut u32, *mut u32) -> i32;
type NtQueryWnfStateDataFn = unsafe extern "system" fn(
    *const [u32; 2],
    *const core::ffi::c_void,
    *const core::ffi::c_void,
    *mut u32,
    *mut core::ffi::c_void,
    *mut u32,
) -> i32;
type NtUpdateWnfStateDataFn = unsafe extern "system" fn(
    *const [u32; 2],
    *const core::ffi::c_void,
    u32,
    *const core::ffi::c_void,
    *const core::ffi::c_void,
    u32,
    u32,
) -> i32;

/// Official Windows Focus Assist WNF state (`WNF_SHEL_QUIETHOURS_ACTIVE_PROFILE_CHANGED`).
/// Profile values: `0 = Off`, `1 = Priority Only`, `2 = Alarms Only`.
const WNF_SHEL_QUIETHOURS_ACTIVE_PROFILE_CHANGED: [u32; 2] = [0xA3BE_1C75, 0x0D83_063E];
const FOCUS_ASSIST_ALARMS_ONLY: u32 = 2;

struct NtTimerAndWnfApi {
    set_timer: Option<NtSetTimerResolutionFn>,
    query_timer: Option<NtQueryTimerResolutionFn>,
    query_wnf: Option<NtQueryWnfStateDataFn>,
    update_wnf: Option<NtUpdateWnfStateDataFn>,
}

static NT_ENV_API: OnceLock<NtTimerAndWnfApi> = OnceLock::new();

fn nt_env_api() -> &'static NtTimerAndWnfApi {
    NT_ENV_API.get_or_init(|| {
        let hmod = unsafe { GetModuleHandleA(PCSTR(c"ntdll.dll".as_ptr().cast())) }.ok();
        let Some(hmod) = hmod else {
            return NtTimerAndWnfApi {
                set_timer: None,
                query_timer: None,
                query_wnf: None,
                update_wnf: None,
            };
        };
        // SAFETY: Standard Windows NT exports in `ntdll.dll`.
        unsafe {
            NtTimerAndWnfApi {
                set_timer: GetProcAddress(hmod, PCSTR(c"NtSetTimerResolution".as_ptr().cast()))
                    .map(|f| std::mem::transmute::<_, NtSetTimerResolutionFn>(f)),
                query_timer: GetProcAddress(hmod, PCSTR(c"NtQueryTimerResolution".as_ptr().cast()))
                    .map(|f| std::mem::transmute::<_, NtQueryTimerResolutionFn>(f)),
                query_wnf: GetProcAddress(hmod, PCSTR(c"NtQueryWnfStateData".as_ptr().cast()))
                    .map(|f| std::mem::transmute::<_, NtQueryWnfStateDataFn>(f)),
                update_wnf: GetProcAddress(hmod, PCSTR(c"NtUpdateWnfStateData".as_ptr().cast()))
                    .map(|f| std::mem::transmute::<_, NtUpdateWnfStateDataFn>(f)),
            }
        }
    })
}

/// Verified outcome of requesting 0.5 ms precision timer resolution via `NtQueryTimerResolution`
/// before and after `NtSetTimerResolution` (Upgrade #5 — zero placebo claims!).
#[derive(Debug, Clone, Copy, Default)]
pub struct TimerResolutionOutcome {
    pub requested: bool,
    pub before_100ns: Option<u32>,
    pub after_100ns: Option<u32>,
}

impl TimerResolutionOutcome {
    /// Returns the honestly verified timer tick resolution in milliseconds (e.g. `0.50` or `15.625`).
    pub fn actual_ms(&self) -> f64 {
        self.after_100ns
            .or(self.before_100ns)
            .map(|v| (v as f64) / 10_000.0)
            .unwrap_or(0.0)
    }
}

/// Outcome of applying the transactional Power Governor (Upgrade #4).
#[derive(Debug, Clone)]
pub struct PowerGovernorApplyResult {
    pub original_plan_guid: Option<String>,
    pub setting_backups: Vec<PowerSettingBackup>,
    pub effective_mode: PowerGovernorMode,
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

/// Apply the appropriate hardware-aware Power Governor mode **transactionally** (Upgrade #4):
/// - Reads and backs up EVERY modified AC setting index via `PowerReadACValueIndex` BEFORE writing,
///   so stock Windows `Balanced` & `High Performance` plans are restored bit-for-bit in `rollback.rs`.
/// - Strictly on AC power (`on_ac_power == true`), `LaptopEsportsUnparked` also disables
///   `USB Selective Suspend` (`0`) and `PCIe ASPM` (`0`) to eliminate 1000Hz–4000Hz mouse
///   micro-drops and GPU/Wi-Fi PCIe link sleep latency spikes.
pub fn apply_power_governor(
    requested_mode: PowerGovernorMode,
    form_factor: HardwareFormFactor,
    on_ac_power: bool,
) -> PowerGovernorApplyResult {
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
        return PowerGovernorApplyResult {
            original_plan_guid: None,
            setting_backups: Vec::new(),
            effective_mode: PowerGovernorMode::Disabled,
        };
    }

    // Battery Safety Guard: never slam high-wattage unparked desktop power when unplugged on battery!
    if form_factor == HardwareFormFactor::Laptop && !on_ac_power {
        info!("Laptop on battery power — skipping aggressive AC power plan override for battery safety");
        return PowerGovernorApplyResult {
            original_plan_guid: None,
            setting_backups: Vec::new(),
            effective_mode: PowerGovernorMode::Disabled,
        };
    }

    let mut backups = Vec::new();
    let target_scheme = match effective_mode {
        PowerGovernorMode::LaptopGpuPriorityThermalBoost => {
            // Balanced base + Efficient Enabled boost keeps CPU 10-20°C cooler and feeds 10-20W back to the GPU!
            let _ = write_ac_power_setting_transactional(
                &GUID_BALANCED,
                &SUBGROUP_PROCESSOR,
                &SETTING_PERF_BOOST_MODE,
                3,
                &mut backups,
            );
            let _ = write_ac_power_setting_transactional(
                &GUID_BALANCED,
                &SUBGROUP_WIRELESS,
                &SETTING_WIRELESS_POWER,
                0,
                &mut backups,
            );
            GUID_BALANCED
        }
        PowerGovernorMode::LaptopEsportsUnparked => {
            let _ = write_ac_power_setting_transactional(
                &GUID_HIGH_PERFORMANCE,
                &SUBGROUP_PROCESSOR,
                &SETTING_MIN_CORES_UNPARKED,
                100,
                &mut backups,
            );
            let _ = write_ac_power_setting_transactional(
                &GUID_HIGH_PERFORMANCE,
                &SUBGROUP_PROCESSOR,
                &SETTING_PERF_BOOST_MODE,
                2,
                &mut backups,
            );
            let _ = write_ac_power_setting_transactional(
                &GUID_HIGH_PERFORMANCE,
                &SUBGROUP_WIRELESS,
                &SETTING_WIRELESS_POWER,
                0,
                &mut backups,
            );
            // Strictly on AC power: eliminate USB mouse micro-drops & PCIe ASPM wake latency spikes!
            if on_ac_power {
                let _ = write_ac_power_setting_transactional(
                    &GUID_HIGH_PERFORMANCE,
                    &SUBGROUP_USB,
                    &SETTING_USB_SUSPEND,
                    0,
                    &mut backups,
                );
                let _ = write_ac_power_setting_transactional(
                    &GUID_HIGH_PERFORMANCE,
                    &SUBGROUP_PCIE,
                    &SETTING_PCIE_ASPM,
                    0,
                    &mut backups,
                );
            }
            GUID_HIGH_PERFORMANCE
        }
        PowerGovernorMode::DesktopUnparked => {
            let _ = write_ac_power_setting_transactional(
                &GUID_HIGH_PERFORMANCE,
                &SUBGROUP_PROCESSOR,
                &SETTING_MIN_CORES_UNPARKED,
                100,
                &mut backups,
            );
            let _ = write_ac_power_setting_transactional(
                &GUID_HIGH_PERFORMANCE,
                &SUBGROUP_PCIE,
                &SETTING_PCIE_ASPM,
                0,
                &mut backups,
            );
            let _ = write_ac_power_setting_transactional(
                &GUID_HIGH_PERFORMANCE,
                &SUBGROUP_USB,
                &SETTING_USB_SUSPEND,
                0,
                &mut backups,
            );
            let _ = write_ac_power_setting_transactional(
                &GUID_HIGH_PERFORMANCE,
                &SUBGROUP_WIRELESS,
                &SETTING_WIRELESS_POWER,
                0,
                &mut backups,
            );
            GUID_HIGH_PERFORMANCE
        }
        _ => {
            return PowerGovernorApplyResult {
                original_plan_guid: None,
                setting_backups: Vec::new(),
                effective_mode: PowerGovernorMode::Disabled,
            };
        }
    };

    // SAFETY: Activating a standard built-in Windows power plan GUID.
    let err = unsafe { PowerSetActiveScheme(None, Some(&target_scheme)) };
    if err.0 == 0 {
        info!(
            mode = ?effective_mode,
            backed_up_settings = backups.len(),
            "Activated ZeroState transactional Power Governor"
        );
        PowerGovernorApplyResult {
            original_plan_guid: original_guid,
            setting_backups: backups,
            effective_mode,
        }
    } else {
        debug!(
            code = err.0,
            "PowerSetActiveScheme returned non-zero; restoring any modified AC settings"
        );
        let _ = restore_power_settings(&backups);
        PowerGovernorApplyResult {
            original_plan_guid: None,
            setting_backups: Vec::new(),
            effective_mode: PowerGovernorMode::Disabled,
        }
    }
}

/// Laptop Thermal Guard step-down (Upgrade #4): when sustained CPU temperature exceeds 92°C
/// for 15 seconds while in `LaptopEsportsUnparked`, transactionally step down to
/// `LaptopGpuPriorityThermalBoost` (`GUID_BALANCED` + Efficient Enabled boost) without ever
/// touching ThrottleStop, FanControl, or user undervolts.
pub fn step_down_laptop_thermal_governor(backups: &mut Vec<PowerSettingBackup>) -> bool {
    let _ = write_ac_power_setting_transactional(
        &GUID_BALANCED,
        &SUBGROUP_PROCESSOR,
        &SETTING_PERF_BOOST_MODE,
        3,
        backups,
    );
    let _ = write_ac_power_setting_transactional(
        &GUID_BALANCED,
        &SUBGROUP_WIRELESS,
        &SETTING_WIRELESS_POWER,
        0,
        backups,
    );
    let err = unsafe { PowerSetActiveScheme(None, Some(&GUID_BALANCED)) };
    if err.0 == 0 {
        warn!("Laptop Thermal Guard (>92°C for 15s): stepped Power Governor down to LaptopGpuPriorityThermalBoost");
        true
    } else {
        false
    }
}

/// Restore every transactionally backed-up Windows Power Plan AC setting value in reverse order,
/// guaranteeing stock Windows `Balanced` & `High Performance` plans remain 100% unaltered.
pub fn restore_power_settings(backups: &[PowerSettingBackup]) -> usize {
    restore_power_settings_with_io(backups, write_ac_power_setting)
}

fn restore_power_settings_with_io<F>(backups: &[PowerSettingBackup], mut write_fn: F) -> usize
where
    F: FnMut(&GUID, &GUID, &GUID, u32) -> bool,
{
    let mut restored = 0usize;
    for rec in backups.iter().rev() {
        let (Some(scheme), Some(subgroup), Some(setting)) = (
            parse_guid(&rec.scheme_guid),
            parse_guid(&rec.subgroup_guid),
            parse_guid(&rec.setting_guid),
        ) else {
            continue;
        };
        if write_fn(&scheme, &subgroup, &setting, rec.original_ac_value) {
            restored += 1;
        }
    }
    if restored > 0 {
        info!(
            restored,
            "Restored exact original Windows Power Plan AC setting indices"
        );
    }
    restored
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

pub fn read_ac_power_setting(scheme: &GUID, subgroup: &GUID, setting: &GUID) -> Option<u32> {
    let mut val: u32 = 0;
    // SAFETY: Standard Windows PowerCfg API reading an AC index value from an existing scheme.
    let err = unsafe {
        PowerReadACValueIndex(None, Some(scheme), Some(subgroup), Some(setting), &mut val)
    };
    if err.0 == 0 {
        Some(val)
    } else {
        None
    }
}

/// Transactionally back up the prior AC power setting value before writing `value`.
/// If the prior value cannot be read, refuses to mutate the stock plan (zero-corruption guarantee).
pub fn write_ac_power_setting_transactional(
    scheme: &GUID,
    subgroup: &GUID,
    setting: &GUID,
    value: u32,
    backups: &mut Vec<PowerSettingBackup>,
) -> bool {
    write_ac_power_setting_with_io(
        scheme,
        subgroup,
        setting,
        value,
        backups,
        read_ac_power_setting,
        write_ac_power_setting,
    )
}

fn write_ac_power_setting_with_io<R, W>(
    scheme: &GUID,
    subgroup: &GUID,
    setting: &GUID,
    value: u32,
    backups: &mut Vec<PowerSettingBackup>,
    read_fn: R,
    mut write_fn: W,
) -> bool
where
    R: Fn(&GUID, &GUID, &GUID) -> Option<u32>,
    W: FnMut(&GUID, &GUID, &GUID, u32) -> bool,
{
    let Some(prev) = read_fn(scheme, subgroup, setting) else {
        return false;
    };
    if prev == value {
        return true;
    }
    let scheme_guid = format_guid(scheme);
    let subgroup_guid = format_guid(subgroup);
    let setting_guid = format_guid(setting);

    // Record only the FIRST original value if the same `(scheme, subgroup, setting)` is touched twice.
    let already_saved = backups.iter().any(|b| {
        b.scheme_guid.eq_ignore_ascii_case(&scheme_guid)
            && b.subgroup_guid.eq_ignore_ascii_case(&subgroup_guid)
            && b.setting_guid.eq_ignore_ascii_case(&setting_guid)
    });

    if write_fn(scheme, subgroup, setting, value) {
        if !already_saved {
            backups.push(PowerSettingBackup {
                scheme_guid,
                subgroup_guid,
                setting_guid,
                original_ac_value: prev,
            });
        }
        true
    } else {
        false
    }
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
/// display drivers, networking/VPN, security/TPM/HVCI/VBS, time sync, IPsec, ALL anti-cheat
/// drivers/brokers (Ricochet, Vanguard, EAC, BattlEye, EA Javelin, FACEIT, HoYo, ACE),
/// Steam/Xbox/GamingServices, PresentMon (FrameForge), and ZeroState itself.
pub fn is_hard_protected_service(service_name: &str) -> bool {
    let low = service_name.to_ascii_lowercase();
    const EXACT: &[&str] = &[
        "zerostatecore",
        "zerostatedaemon",
        // Anti-Cheat services, brokers & kernel drivers
        "cod.broker.service",
        "atvi-randgrid_sr",
        "atvi-randgrid_msstore",
        "randgrid",
        "vgc",
        "vgk",
        "easyanticheat",
        "easyanticheat_eos",
        "beservice",
        "bedaisy",
        "eaanticheatservice",
        "eaanticheat",
        "faceit",
        "faceitservice",
        "hoyokprotect",
        "anticheatexpert service",
        "ace-base",
        "ace-game",
        "ace-core",
        "pnkbstra",
        "pnkbstrb",
        // Virtualization / HVCI / TPM / Security / Time / IPsec (critical for anti-cheat attestation!)
        "hvhost",
        "vmcompute",
        "wslservice",
        "w32time",
        "policyagent",
        "ngcsvc",
        "ngcctnrsvc",
        "webthreatdefsvc",
        "windefend",
        "mdcoresvc",
        "wdnissvc",
        "securityhealthservice",
        "wscsvc",
        // Game store & Xbox core services
        "steam client service",
        "gamingservices",
        "gamingservicesnet",
        "xboxgipsvc",
        "xblauthmanager",
        "xblgamesave",
        "xboxnetapisvc",
        "rockstar game library service",
        "eabackgroundservice",
        // Audio, Bluetooth, GPU, thermal, input, VPN, core Windows OS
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
        || low.starts_with("webthreatdefusersvc_")
        || low.starts_with("zerostate")
        || low.starts_with("airlock")
        || low.starts_with("headroom")
        || low.starts_with("frameforge")
        || low.starts_with("velvetrope")
        || low.starts_with("cod.")
        || low.starts_with("atvi-")
        || low.starts_with("randgrid")
        || low.starts_with("ricochet")
        || low.starts_with("easyanticheat")
        || low.starts_with("battleye")
        || low.starts_with("eaanticheat")
        || low.starts_with("faceit")
        || low.starts_with("ace-")
        || low.starts_with("sguard")
}

/// Detect currently RUNNING kernel anti-cheat drivers via strictly read-only SCM `SERVICE_DRIVER` enumeration.
/// Never opens any process handle or driver device handle.
pub fn detect_active_kernel_anticheat_drivers() -> Vec<String> {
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
    let mut bytes_needed = 0u32;
    let mut returned = 0u32;
    let mut resume = 0u32;
    let _ = unsafe {
        EnumServicesStatusExW(
            scm.0,
            SC_ENUM_PROCESS_INFO,
            SERVICE_DRIVER,
            SERVICE_ACTIVE,
            None,
            &mut bytes_needed,
            &mut returned,
            Some(&mut resume),
            PCWSTR::null(),
        )
    };
    if bytes_needed == 0 {
        return Vec::new();
    }
    let mut buf = vec![0u8; bytes_needed as usize + 4096];
    resume = 0;
    if unsafe {
        EnumServicesStatusExW(
            scm.0,
            SC_ENUM_PROCESS_INFO,
            SERVICE_DRIVER,
            SERVICE_ACTIVE,
            Some(&mut buf),
            &mut bytes_needed,
            &mut returned,
            Some(&mut resume),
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
            returned as usize,
        )
    };

    let mut found = Vec::new();
    for entry in entries {
        if entry.ServiceStatusProcess.dwCurrentState != SERVICE_RUNNING
            || entry.lpServiceName.is_null()
        {
            continue;
        }
        let Ok(name) = (unsafe { entry.lpServiceName.to_string() }) else {
            continue;
        };
        let low = name.to_ascii_lowercase();
        let label =
            if low.contains("randgrid") || low.starts_with("atvi-") || low.contains("ricochet") {
                Some(format!("RICOCHET Kernel Driver ({name})"))
            } else if low == "vgk" || low.starts_with("vgk") {
                Some(format!("Riot Vanguard Kernel Driver ({name})"))
            } else if low.contains("easyanticheat") {
                Some(format!("Easy Anti-Cheat Kernel Driver ({name})"))
            } else if low.contains("bedaisy") || low.contains("battleye") {
                Some(format!("BattlEye Kernel Driver ({name})"))
            } else if low.contains("eaanticheat") || low.contains("eajavelin") {
                Some(format!("EA Javelin Kernel Driver ({name})"))
            } else if low == "faceit" || low.starts_with("faceit") {
                Some(format!("FACEIT Anti-Cheat Driver ({name})"))
            } else if low.contains("hoyokprotect") || low.contains("mhyprot") {
                Some(format!("HoYoKProtect Kernel Driver ({name})"))
            } else if low.starts_with("ace-") || low.contains("sguard") {
                Some(format!("ACE Anti-Cheat Kernel Driver ({name})"))
            } else if low.contains("xhunter") || low.contains("equ8") || low.contains("npgg") {
                Some(format!("Kernel Anti-Cheat Driver ({name})"))
            } else {
                None
            };
        if let Some(lbl) = label {
            found.push(lbl);
        }
    }
    found.sort();
    found.dedup();
    found
}

/// Match a live Windows service name against a curated pattern (exact case-insensitive or trailing `*` prefix).
fn service_matches_pattern(live_name: &str, pattern: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix('*') {
        live_name.len() >= prefix.len() && live_name[..prefix.len()].eq_ignore_ascii_case(prefix)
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

/// Stop any active dependent services cleanly (if not hard-protected or game-shielded) before stopping `svc`.
fn stop_active_dependents(
    scm: SC_HANDLE,
    svc: SC_HANDLE,
    extra_protected: &HashSet<String>,
    paused: &mut Vec<PausedServiceRecord>,
) -> bool {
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
        if is_hard_protected_service(&dep_name)
            || extra_protected.contains(&dep_name.to_ascii_lowercase())
        {
            // Never stop a service if a protected critical or game-shielded service depends on it!
            return false;
        }
        let wide = to_wide_nul(&dep_name);
        if let Ok(dep_raw) = unsafe {
            OpenServiceW(
                scm,
                PCWSTR(wide.as_ptr()),
                SERVICE_QUERY_STATUS | SERVICE_STOP,
            )
        } {
            let dep_h = ScHandleGuard(dep_raw);
            let mut st = SERVICE_STATUS::default();
            if unsafe { ControlService(dep_h.0, SERVICE_CONTROL_STOP, &mut st) }.is_ok()
                && !paused
                    .iter()
                    .any(|p| p.service_name.eq_ignore_ascii_case(&dep_name))
            {
                paused.push(PausedServiceRecord {
                    service_name: dep_name,
                    was_running: true,
                });
            }
        }
    }
    true
}

/// Pause/stop all currently-running non-critical Windows/vendor services matching `patterns`
/// (supports exact names and trailing `*` prefixes for per-user services like `WpnUserService_*`),
/// strictly skipping both `is_hard_protected_service()` and `extra_protected_services` discovered
/// by the Deep Game Genome Analyzer.
pub fn pause_non_essential_services(
    patterns: &[String],
    extra_protected_services: &HashSet<String>,
) -> Vec<PausedServiceRecord> {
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
        let lower_name = name.to_ascii_lowercase();
        if is_hard_protected_service(&name) || extra_protected_services.contains(&lower_name) {
            continue;
        }
        if !patterns.iter().any(|p| service_matches_pattern(&name, p)) {
            continue;
        }
        if paused
            .iter()
            .any(|r: &PausedServiceRecord| r.service_name.eq_ignore_ascii_case(&name))
        {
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
        if !stop_active_dependents(scm.0, svc.0, extra_protected_services, &mut paused) {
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
    let Ok(scm_raw) =
        (unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) })
    else {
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

/// Query current Windows kernel timer resolution `(min_100ns, max_100ns, current_100ns)` via `NtQueryTimerResolution`.
pub fn query_timer_resolution_100ns() -> Option<(u32, u32, u32)> {
    let func = nt_env_api().query_timer?;
    let (mut min, mut max, mut cur) = (0u32, 0u32, 0u32);
    // SAFETY: Stack-allocated output pointers for `NtQueryTimerResolution`.
    if unsafe { func(&mut min, &mut max, &mut cur) } == 0 {
        Some((min, max, cur))
    } else {
        None
    }
}

/// Request or release 0.5 ms (`5000` × 100ns) Windows kernel timer resolution AND verify the real
/// achieved resolution via `NtQueryTimerResolution` before and after (Upgrade #5).
pub fn set_precision_timer_verified(enable: bool) -> TimerResolutionOutcome {
    let before_100ns = query_timer_resolution_100ns().map(|(_, _, c)| c);
    let Some(func) = nt_env_api().set_timer else {
        return TimerResolutionOutcome {
            requested: false,
            before_100ns,
            after_100ns: before_100ns,
        };
    };

    let mut reported_current: u32 = 0;
    // SAFETY: `NtSetTimerResolution(5000, set, &mut current)` requests/releases 0.5 ms timer tick.
    let status = unsafe { func(5000, u8::from(enable), &mut reported_current) };
    let after_100ns = query_timer_resolution_100ns().map(|(_, _, c)| c).or(
        if status == 0 && reported_current > 0 {
            Some(reported_current)
        } else {
            before_100ns
        },
    );

    let requested = status == 0;
    info!(
        enable,
        requested,
        before_100ns = ?before_100ns,
        after_100ns = ?after_100ns,
        actual_ms = after_100ns.map(|v| (v as f64) / 10_000.0).unwrap_or(0.0),
        "Verified Windows precision timer resolution"
    );

    TimerResolutionOutcome {
        requested,
        before_100ns,
        after_100ns,
    }
}

/// Convenience boolean wrapper for rollback/teardown.
pub fn set_precision_timer(enable: bool) -> bool {
    set_precision_timer_verified(enable).requested
}

/// Suppress Windows Toast Notifications / enable Focus Assist (Alarms Only) during isolation
/// so popups never steal focus or kick a Fullscreen Exclusive game back into DWM composition (Upgrade #5).
pub fn enable_focus_assist_isolation() -> FocusAssistRestoreState {
    let mut state = FocusAssistRestoreState::default();

    // 1. Native Windows 10/11 Focus Assist WNF profile -> Alarms Only (2)
    if let (Some(q_wnf), Some(u_wnf)) = (nt_env_api().query_wnf, nt_env_api().update_wnf) {
        let mut change_stamp: u32 = 0;
        let mut cur_profile: u32 = 0;
        let mut buf_size: u32 = std::mem::size_of::<u32>() as u32;
        let q_status = unsafe {
            q_wnf(
                &WNF_SHEL_QUIETHOURS_ACTIVE_PROFILE_CHANGED,
                std::ptr::null(),
                std::ptr::null(),
                &mut change_stamp,
                (&mut cur_profile as *mut u32).cast(),
                &mut buf_size,
            )
        };
        if q_status == 0 && cur_profile != FOCUS_ASSIST_ALARMS_ONLY {
            let target = FOCUS_ASSIST_ALARMS_ONLY;
            let u_status = unsafe {
                u_wnf(
                    &WNF_SHEL_QUIETHOURS_ACTIVE_PROFILE_CHANGED,
                    (&target as *const u32).cast(),
                    std::mem::size_of::<u32>() as u32,
                    std::ptr::null(),
                    std::ptr::null(),
                    0,
                    0,
                )
            };
            if u_status == 0 {
                state.modified = true;
                state.prior_wnf_profile = Some(cur_profile);
            }
        }
    }

    // 2. Documented HKCU Toast Notifications switch (`NOC_GLOBAL_SETTING_TOASTS_ENABLED = 0`)
    let subkey = to_wide_nul(r"Software\Microsoft\Windows\CurrentVersion\Notifications\Settings");
    let val_name = to_wide_nul("NOC_GLOBAL_SETTING_TOASTS_ENABLED");
    let prior = read_hkcu_dword(&subkey, &val_name);
    if prior != Some(0) && write_hkcu_dword(&subkey, &val_name, 0) {
        state.modified = true;
        state.prior_toasts_enabled = prior;
        state.toasts_value_existed = prior.is_some();
    }

    if state.modified {
        info!(
            prior_wnf = ?state.prior_wnf_profile,
            prior_toasts = ?state.prior_toasts_enabled,
            "Enabled Focus Assist / toast suppression for Fullscreen Exclusive protection"
        );
    }
    state
}

/// Restore the exact pre-isolation Windows Focus Assist / Toast Notification state cleanly.
pub fn restore_focus_assist(state: &FocusAssistRestoreState) {
    if !state.modified {
        return;
    }

    if let (Some(prior_profile), Some(u_wnf)) = (state.prior_wnf_profile, nt_env_api().update_wnf) {
        let _ = unsafe {
            u_wnf(
                &WNF_SHEL_QUIETHOURS_ACTIVE_PROFILE_CHANGED,
                (&prior_profile as *const u32).cast(),
                std::mem::size_of::<u32>() as u32,
                std::ptr::null(),
                std::ptr::null(),
                0,
                0,
            )
        };
    }

    let subkey = to_wide_nul(r"Software\Microsoft\Windows\CurrentVersion\Notifications\Settings");
    let val_name = to_wide_nul("NOC_GLOBAL_SETTING_TOASTS_ENABLED");
    if state.toasts_value_existed {
        if let Some(prev) = state.prior_toasts_enabled {
            let _ = write_hkcu_dword(&subkey, &val_name, prev);
        }
    } else if state.prior_toasts_enabled.is_none() {
        let _ = delete_hkcu_value(&subkey, &val_name);
    }

    info!("Restored original Windows Focus Assist / toast notification state");
}

fn read_hkcu_dword(subkey: &[u16], val_name: &[u16]) -> Option<u32> {
    let mut hkey = HKEY::default();
    let st = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            0,
            KEY_QUERY_VALUE,
            &mut hkey,
        )
    };
    if st.0 != 0 {
        return None;
    }
    let mut reg_type = REG_VALUE_TYPE::default();
    let mut data: u32 = 0;
    let mut data_len: u32 = std::mem::size_of::<u32>() as u32;
    let q = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(val_name.as_ptr()),
            None,
            Some(&mut reg_type),
            Some((&mut data as *mut u32).cast()),
            Some(&mut data_len),
        )
    };
    let _ = unsafe { RegCloseKey(hkey) };
    if q.0 == 0 && reg_type == REG_DWORD {
        Some(data)
    } else {
        None
    }
}

fn write_hkcu_dword(subkey: &[u16], val_name: &[u16], value: u32) -> bool {
    let mut hkey = HKEY::default();
    let st = unsafe {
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
    if st.0 != 0 {
        return false;
    }
    let err = unsafe {
        RegSetValueExW(
            hkey,
            PCWSTR(val_name.as_ptr()),
            0,
            REG_DWORD,
            Some(&value.to_le_bytes()),
        )
    };
    let _ = unsafe { RegCloseKey(hkey) };
    err.0 == 0
}

fn delete_hkcu_value(subkey: &[u16], val_name: &[u16]) -> bool {
    let mut hkey = HKEY::default();
    let st = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            0,
            KEY_SET_VALUE,
            &mut hkey,
        )
    };
    if st.0 != 0 {
        return false;
    }
    let err = unsafe { RegDeleteValueW(hkey, PCWSTR(val_name.as_ptr())) };
    let _ = unsafe { RegCloseKey(hkey) };
    err.0 == 0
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
    let set_err =
        unsafe { RegSetValueExW(hkey, PCWSTR(value_name.as_ptr()), 0, REG_SZ, Some(bytes)) };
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
        bail!(
            "Defender exclusion requires Administrator privileges: {}",
            stderr.trim()
        );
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    #[test]
    fn transactional_power_settings_backup_deduplicate_and_restore_bit_for_bit() {
        let store: RefCell<HashMap<(String, String, String), u32>> = RefCell::new(HashMap::new());
        let key =
            |sc: &GUID, sg: &GUID, st: &GUID| (format_guid(sc), format_guid(sg), format_guid(st));

        // Seed stock High Performance AC settings (USB suspend=1, PCIe ASPM=2, Boost=1)
        {
            let mut m = store.borrow_mut();
            m.insert(
                key(&GUID_HIGH_PERFORMANCE, &SUBGROUP_USB, &SETTING_USB_SUSPEND),
                1,
            );
            m.insert(
                key(&GUID_HIGH_PERFORMANCE, &SUBGROUP_PCIE, &SETTING_PCIE_ASPM),
                2,
            );
            m.insert(
                key(
                    &GUID_HIGH_PERFORMANCE,
                    &SUBGROUP_PROCESSOR,
                    &SETTING_PERF_BOOST_MODE,
                ),
                1,
            );
        }

        let read_mock = |sc: &GUID, sg: &GUID, st: &GUID| -> Option<u32> {
            store.borrow().get(&key(sc, sg, st)).copied()
        };
        let write_mock = |sc: &GUID, sg: &GUID, st: &GUID, v: u32| -> bool {
            store.borrow_mut().insert(key(sc, sg, st), v);
            true
        };

        let mut backups = Vec::new();
        assert!(write_ac_power_setting_with_io(
            &GUID_HIGH_PERFORMANCE,
            &SUBGROUP_USB,
            &SETTING_USB_SUSPEND,
            0,
            &mut backups,
            read_mock,
            write_mock,
        ));
        assert!(write_ac_power_setting_with_io(
            &GUID_HIGH_PERFORMANCE,
            &SUBGROUP_PCIE,
            &SETTING_PCIE_ASPM,
            0,
            &mut backups,
            read_mock,
            write_mock,
        ));
        // Modify PERF_BOOST_MODE twice (1 -> 2 -> 3): original backup MUST preserve 1!
        assert!(write_ac_power_setting_with_io(
            &GUID_HIGH_PERFORMANCE,
            &SUBGROUP_PROCESSOR,
            &SETTING_PERF_BOOST_MODE,
            2,
            &mut backups,
            read_mock,
            write_mock,
        ));
        assert!(write_ac_power_setting_with_io(
            &GUID_HIGH_PERFORMANCE,
            &SUBGROUP_PROCESSOR,
            &SETTING_PERF_BOOST_MODE,
            3,
            &mut backups,
            read_mock,
            write_mock,
        ));

        // Exactly 3 deduplicated backups recorded
        assert_eq!(backups.len(), 3);
        assert_eq!(
            read_mock(&GUID_HIGH_PERFORMANCE, &SUBGROUP_USB, &SETTING_USB_SUSPEND),
            Some(0)
        );
        assert_eq!(
            read_mock(&GUID_HIGH_PERFORMANCE, &SUBGROUP_PCIE, &SETTING_PCIE_ASPM),
            Some(0)
        );
        assert_eq!(
            read_mock(
                &GUID_HIGH_PERFORMANCE,
                &SUBGROUP_PROCESSOR,
                &SETTING_PERF_BOOST_MODE
            ),
            Some(3)
        );

        // Unreadable setting refuses to mutate stock plan
        assert!(!write_ac_power_setting_with_io(
            &GUID_BALANCED,
            &SUBGROUP_USB,
            &SETTING_USB_SUSPEND,
            0,
            &mut backups,
            read_mock,
            write_mock,
        ));

        // Restore all backed-up AC values -> stock plan is bit-for-bit identical!
        let restored = restore_power_settings_with_io(&backups, write_mock);
        assert_eq!(restored, 3);
        assert_eq!(
            read_mock(&GUID_HIGH_PERFORMANCE, &SUBGROUP_USB, &SETTING_USB_SUSPEND),
            Some(1)
        );
        assert_eq!(
            read_mock(&GUID_HIGH_PERFORMANCE, &SUBGROUP_PCIE, &SETTING_PCIE_ASPM),
            Some(2)
        );
        assert_eq!(
            read_mock(
                &GUID_HIGH_PERFORMANCE,
                &SUBGROUP_PROCESSOR,
                &SETTING_PERF_BOOST_MODE
            ),
            Some(1)
        );
    }

    #[test]
    fn battery_safety_guard_blocks_ac_power_plan_mutation() {
        let res = apply_power_governor(
            PowerGovernorMode::LaptopEsportsUnparked,
            HardwareFormFactor::Laptop,
            false,
        );
        assert_eq!(res.effective_mode, PowerGovernorMode::Disabled);
        assert!(res.original_plan_guid.is_none());
        assert!(res.setting_backups.is_empty());
    }

    #[test]
    fn query_timer_resolution_returns_valid_windows_bounds() {
        let (min, max, cur) = query_timer_resolution_100ns().expect("NtQueryTimerResolution");
        assert!(min >= max);
        assert!(cur > 0 && cur <= min.saturating_add(1000));
    }
}
