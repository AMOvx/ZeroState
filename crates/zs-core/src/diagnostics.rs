//! Native Rust Read-Only PC Gaming Diagnostics, Windows Event Log Stability Analyzer,
//! Real-Time Timer Jitter Probe & Safe Symlink-Guarded Shader Cache Cleaner (v2.2.0).
//!
//! HARD ANTI-CHEAT & ZERO-IDLE-RESOURCE INVARIANTS:
//! - Strictly ON-DEMAND — zero background polling when idle or during gameplay.
//! - Opens ZERO `OpenProcess` handles on any game or anti-cheat process.
//! - NEVER modifies NTFS ACLs, NEVER disables HVCI/VBS/CFG/Secure Boot, NEVER touches game files.
//! - Cache cleaner strictly verifies every directory/file has no symlink/reparse point before deleting
//!   and only cleans verified GPU shader cache & user temp directories.

use std::collections::BTreeMap;
use std::ffi::{c_void, OsStr};
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime};
use windows::core::{PCSTR, PCWSTR, PWSTR};
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, IDXGIFactory1, DXGI_ADAPTER_FLAG_SOFTWARE,
};
use windows::Win32::Graphics::Gdi::{
    EnumDisplayDevicesW, EnumDisplaySettingsW, DEVMODEW, DISPLAY_DEVICEW,
    DISPLAY_DEVICE_ATTACHED_TO_DESKTOP, ENUM_CURRENT_SETTINGS,
};
use windows::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, FILE_ATTRIBUTE_REPARSE_POINT};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};
use windows::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
    HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_ENUMERATE_SUB_KEYS, KEY_READ, REG_DWORD, REG_EXPAND_SZ,
    REG_MULTI_SZ, REG_SZ,
};
use windows::Win32::System::SystemInformation::{GetSystemFirmwareTable, FIRMWARE_TABLE_PROVIDER};
use windows::Win32::System::Threading::{
    GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_TIME_CRITICAL,
};
use zs_common::ipc::{
    CacheCleanReport, CacheFolderSummary, HealthCheckItem, HealthSeverity, LatencyProbeReport,
    PcDiagnosticsReport, WindowsErrorEntry, WindowsErrorsReport,
};

type FarProc = unsafe extern "system" fn() -> isize;

// ---------------- 1. Full Read-Only PC Gaming Diagnostics Engine ----------------

/// Run the full read-only PC Gaming Health Check + Shader Cache inventory.
pub fn run_pc_diagnostics() -> PcDiagnosticsReport {
    let start = Instant::now();
    let mut checks: Vec<HealthCheckItem> = Vec::new();
    let user_ctx = resolve_active_user_context();

    // 1. Display Refresh Rate vs Max Supported Hz (interactive sessions; UI supplements if Session 0)
    if let Some(disp_check) = check_display_refresh_rates() {
        checks.push(disp_check);
    }

    // 2. SMBIOS Type 17 RAM Speed (XMP/EXPO) & Channel Layout
    checks.push(check_smbios_ram_layout());

    // 3. GPU MSI Mode & ReBAR Readiness (Read-Only PCI Registry + DXGI)
    checks.push(check_gpu_msi_and_rebar());

    // 4. Hardware-Accelerated GPU Scheduling (HAGS)
    checks.push(check_hags());

    // 5. Windowed Games Optimizations (DirectX Flip Model / Lower Input Lag)
    checks.push(check_windowed_games_optimizations(&user_ctx));

    // 6. Mouse Acceleration ("Enhance Pointer Precision")
    checks.push(check_mouse_acceleration(&user_ctx));

    // 7. Windows Game Mode & Xbox Game DVR
    checks.push(check_game_mode_and_dvr(&user_ctx));

    // 8. Steam WebHelper GPU/RAM Tax Check
    if let Some(steam_chk) = check_steam_webhelper_accel(&user_ctx) {
        checks.push(steam_chk);
    }

    // 9. Microsoft Edge Background Mode & Startup Boost
    checks.push(check_edge_background_boost(&user_ctx));

    // 10. System Drive Free Space & Shader Cache Footprint
    let caches = measure_cleanable_caches_for(&user_ctx);
    let total_cleanable_cache_mb: u64 = caches.iter().map(|c| c.size_mb).sum();
    checks.push(check_system_drive_and_caches(
        &caches,
        total_cleanable_cache_mb,
    ));

    // 11. Physical RAM Headroom & Page File Commit Safety
    checks.push(check_memory_and_pagefile());

    // 12. Windows SvcHost Process Split & Fast Startup
    checks.push(check_svchost_and_fast_startup());

    // 13. Device Manager Driver Health (Yellow-Bang / Failing PCI/ACPI Devices via cfgmgr32.dll)
    checks.push(check_device_manager_errors());

    // 14. Security & Anti-Cheat Integrity Posture (HVCI / Secure Boot / Zero-Handle Shield)
    checks.push(check_security_and_anticheat_posture());

    let mut ok_count = 0usize;
    let mut info_count = 0usize;
    let mut warning_count = 0usize;
    let mut critical_count = 0usize;
    for c in &checks {
        match c.status {
            HealthSeverity::Ok => ok_count += 1,
            HealthSeverity::Info => info_count += 1,
            HealthSeverity::Warning => warning_count += 1,
            HealthSeverity::Critical => critical_count += 1,
        }
    }

    let plain_text_summary = format_diagnostics_summary(&checks, total_cleanable_cache_mb);

    PcDiagnosticsReport {
        scan_duration_ms: start.elapsed().as_millis() as u64,
        ok_count,
        info_count,
        warning_count,
        critical_count,
        checks,
        caches,
        total_cleanable_cache_mb,
        plain_text_summary,
    }
}

/// Active desktop user context so both `SYSTEM` service and interactive CLI read the real user's HKCU & AppData.
struct ActiveUserContext {
    user_sid: Option<String>,
    local_app_data: Option<PathBuf>,
    temp_dir: Option<PathBuf>,
}

fn resolve_active_user_context() -> ActiveUserContext {
    // Interactive user session (non-SYSTEM): use standard environment directly.
    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        let low = local_app.to_ascii_lowercase();
        if !low.contains("systemprofile") && !low.contains("serviceprofiles") {
            let temp = std::env::var("TEMP").ok().map(PathBuf::from);
            return ActiveUserContext {
                user_sid: None,
                local_app_data: Some(PathBuf::from(local_app)),
                temp_dir: temp,
            };
        }
    }

    // Running as NT AUTHORITY\SYSTEM service: locate logged-in interactive user SID under HKEY_USERS
    // and resolve their real ProfileImagePath from ProfileList.
    let mut found_sid: Option<String> = None;
    for sub in enum_subkeys(HKEY_USERS, "") {
        if sub.starts_with("S-1-5-21-") && !sub.ends_with("_Classes") {
            found_sid = Some(sub);
            break;
        }
    }

    let mut local_app_data = None;
    let mut temp_dir = None;
    if let Some(ref sid) = found_sid {
        let prof_key = format!(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{}",
            sid
        );
        if let Some(prof_path) = read_reg_string(HKEY_LOCAL_MACHINE, &prof_key, "ProfileImagePath")
        {
            let base = PathBuf::from(prof_path);
            let local = base.join("AppData").join("Local");
            if local.exists() {
                let tmp = local.join("Temp");
                if tmp.exists() {
                    temp_dir = Some(tmp);
                }
                local_app_data = Some(local);
            }
        }
    }

    ActiveUserContext {
        user_sid: found_sid,
        local_app_data,
        temp_dir,
    }
}

fn read_user_dword(ctx: &ActiveUserContext, subkey: &str, value_name: &str) -> Option<u32> {
    if let Some(ref sid) = ctx.user_sid {
        let full = format!("{sid}\\{subkey}");
        read_reg_dword(HKEY_USERS, &full, value_name)
    } else {
        read_reg_dword(HKEY_CURRENT_USER, subkey, value_name)
    }
}

fn read_user_string(ctx: &ActiveUserContext, subkey: &str, value_name: &str) -> Option<String> {
    if let Some(ref sid) = ctx.user_sid {
        let full = format!("{sid}\\{subkey}");
        read_reg_string(HKEY_USERS, &full, value_name)
    } else {
        read_reg_string(HKEY_CURRENT_USER, subkey, value_name)
    }
}

// ---- Individual Read-Only Gaming Checks ----

fn check_display_refresh_rates() -> Option<HealthCheckItem> {
    let mut summaries = Vec::new();
    let mut any_suboptimal = false;
    let mut dev_idx = 0u32;

    loop {
        let mut dd = DISPLAY_DEVICEW {
            cb: std::mem::size_of::<DISPLAY_DEVICEW>() as u32,
            ..Default::default()
        };
        // SAFETY: Valid `DISPLAY_DEVICEW` with `cb` set.
        if !unsafe { EnumDisplayDevicesW(PCWSTR::null(), dev_idx, &mut dd, 0) }.as_bool() {
            break;
        }
        dev_idx += 1;
        if (dd.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP) == 0 {
            continue;
        }

        let mut cur_dm = DEVMODEW {
            dmSize: std::mem::size_of::<DEVMODEW>() as u16,
            ..Default::default()
        };
        if !unsafe {
            EnumDisplaySettingsW(
                PCWSTR(dd.DeviceName.as_ptr()),
                ENUM_CURRENT_SETTINGS,
                &mut cur_dm,
            )
        }
        .as_bool()
        {
            continue;
        }

        let cur_w = cur_dm.dmPelsWidth;
        let cur_h = cur_dm.dmPelsHeight;
        let cur_hz = cur_dm.dmDisplayFrequency;
        let mut max_hz = cur_hz;

        let mut mode_idx = 0u32;
        loop {
            let mut dm = DEVMODEW {
                dmSize: std::mem::size_of::<DEVMODEW>() as u16,
                ..Default::default()
            };
            if !unsafe {
                EnumDisplaySettingsW(
                    PCWSTR(dd.DeviceName.as_ptr()),
                    windows::Win32::Graphics::Gdi::ENUM_DISPLAY_SETTINGS_MODE(mode_idx),
                    &mut dm,
                )
            }
            .as_bool()
            {
                break;
            }
            mode_idx += 1;
            if dm.dmPelsWidth == cur_w && dm.dmPelsHeight == cur_h && dm.dmDisplayFrequency > max_hz
            {
                max_hz = dm.dmDisplayFrequency;
            }
        }

        if cur_hz > 0 && max_hz > cur_hz + 2 {
            any_suboptimal = true;
            summaries.push(format!("{cur_w}x{cur_h} @ {cur_hz} Hz (max {max_hz} Hz!)"));
        } else if cur_hz > 0 {
            summaries.push(format!("{cur_w}x{cur_h} @ {cur_hz} Hz"));
        }
    }

    if summaries.is_empty() {
        // Session 0 Windows Service has no desktop displays; UI enriches this directly in Session 1.
        return None;
    }

    Some(HealthCheckItem {
        id: "display_hz".into(),
        category: "Display".into(),
        title: "Monitor Refresh Rate".into(),
        status: if any_suboptimal {
            HealthSeverity::Warning
        } else {
            HealthSeverity::Ok
        },
        value: summaries.join(" · "),
        detail: if any_suboptimal {
            "A connected display is running below its maximum supported refresh rate at the current resolution.".into()
        } else {
            "All active displays are running at their maximum native refresh rate.".into()
        },
        recommendation: if any_suboptimal {
            Some(
                "Open Windows Display Settings → Advanced display and select the highest Hz."
                    .into(),
            )
        } else {
            None
        },
    })
}

/// Pure native SMBIOS Type 17 (`RSMB`) parser — reads DIMM count, rated MT/s, and configured MT/s
/// directly from firmware with ZERO WMI or PowerShell overhead!
fn check_smbios_ram_layout() -> HealthCheckItem {
    // 'RSMB' signature = 0x52534D42
    const RSMB_SIG: FIRMWARE_TABLE_PROVIDER = FIRMWARE_TABLE_PROVIDER(u32::from_be_bytes(*b"RSMB"));
    let needed = unsafe { GetSystemFirmwareTable(RSMB_SIG, 0, None) };
    if needed <= 8 {
        return HealthCheckItem {
            id: "ram_smbios".into(),
            category: "Memory".into(),
            title: "RAM Channels & XMP / Speed".into(),
            status: HealthSeverity::Info,
            value: "SMBIOS unavailable".into(),
            detail: "Firmware SMBIOS memory table was not exposed by this VM/platform.".into(),
            recommendation: None,
        };
    }

    let mut buf = vec![0u8; needed as usize];
    let written = unsafe { GetSystemFirmwareTable(RSMB_SIG, 0, Some(&mut buf)) };
    if written <= 8 {
        return HealthCheckItem {
            id: "ram_smbios".into(),
            category: "Memory".into(),
            title: "RAM Channels & XMP / Speed".into(),
            status: HealthSeverity::Info,
            value: "SMBIOS unreadable".into(),
            detail: "Could not read SMBIOS Type 17 memory slots.".into(),
            recommendation: None,
        };
    }

    let parsed = parse_smbios_type17_memory(&buf[8..written as usize]);
    if parsed.populated_dimms == 0 {
        return HealthCheckItem {
            id: "ram_smbios".into(),
            category: "Memory".into(),
            title: "RAM Channels & XMP / Speed".into(),
            status: HealthSeverity::Info,
            value: "Memory info hidden by BIOS".into(),
            detail: "No populated SMBIOS Type 17 DIMM entries reported.".into(),
            recommendation: None,
        };
    }

    let channel_label = if parsed.populated_dimms >= 2 {
        format!("Dual/Multi-Channel ({} DIMMs)", parsed.populated_dimms)
    } else {
        "Single-Channel (1 DIMM)".to_string()
    };

    let configured = parsed
        .configured_mts
        .unwrap_or(parsed.rated_mts.unwrap_or(0));
    let rated = parsed.rated_mts.unwrap_or(configured);

    let xmp_off = configured > 0 && rated > configured + 200;
    let single_channel = parsed.populated_dimms == 1 && parsed.total_slots >= 2;

    let speed_str = if configured > 0 {
        if xmp_off {
            format!("{configured} MT/s (rated {rated} MT/s)")
        } else {
            format!("{configured} MT/s")
        }
    } else {
        "Speed N/A".to_string()
    };

    let (status, detail, rec) = if single_channel {
        (
            HealthSeverity::Warning,
            format!("Only 1 of {} memory slots is populated ({speed_str}). Single-channel RAM cuts memory bandwidth in half and hurts 1% low FPS.", parsed.total_slots),
            Some("Adding a matched second RAM stick enables Dual-Channel bandwidth (+15–30% 1% lows in CPU-bound games).".into()),
        )
    } else if xmp_off {
        (
            HealthSeverity::Warning,
            format!("{channel_label} running at {configured} MT/s instead of rated {rated} MT/s — XMP/EXPO may be disabled in BIOS."),
            Some("Enable XMP / DOCP / EXPO in BIOS to unlock your RAM's full rated memory speed.".into()),
        )
    } else {
        (
            HealthSeverity::Ok,
            format!(
                "{channel_label} operating at {speed_str} across {}/{} slots.",
                parsed.populated_dimms,
                parsed.total_slots.max(parsed.populated_dimms)
            ),
            None,
        )
    };

    HealthCheckItem {
        id: "ram_smbios".into(),
        category: "Memory".into(),
        title: "RAM Channels & XMP / Speed".into(),
        status,
        value: format!("{speed_str} · {channel_label}"),
        detail,
        recommendation: rec,
    }
}

#[derive(Debug, Default)]
pub struct SmbiosRamSummary {
    pub total_slots: usize,
    pub populated_dimms: usize,
    pub rated_mts: Option<u32>,
    pub configured_mts: Option<u32>,
}

/// Pure parser for raw SMBIOS structure stream extracting Type 17 (Memory Device) entries.
pub fn parse_smbios_type17_memory(table_data: &[u8]) -> SmbiosRamSummary {
    let mut out = SmbiosRamSummary::default();
    let mut i = 0usize;

    while i + 4 <= table_data.len() {
        let typ = table_data[i];
        let len = table_data[i + 1] as usize;
        if len < 4 || i + len > table_data.len() {
            break;
        }
        if typ == 127 {
            break; // End-of-table marker
        }

        if typ == 17 {
            out.total_slots += 1;
            // Offset 12..14: Size (MB; 0 = empty, 0xFFFF = unknown, 0x7FFF = extended size at 28..32)
            let size_word = if len >= 14 {
                u16::from_le_bytes([table_data[i + 12], table_data[i + 13]])
            } else {
                0
            };
            if size_word > 0 && size_word != 0xFFFF {
                out.populated_dimms += 1;
                // Offset 21..23: Rated Speed (MT/s)
                if len >= 23 {
                    let sp = u16::from_le_bytes([table_data[i + 21], table_data[i + 22]]) as u32;
                    if (800..=12000).contains(&sp) {
                        out.rated_mts = Some(out.rated_mts.map_or(sp, |cur| cur.max(sp)));
                    }
                }
                // Offset 32..34: Configured Memory Speed (MT/s, SMBIOS 2.7+)
                if len >= 34 {
                    let cfg = u16::from_le_bytes([table_data[i + 32], table_data[i + 33]]) as u32;
                    if (800..=12000).contains(&cfg) {
                        out.configured_mts =
                            Some(out.configured_mts.map_or(cfg, |cur| cur.min(cfg)));
                    }
                }
            }
        }

        // Skip formatted section + double-NUL terminated string-set
        let mut next = i + len;
        while next + 1 < table_data.len() {
            if table_data[next] == 0 && table_data[next + 1] == 0 {
                next += 2;
                break;
            }
            next += 1;
        }
        if next <= i {
            break;
        }
        i = next;
    }

    out
}

fn check_gpu_msi_and_rebar() -> HealthCheckItem {
    let mut primary_gpu = String::new();
    let mut vendor_id: u32 = 0;

    if let Ok(factory) = unsafe { CreateDXGIFactory1::<IDXGIFactory1>() } {
        let mut best_vram = 0u64;
        let mut idx = 0u32;
        while let Ok(adapter) = unsafe { factory.EnumAdapters1(idx) } {
            idx += 1;
            if let Ok(desc) = unsafe { adapter.GetDesc1() } {
                if (desc.Flags & (DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32)) != 0 {
                    continue;
                }
                let vram = desc.DedicatedVideoMemory as u64;
                if primary_gpu.is_empty() || vram > best_vram {
                    let end = desc
                        .Description
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(desc.Description.len());
                    primary_gpu = String::from_utf16_lossy(&desc.Description[..end])
                        .trim()
                        .to_string();
                    vendor_id = desc.VendorId;
                    best_vram = vram;
                }
            }
        }
    }

    // Scan HKLM\SYSTEM\CurrentControlSet\Enum\PCI for matching display adapter MSI mode status (read-only)
    let mut gpu_msi_enabled: Option<bool> = None;
    let ven_tag = format!("VEN_{vendor_id:04X}");
    if vendor_id != 0 {
        for dev in enum_subkeys(HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Enum\PCI") {
            if !dev.to_ascii_uppercase().contains(&ven_tag) {
                continue;
            }
            let dev_path = format!(r"SYSTEM\CurrentControlSet\Enum\PCI\{dev}");
            for inst in enum_subkeys(HKEY_LOCAL_MACHINE, &dev_path) {
                let inst_path = format!(r"{dev_path}\{inst}");
                let cls =
                    read_reg_string(HKEY_LOCAL_MACHINE, &inst_path, "Class").unwrap_or_default();
                let cls_guid = read_reg_string(HKEY_LOCAL_MACHINE, &inst_path, "ClassGUID")
                    .unwrap_or_default();
                if !cls.eq_ignore_ascii_case("Display")
                    && !cls_guid.eq_ignore_ascii_case("{4d36e968-e325-11ce-bfc1-08002be10318}")
                {
                    continue;
                }
                let msi_path = format!(
                    r"{inst_path}\Device Parameters\Interrupt Management\MessageSignaledInterruptProperties"
                );
                if let Some(msi) = read_reg_dword(HKEY_LOCAL_MACHINE, &msi_path, "MSISupported") {
                    gpu_msi_enabled = Some(msi == 1);
                    break;
                }
            }
            if gpu_msi_enabled.is_some() {
                break;
            }
        }
    }

    let low_gpu = primary_gpu.to_ascii_lowercase();
    let rebar_capable = low_gpu.contains("rtx 30")
        || low_gpu.contains("rtx 40")
        || low_gpu.contains("rtx 50")
        || low_gpu.contains("rx 6")
        || low_gpu.contains("rx 7")
        || low_gpu.contains("rx 9")
        || low_gpu.contains("intel(r) arc");

    let (status, value, detail, rec) = match gpu_msi_enabled {
        Some(true) => (
            HealthSeverity::Ok,
            format!(
                "MSI Mode ON · {}",
                if rebar_capable {
                    "ReBAR-capable GPU"
                } else {
                    "ReBAR N/A (pre-RTX 30)"
                }
            ),
            format!(
                "{} is using low-latency Message-Signaled Interrupts (MSI/MSI-X) instead of shared legacy IRQs.",
                if primary_gpu.is_empty() { "Primary GPU" } else { &primary_gpu }
            ),
            None,
        ),
        Some(false) => (
            HealthSeverity::Warning,
            "Legacy Line IRQ (MSI OFF)".into(),
            format!(
                "{} is configured for legacy shared IRQ lines instead of MSI Mode, which can increase DPC latency.",
                if primary_gpu.is_empty() { "Primary GPU" } else { &primary_gpu }
            ),
            Some("Check GPU driver / BIOS PCIe settings; modern NVIDIA & AMD GPUs perform best with MSI Mode enabled.".into()),
        ),
        None => (
            HealthSeverity::Info,
            if primary_gpu.is_empty() {
                "PCI GPU MSI N/A".into()
            } else {
                primary_gpu.clone()
            },
            "GPU interrupt properties are managed automatically by the display driver.".into(),
            None,
        ),
    };

    HealthCheckItem {
        id: "gpu_msi".into(),
        category: "GPU & PCIe".into(),
        title: "GPU Interrupt Mode (MSI) & ReBAR".into(),
        status,
        value,
        detail,
        recommendation: rec,
    }
}

fn check_hags() -> HealthCheckItem {
    let val = read_reg_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers",
        "HwSchMode",
    );
    let enabled = val == Some(2);
    HealthCheckItem {
        id: "hags".into(),
        category: "GPU & PCIe".into(),
        title: "Hardware-Accelerated GPU Scheduling (HAGS)".into(),
        status: if enabled {
            HealthSeverity::Ok
        } else {
            HealthSeverity::Info
        },
        value: if enabled { "Enabled" } else { "Off" }.into(),
        detail: if enabled {
            "GPU frame scheduling is offloaded to the dedicated GPU processor (required for DLSS Frame Generation).".into()
        } else {
            "Currently off in Windows Graphics Settings.".into()
        },
        recommendation: if enabled {
            None
        } else {
            Some("Optional: enable in Windows Settings → System → Display → Graphics → Default graphics settings.".into())
        },
    }
}

fn check_windowed_games_optimizations(ctx: &ActiveUserContext) -> HealthCheckItem {
    let raw = read_user_string(
        ctx,
        r"Software\Microsoft\DirectX\UserGpuPreferences",
        "DirectXUserGlobalSettings",
    )
    .unwrap_or_default();
    let disabled = raw.contains("SwapEffectUpgradeEnable=0");
    let enabled = !disabled;
    HealthCheckItem {
        id: "windowed_opt".into(),
        category: "Display".into(),
        title: "Windowed Games Optimizations (Flip Model)".into(),
        status: if enabled {
            HealthSeverity::Ok
        } else {
            HealthSeverity::Warning
        },
        value: if enabled { "Enabled" } else { "Disabled" }.into(),
        detail: if enabled {
            "DirectX 10/11 borderless games use the low-latency flip presentation model with Auto HDR & VRR support.".into()
        } else {
            "Windowed games optimizations are turned off, increasing borderless-window input latency.".into()
        },
        recommendation: if enabled {
            None
        } else {
            Some("Enable 'Windowed Games Optimizations' in ZeroState → Optimizer.".into())
        },
    }
}

fn check_mouse_acceleration(ctx: &ActiveUserContext) -> HealthCheckItem {
    let speed = read_user_string(ctx, r"Control Panel\Mouse", "MouseSpeed").unwrap_or_default();
    let t1 = read_user_string(ctx, r"Control Panel\Mouse", "MouseThreshold1").unwrap_or_default();
    let t2 = read_user_string(ctx, r"Control Panel\Mouse", "MouseThreshold2").unwrap_or_default();

    let accel_on = speed != "0" || t1 != "0" || t2 != "0";
    HealthCheckItem {
        id: "mouse_accel".into(),
        category: "Input".into(),
        title: "Mouse Acceleration (Enhance Pointer Precision)".into(),
        status: if accel_on {
            HealthSeverity::Warning
        } else {
            HealthSeverity::Ok
        },
        value: if accel_on {
            "ON (Non-Linear Aim)".into()
        } else {
            "OFF (1:1 Raw Input)".into()
        },
        detail: if accel_on {
            "Windows Enhance Pointer Precision is enabled — mouse sensitivity varies with movement speed.".into()
        } else {
            "Enhance Pointer Precision is disabled for consistent 1:1 cursor & aim tracking.".into()
        },
        recommendation: if accel_on {
            Some("Disable Mouse Acceleration in 1 click under ZeroState → Optimizer.".into())
        } else {
            None
        },
    }
}

fn check_game_mode_and_dvr(ctx: &ActiveUserContext) -> HealthCheckItem {
    let gm = read_user_dword(ctx, r"Software\Microsoft\GameBar", "AutoGameModeEnabled")
        .unwrap_or(1)
        != 0;
    let dvr_app = read_user_dword(
        ctx,
        r"Software\Microsoft\Windows\CurrentVersion\GameDVR",
        "AppCaptureEnabled",
    )
    .unwrap_or(0)
        != 0;
    let dvr_cfg =
        read_user_dword(ctx, r"System\GameConfigStore", "GameDVR_Enabled").unwrap_or(0) != 0;
    let dvr_on = dvr_app || dvr_cfg;

    let (status, val, rec) = match (gm, dvr_on) {
        (true, false) => (HealthSeverity::Ok, "Game Mode ON · DVR OFF".into(), None),
        (true, true) => (
            HealthSeverity::Warning,
            "Game Mode ON · DVR Recording ON".into(),
            Some("Disable Xbox Game DVR in ZeroState → Optimizer to stop background GPU capture overhead.".into()),
        ),
        (false, false) => (
            HealthSeverity::Warning,
            "Game Mode OFF · DVR OFF".into(),
            Some("Enable Windows Game Mode in ZeroState → Optimizer to prioritize game threads.".into()),
        ),
        (false, true) => (
            HealthSeverity::Warning,
            "Game Mode OFF · DVR Recording ON".into(),
            Some("Enable Game Mode and disable Xbox Game DVR in ZeroState → Optimizer.".into()),
        ),
    };

    HealthCheckItem {
        id: "gamemode_dvr".into(),
        category: "Windows".into(),
        title: "Windows Game Mode & Xbox Game DVR".into(),
        status,
        value: val,
        detail: "Game Mode prioritizes foreground game threads; disabling Game DVR prevents silent background encoding.".into(),
        recommendation: rec,
    }
}

fn check_steam_webhelper_accel(ctx: &ActiveUserContext) -> Option<HealthCheckItem> {
    // Only show if Steam exists in HKCU
    let steam_exe = read_user_string(ctx, r"Software\Valve\Steam", "SteamExe")?;
    if steam_exe.is_empty() {
        return None;
    }
    let gpu_accel =
        read_user_dword(ctx, r"Software\Valve\Steam", "GPUAccelWebViewsV3").unwrap_or(1);
    let h264 = read_user_dword(ctx, r"Software\Valve\Steam", "H264HWAccel").unwrap_or(1);
    let optimized = gpu_accel == 0 && h264 == 0;

    Some(HealthCheckItem {
        id: "steam_webhelper".into(),
        category: "Launchers".into(),
        title: "Steam WebHelper GPU/RAM Tax".into(),
        status: if optimized {
            HealthSeverity::Ok
        } else {
            HealthSeverity::Warning
        },
        value: if optimized {
            "Optimized (GPU WebViews OFF)".into()
        } else {
            "Default (GPU WebViews ON)".into()
        },
        detail: if optimized {
            "Steam Chromium hardware acceleration is disabled, lowering idle VRAM & RAM usage while keeping Store/Chat intact.".into()
        } else {
            "Steam's Chromium UI uses GPU acceleration & extra RAM in the background (often 500–800 MB).".into()
        },
        recommendation: if optimized {
            None
        } else {
            Some("Toggle 'Optimize Steam WebHelper' in ZeroState → Optimizer (100% anti-cheat safe & reversible).".into())
        },
    })
}

fn check_edge_background_boost(ctx: &ActiveUserContext) -> HealthCheckItem {
    let bg = read_user_dword(
        ctx,
        r"Software\Policies\Microsoft\Edge",
        "BackgroundModeEnabled",
    )
    .or_else(|| {
        read_reg_dword(
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Policies\Microsoft\Edge",
            "BackgroundModeEnabled",
        )
    });
    let boost = read_user_dword(
        ctx,
        r"Software\Policies\Microsoft\Edge",
        "StartupBoostEnabled",
    )
    .or_else(|| {
        read_reg_dword(
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Policies\Microsoft\Edge",
            "StartupBoostEnabled",
        )
    });
    let off = bg == Some(0) && boost == Some(0);
    HealthCheckItem {
        id: "edge_boost".into(),
        category: "Windows".into(),
        title: "Microsoft Edge Background & Startup Boost".into(),
        status: if off {
            HealthSeverity::Ok
        } else {
            HealthSeverity::Info
        },
        value: if off {
            "Disabled (Zero Idle Edge)".into()
        } else {
            "Active (Preloads at Sign-In)".into()
        },
        detail: if off {
            "Edge will not silently preload processes at boot or stay resident in RAM after closing.".into()
        } else {
            "Edge Startup Boost keeps hidden browser processes resident in memory even when unused."
                .into()
        },
        recommendation: if off {
            None
        } else {
            Some("Disable 'Edge Background & Startup Boost' in ZeroState → Optimizer.".into())
        },
    }
}

fn check_system_drive_and_caches(
    caches: &[CacheFolderSummary],
    total_cache_mb: u64,
) -> HealthCheckItem {
    let mut avail_bytes: u64 = 0;
    let mut total_bytes: u64 = 0;
    let root_w = to_wide_nul(r"C:\");
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            PCWSTR(root_w.as_ptr()),
            Some(&mut avail_bytes),
            Some(&mut total_bytes),
            None,
        )
    }
    .is_ok();

    let free_gb = if ok {
        avail_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
    } else {
        0.0
    };
    let low_disk = ok && free_gb < 20.0;
    let big_cache = total_cache_mb >= 1024;

    let (status, rec) = if low_disk {
        (
            HealthSeverity::Warning,
            Some("Free up space on C: (SSDs throttle write speeds when <15% free) — start with ZeroState's Safe Shader & Temp Cache Cleaner.".into()),
        )
    } else if big_cache {
        (
            HealthSeverity::Info,
            Some(format!(
                "You can safely reclaim ~{:.1} GB of stale GPU shader & temp caches in ZeroState → Optimizer.",
                total_cache_mb as f64 / 1024.0
            )),
        )
    } else {
        (HealthSeverity::Ok, None)
    };

    let present_cnt = caches.iter().filter(|c| c.exists && c.size_mb > 0).count();
    HealthCheckItem {
        id: "storage_cache".into(),
        category: "Storage & Caches".into(),
        title: "System Drive Headroom & Shader Caches".into(),
        status,
        value: format!("{free_gb:.1} GB free on C: · {total_cache_mb} MB caches"),
        detail: format!(
            "Measured {present_cnt} shader/temp cache folders totaling {total_cache_mb} MB (NVIDIA DXCache/GLCache, DirectX Shader Cache, AMD DxCache, Temp)."
        ),
        recommendation: rec,
    }
}

fn check_memory_and_pagefile() -> HealthCheckItem {
    let mem = crate::mem_purge::query_memory_snapshot();
    let pf_reg = read_reg_string(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management",
        "PagingFiles",
    )
    .unwrap_or_default();
    let pagefile_disabled = pf_reg.trim().is_empty();
    let high_pressure = mem.memory_load_percent >= 80;

    let (status, rec) = if pagefile_disabled {
        (
            HealthSeverity::Warning,
            Some("Re-enable System Managed Pagefile — disabling it causes crashes in modern AAA games on 16–32 GB systems.".into()),
        )
    } else if high_pressure {
        (
            HealthSeverity::Warning,
            Some("High current RAM load — click 'Clean now' before launching games to reclaim background bloat memory.".into()),
        )
    } else {
        (HealthSeverity::Ok, None)
    };

    HealthCheckItem {
        id: "mem_pagefile".into(),
        category: "Memory".into(),
        title: "RAM Pressure & Pagefile Safety".into(),
        status,
        value: format!(
            "{}% used ({:.1} GB free) · Pagefile {}",
            mem.memory_load_percent,
            mem.available_physical_mb as f64 / 1024.0,
            if pagefile_disabled { "OFF" } else { "Active" }
        ),
        detail: format!(
            "Total physical RAM: {:.1} GB. A Windows system-managed pagefile prevents out-of-memory crashes during heavy shader builds.",
            mem.total_physical_mb as f64 / 1024.0
        ),
        recommendation: rec,
    }
}

fn check_svchost_and_fast_startup() -> HealthCheckItem {
    let split = read_reg_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control",
        "SvcHostSplitThresholdInKB",
    )
    .unwrap_or(3_670_016);
    let total_kb = crate::mem_purge::query_memory_snapshot().total_physical_mb * 1024;
    let consolidated = total_kb > 0 && (split as u64) > total_kb;

    let fast_boot = read_reg_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Session Manager\Power",
        "HiberbootEnabled",
    )
    .unwrap_or(1)
        != 0;

    let procs = crate::proc_control::count_live_processes();
    let status = if !consolidated && procs > 200 {
        HealthSeverity::Warning
    } else {
        HealthSeverity::Ok
    };

    HealthCheckItem {
        id: "svchost_procs".into(),
        category: "Windows".into(),
        title: "Process Hygiene (SvcHost & Fast Startup)".into(),
        status,
        value: format!(
            "{procs} procs · SvcHost {} · Fast Startup {}",
            if consolidated { "Grouped" } else { "Split" },
            if fast_boot { "ON" } else { "OFF" }
        ),
        detail: if consolidated {
            "Windows Service Hosts are consolidated to reduce idle process count and context switches.".into()
        } else {
            "Windows splits individual services into dozens of separate svchost.exe processes on >=4 GB RAM PCs.".into()
        },
        recommendation: if !consolidated {
            Some("Enable 'SvcHost Grouping' in ZeroState → Optimizer (reduces ~30–40 svchost.exe processes after reboot).".into())
        } else {
            None
        },
    }
}

// ---- Dynamic cfgmgr32.dll Device Manager Error Scanner ----

type CmGetDeviceIdListSizeWFn = unsafe extern "system" fn(*mut u32, PCWSTR, u32) -> u32;
type CmGetDeviceIdListWFn = unsafe extern "system" fn(PCWSTR, *mut u16, u32, u32) -> u32;
type CmLocateDevNodeWFn = unsafe extern "system" fn(*mut u32, PCWSTR, u32) -> u32;
type CmGetDevNodeStatusFn = unsafe extern "system" fn(*mut u32, *mut u32, u32, u32) -> u32;

const CM_GETIDLIST_FILTER_PRESENT: u32 = 0x0000_0100;
const CM_LOCATE_DEVNODE_NORMAL: u32 = 0x0000_0000;
const DN_HAS_PROBLEM: u32 = 0x0000_0400;

struct CfgMgrApi {
    get_list_size: CmGetDeviceIdListSizeWFn,
    get_list: CmGetDeviceIdListWFn,
    locate: CmLocateDevNodeWFn,
    get_status: CmGetDevNodeStatusFn,
}

static CFGMGR_API: OnceLock<Option<CfgMgrApi>> = OnceLock::new();

fn load_cfgmgr() -> Option<&'static CfgMgrApi> {
    CFGMGR_API
        .get_or_init(|| {
            let hmod = unsafe { LoadLibraryA(PCSTR(c"cfgmgr32.dll".as_ptr().cast())) }.ok()?;
            unsafe {
                Some(CfgMgrApi {
                    get_list_size: std::mem::transmute::<FarProc, CmGetDeviceIdListSizeWFn>(
                        GetProcAddress(
                            hmod,
                            PCSTR(c"CM_Get_Device_ID_List_SizeW".as_ptr().cast()),
                        )?,
                    ),
                    get_list: std::mem::transmute::<FarProc, CmGetDeviceIdListWFn>(GetProcAddress(
                        hmod,
                        PCSTR(c"CM_Get_Device_ID_ListW".as_ptr().cast()),
                    )?),
                    locate: std::mem::transmute::<FarProc, CmLocateDevNodeWFn>(GetProcAddress(
                        hmod,
                        PCSTR(c"CM_Locate_DevNodeW".as_ptr().cast()),
                    )?),
                    get_status: std::mem::transmute::<FarProc, CmGetDevNodeStatusFn>(
                        GetProcAddress(hmod, PCSTR(c"CM_Get_DevNode_Status".as_ptr().cast()))?,
                    ),
                })
            }
        })
        .as_ref()
}

fn check_device_manager_errors() -> HealthCheckItem {
    let Some(api) = load_cfgmgr() else {
        return HealthCheckItem {
            id: "devmgr".into(),
            category: "Drivers".into(),
            title: "Device Manager Driver Health".into(),
            status: HealthSeverity::Info,
            value: "Unavailable".into(),
            detail: "cfgmgr32.dll could not be loaded.".into(),
            recommendation: None,
        };
    };

    let mut problems: Vec<String> = Vec::new();
    unsafe {
        let mut needed: u32 = 0;
        if (api.get_list_size)(&mut needed, PCWSTR::null(), CM_GETIDLIST_FILTER_PRESENT) == 0
            && needed > 2
            && needed < 4_000_000
        {
            let mut buf = vec![0u16; needed as usize];
            if (api.get_list)(
                PCWSTR::null(),
                buf.as_mut_ptr(),
                needed,
                CM_GETIDLIST_FILTER_PRESENT,
            ) == 0
            {
                let mut pos = 0usize;
                while pos < buf.len() && buf[pos] != 0 {
                    let end = buf[pos..]
                        .iter()
                        .position(|&c| c == 0)
                        .map(|o| pos + o)
                        .unwrap_or(buf.len());
                    let dev_id = String::from_utf16_lossy(&buf[pos..end]);
                    // Focus on PCI / ACPI / USB hardware nodes (skip user-disabled software/virtual)
                    let upper = dev_id.to_ascii_uppercase();
                    if upper.starts_with("PCI\\")
                        || upper.starts_with("ACPI\\")
                        || upper.starts_with("USB\\")
                    {
                        let mut devinst: u32 = 0;
                        if (api.locate)(
                            &mut devinst,
                            PCWSTR(buf[pos..].as_ptr()),
                            CM_LOCATE_DEVNODE_NORMAL,
                        ) == 0
                        {
                            let mut status: u32 = 0;
                            let mut prob: u32 = 0;
                            if (api.get_status)(&mut status, &mut prob, devinst, 0) == 0
                                && (status & DN_HAS_PROBLEM) != 0
                                && prob != 22
                            // Ignore code 22 (manually disabled by user)
                            {
                                problems.push(format!("{dev_id} (Code {prob})"));
                            }
                        }
                    }
                    pos = end + 1;
                }
            }
        }
    }

    if problems.is_empty() {
        HealthCheckItem {
            id: "devmgr".into(),
            category: "Drivers".into(),
            title: "Device Manager Driver Health".into(),
            status: HealthSeverity::Ok,
            value: "0 Failing Hardware Devices".into(),
            detail: "All present PCI, ACPI, and USB hardware devices initialized cleanly with no Device Manager error codes.".into(),
            recommendation: None,
        }
    } else {
        let sample = problems
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join("; ");
        HealthCheckItem {
            id: "devmgr".into(),
            category: "Drivers".into(),
            title: "Device Manager Driver Health".into(),
            status: HealthSeverity::Warning,
            value: format!("{} Problem Device(s)", problems.len()),
            detail: format!("Hardware reporting error codes: {sample}"),
            recommendation: Some("Open Device Manager and install/update the chipset or device driver for any flagged entries.".into()),
        }
    }
}

fn check_security_and_anticheat_posture() -> HealthCheckItem {
    let hvci = read_reg_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
        "Enabled",
    ) == Some(1);
    let secure_boot = read_reg_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
        "UEFISecureBootEnabled",
    ) == Some(1);
    let active_ac = crate::os_env::detect_active_kernel_anticheat_drivers();

    let ac_note = if active_ac.is_empty() {
        "Zero-Handle Shield Ready".to_string()
    } else {
        format!("Hard-Safe Locked ({})", active_ac.join(", "))
    };

    HealthCheckItem {
        id: "security_posture".into(),
        category: "Anti-Cheat & Security".into(),
        title: "Secure Boot, HVCI & Anti-Cheat Integrity".into(),
        status: HealthSeverity::Ok,
        value: format!(
            "Secure Boot {} · HVCI {} · {ac_note}",
            if secure_boot { "ON" } else { "OFF" },
            if hvci { "ON" } else { "OFF" }
        ),
        detail: "ZeroState NEVER disables Secure Boot, HVCI, CFG, or TPM attestation (required by Vanguard, RICOCHET & EA Javelin).".into(),
        recommendation: if !secure_boot {
            Some("Note: Secure Boot is off in BIOS — games using Vanguard or RICOCHET attestation may require Secure Boot enabled.".into())
        } else {
            None
        },
    }
}

fn format_diagnostics_summary(checks: &[HealthCheckItem], cache_mb: u64) -> String {
    let mut lines =
        vec!["=== ZeroState v2.2 PC Gaming Diagnostics (Read-Only, Privacy-Safe) ===".to_string()];
    for c in checks {
        let icon = match c.status {
            HealthSeverity::Ok => "[OK]  ",
            HealthSeverity::Info => "[INFO]",
            HealthSeverity::Warning => "[WARN]",
            HealthSeverity::Critical => "[CRIT]",
        };
        lines.push(format!("{icon} {:<42} : {}", c.title, c.value));
        if let Some(ref rec) = c.recommendation {
            lines.push(format!("       -> {rec}"));
        }
    }
    lines.push(format!(
        "Cleanable Shader & Temp Caches: {cache_mb} MB (NVIDIA DXCache/GLCache, D3DSCache, AMD DxCache, Temp)"
    ));
    lines.join("\n")
}

// ---------------- 2. Safe Symlink-Guarded GPU Shader & Temp Cache Cleaner ----------------

/// Measure all verified GPU shader & user temp cache directories cleanly (read-only).
pub fn measure_cleanable_caches() -> Vec<CacheFolderSummary> {
    let ctx = resolve_active_user_context();
    measure_cleanable_caches_for(&ctx)
}

fn cache_targets(ctx: &ActiveUserContext) -> Vec<(&'static str, &'static str, Option<PathBuf>)> {
    let local = ctx.local_app_data.as_ref();
    vec![
        (
            "nv_dxcache",
            "NVIDIA DXCache (DirectX Shaders)",
            local.map(|l| l.join("NVIDIA").join("DXCache")),
        ),
        (
            "nv_glcache",
            "NVIDIA GLCache (OpenGL / Vulkan Shaders)",
            local.map(|l| l.join("NVIDIA").join("GLCache")),
        ),
        (
            "d3ds_cache",
            "Windows DirectX Shader Cache (D3DSCache)",
            local.map(|l| l.join("D3DSCache")),
        ),
        (
            "amd_dxcache",
            "AMD Shader Cache (DxCache)",
            local.map(|l| l.join("AMD").join("DxCache")),
        ),
        (
            "user_temp",
            "Windows User Temp (>1h old files)",
            ctx.temp_dir.clone(),
        ),
    ]
}

fn measure_cleanable_caches_for(ctx: &ActiveUserContext) -> Vec<CacheFolderSummary> {
    let mut out = Vec::new();
    for (id, name, path_opt) in cache_targets(ctx) {
        let Some(path) = path_opt else { continue };
        let exists = path.exists() && !is_reparse_point(&path);
        let (bytes, count) = if exists {
            measure_dir_safe(&path, 0)
        } else {
            (0, 0)
        };
        out.push(CacheFolderSummary {
            id: id.to_string(),
            name: name.to_string(),
            path: path.to_string_lossy().into_owned(),
            exists,
            size_mb: bytes / (1024 * 1024),
            file_count: count,
        });
    }
    out
}

/// Safely clean verified GPU shader & stale temp caches (strictly skips symlinks/junctions & locked files,
/// never touches game installations, saves, or configs!).
pub fn clean_caches_safe() -> CacheCleanReport {
    let start = Instant::now();
    let ctx = resolve_active_user_context();
    let now = SystemTime::now();
    let one_hour = Duration::from_secs(3600);

    let mut freed_bytes: u64 = 0;
    let mut files_deleted = 0usize;
    let mut skipped_locked = 0usize;
    let mut notes = Vec::new();

    for (id, name, path_opt) in cache_targets(&ctx) {
        let Some(dir) = path_opt else { continue };
        if !dir.exists() || is_reparse_point(&dir) {
            continue;
        }
        let min_age = if id == "user_temp" {
            Some(one_hour)
        } else {
            None
        };
        let (b, del, skip) = clean_dir_recursive_safe(&dir, min_age, now, 0);
        freed_bytes = freed_bytes.saturating_add(b);
        files_deleted += del;
        skipped_locked += skip;
        if del > 0 {
            notes.push(format!(
                "{name}: freed {} MB ({del} files; {skip} in-use skipped)",
                b / (1024 * 1024)
            ));
        }
    }

    CacheCleanReport {
        freed_mb: freed_bytes / (1024 * 1024),
        files_deleted,
        skipped_locked,
        duration_ms: start.elapsed().as_millis() as u64,
        per_cache_notes: notes,
    }
}

fn is_reparse_point(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0)
        .unwrap_or(true)
}

fn measure_dir_safe(dir: &Path, depth: usize) -> (u64, usize) {
    if depth > 6 || is_reparse_point(dir) {
        return (0, 0);
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return (0, 0);
    };
    let mut bytes = 0u64;
    let mut count = 0usize;
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&p) {
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
                continue;
            }
            if meta.is_dir() {
                let (b, c) = measure_dir_safe(&p, depth + 1);
                bytes = bytes.saturating_add(b);
                count += c;
            } else if meta.is_file() {
                bytes = bytes.saturating_add(meta.len());
                count += 1;
            }
        }
    }
    (bytes, count)
}

fn clean_dir_recursive_safe(
    dir: &Path,
    min_age: Option<Duration>,
    now: SystemTime,
    depth: usize,
) -> (u64, usize, usize) {
    if depth > 5 || is_reparse_point(dir) {
        return (0, 0, 0);
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return (0, 0, 0);
    };
    let mut bytes = 0u64;
    let mut deleted = 0usize;
    let mut skipped = 0usize;

    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
            continue; // NEVER traverse symlinks or junctions!
        }
        if meta.is_dir() {
            let (b, d, s) = clean_dir_recursive_safe(&p, min_age, now, depth + 1);
            bytes = bytes.saturating_add(b);
            deleted += d;
            skipped += s;
            if depth > 0 {
                let _ = fs::remove_dir(&p); // Only succeeds if empty
            }
        } else if meta.is_file() {
            if let Some(age) = min_age {
                let too_new = meta
                    .modified()
                    .ok()
                    .and_then(|m| now.duration_since(m).ok())
                    .is_none_or(|elapsed| elapsed < age);
                if too_new {
                    continue;
                }
            }
            let sz = meta.len();
            if fs::remove_file(&p).is_ok() {
                bytes = bytes.saturating_add(sz);
                deleted += 1;
            } else {
                skipped += 1;
            }
        }
    }

    (bytes, deleted, skipped)
}

// ---------------- 3. Native Windows Event Log Gaming Errors & Stability Analyzer ----------------

type EvtHandle = isize;
type EvtQueryFn = unsafe extern "system" fn(EvtHandle, PCWSTR, PCWSTR, u32) -> EvtHandle;
type EvtNextFn =
    unsafe extern "system" fn(EvtHandle, u32, *mut EvtHandle, u32, u32, *mut u32) -> i32;
type EvtRenderFn = unsafe extern "system" fn(
    EvtHandle,
    EvtHandle,
    u32,
    u32,
    *mut c_void,
    *mut u32,
    *mut u32,
) -> i32;
type EvtCloseFn = unsafe extern "system" fn(EvtHandle) -> i32;

const EVT_QUERY_CHANNEL_PATH: u32 = 0x1;
const EVT_QUERY_REVERSE_DIRECTION: u32 = 0x200;
const EVT_RENDER_EVENT_XML: u32 = 1;

struct WevtApi {
    query: EvtQueryFn,
    next: EvtNextFn,
    render: EvtRenderFn,
    close: EvtCloseFn,
}

static WEVT_API: OnceLock<Option<WevtApi>> = OnceLock::new();

fn load_wevtapi() -> Option<&'static WevtApi> {
    WEVT_API
        .get_or_init(|| {
            let hmod = unsafe { LoadLibraryA(PCSTR(c"wevtapi.dll".as_ptr().cast())) }.ok()?;
            unsafe {
                Some(WevtApi {
                    query: std::mem::transmute::<FarProc, EvtQueryFn>(GetProcAddress(
                        hmod,
                        PCSTR(c"EvtQuery".as_ptr().cast()),
                    )?),
                    next: std::mem::transmute::<FarProc, EvtNextFn>(GetProcAddress(
                        hmod,
                        PCSTR(c"EvtNext".as_ptr().cast()),
                    )?),
                    render: std::mem::transmute::<FarProc, EvtRenderFn>(GetProcAddress(
                        hmod,
                        PCSTR(c"EvtRender".as_ptr().cast()),
                    )?),
                    close: std::mem::transmute::<FarProc, EvtCloseFn>(GetProcAddress(
                        hmod,
                        PCSTR(c"EvtClose".as_ptr().cast()),
                    )?),
                })
            }
        })
        .as_ref()
}

/// Query Windows Event Logs (`System` & `Application`) natively via `wevtapi.dll` for the last
/// `lookback_days` days, grouping repeats (`Nx`) and explaining each gaming/stability issue in plain English.
pub fn read_windows_gaming_errors(lookback_days: u32) -> WindowsErrorsReport {
    let start = Instant::now();
    let days = lookback_days.clamp(1, 30);
    let ms_window = (days as u64) * 24 * 3600 * 1000;

    let Some(api) = load_wevtapi() else {
        return WindowsErrorsReport {
            scan_duration_ms: start.elapsed().as_millis() as u64,
            lookback_days: days,
            ..Default::default()
        };
    };

    // Targeted XPath queries strictly for gaming-relevant stability & hardware fault events (super fast!)
    let sys_xpath = format!(
        "*[System[TimeCreated[timediff(@SystemTime) <= {ms_window}] and (\
        (Provider[@Name='Display'] and EventID=4101) or \
        (Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=41) or \
        (Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting'] and EventID=1001) or \
        (Provider[@Name='BugCheck'] and EventID=1001) or \
        (Provider[@Name='Microsoft-Windows-WHEA-Logger'] and (EventID=17 or EventID=18 or EventID=19 or EventID=20)) or \
        (Provider[@Name='Microsoft-Windows-Resource-Exhaustion-Detector'] and EventID=2004) or \
        (Provider[@Name='disk'] and (EventID=7 or EventID=11 or EventID=51 or EventID=153)) or \
        (Provider[@Name='Ntfs'] and (EventID=55 or EventID=98 or EventID=140)) or \
        (Provider[@Name='Microsoft-Windows-Kernel-Processor-Power'] and EventID=37)\
        )]]"
    );

    let app_xpath = format!(
        "*[System[TimeCreated[timediff(@SystemTime) <= {ms_window}] and (\
        (Provider[@Name='Application Error'] and EventID=1000) or \
        (Provider[@Name='Application Hang'] and EventID=1002)\
        )]]"
    );

    let mut grouped: BTreeMap<String, WindowsErrorEntry> = BTreeMap::new();
    let mut total_matched = 0usize;

    for (channel, xpath) in [("System", sys_xpath), ("Application", app_xpath)] {
        let xml_events = query_channel_xml(api, channel, &xpath, 150);
        for xml in xml_events {
            if let Some((group_key, entry)) = classify_event_xml(&xml) {
                total_matched += 1;
                grouped
                    .entry(group_key)
                    .and_modify(|existing| {
                        existing.count += 1;
                        if entry.latest_utc > existing.latest_utc {
                            existing.latest_utc = entry.latest_utc.clone();
                        }
                    })
                    .or_insert(entry);
            }
        }
    }

    let mut entries: Vec<WindowsErrorEntry> = grouped.into_values().collect();
    entries.sort_by(|a, b| {
        severity_rank(b.severity)
            .cmp(&severity_rank(a.severity))
            .then_with(|| b.latest_utc.cmp(&a.latest_utc))
    });

    let critical_groups = entries
        .iter()
        .filter(|e| e.severity == HealthSeverity::Critical)
        .count();
    let warning_groups = entries
        .iter()
        .filter(|e| e.severity == HealthSeverity::Warning)
        .count();

    WindowsErrorsReport {
        scan_duration_ms: start.elapsed().as_millis() as u64,
        lookback_days: days,
        total_events_matched: total_matched,
        critical_groups,
        warning_groups,
        entries,
    }
}

fn severity_rank(s: HealthSeverity) -> u8 {
    match s {
        HealthSeverity::Critical => 3,
        HealthSeverity::Warning => 2,
        HealthSeverity::Info => 1,
        HealthSeverity::Ok => 0,
    }
}

fn query_channel_xml(api: &WevtApi, channel: &str, xpath: &str, max_events: usize) -> Vec<String> {
    let ch_w = to_wide_nul(channel);
    let xp_w = to_wide_nul(xpath);
    let q_handle = unsafe {
        (api.query)(
            0,
            PCWSTR(ch_w.as_ptr()),
            PCWSTR(xp_w.as_ptr()),
            EVT_QUERY_CHANNEL_PATH | EVT_QUERY_REVERSE_DIRECTION,
        )
    };
    if q_handle == 0 {
        return Vec::new();
    }

    let mut results = Vec::new();
    let mut batch = [0isize; 16];
    let mut render_buf: Vec<u16> = vec![0u16; 4096];

    while results.len() < max_events {
        let mut returned: u32 = 0;
        let ok = unsafe {
            (api.next)(
                q_handle,
                batch.len() as u32,
                batch.as_mut_ptr(),
                2000,
                0,
                &mut returned,
            )
        };
        if ok == 0 || returned == 0 {
            break;
        }
        for &evt in &batch[..returned as usize] {
            if results.len() < max_events {
                if let Some(xml) = render_event_xml(api, evt, &mut render_buf) {
                    results.push(xml);
                }
            }
            unsafe {
                let _ = (api.close)(evt);
            }
        }
    }

    unsafe {
        let _ = (api.close)(q_handle);
    }
    results
}

fn render_event_xml(api: &WevtApi, evt: EvtHandle, buf: &mut Vec<u16>) -> Option<String> {
    let mut used_bytes: u32 = 0;
    let mut prop_cnt: u32 = 0;
    let ok = unsafe {
        (api.render)(
            0,
            evt,
            EVT_RENDER_EVENT_XML,
            (buf.len() * 2) as u32,
            buf.as_mut_ptr().cast(),
            &mut used_bytes,
            &mut prop_cnt,
        )
    };
    if ok == 0 {
        if used_bytes > 0 && used_bytes < 256_000 {
            buf.resize((used_bytes as usize / 2) + 8, 0);
            let ok2 = unsafe {
                (api.render)(
                    0,
                    evt,
                    EVT_RENDER_EVENT_XML,
                    (buf.len() * 2) as u32,
                    buf.as_mut_ptr().cast(),
                    &mut used_bytes,
                    &mut prop_cnt,
                )
            };
            if ok2 == 0 {
                return None;
            }
        } else {
            return None;
        }
    }
    let u16_len = (used_bytes as usize / 2).min(buf.len());
    let end = buf[..u16_len]
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(u16_len);
    Some(String::from_utf16_lossy(&buf[..end]))
}

/// Pure XML event classifier (tested directly with unit tests!).
pub fn classify_event_xml(xml: &str) -> Option<(String, WindowsErrorEntry)> {
    let provider = extract_xml_attr(xml, "Provider", "Name").unwrap_or_default();
    let event_id: u32 = extract_xml_tag(xml, "EventID")?.trim().parse().ok()?;
    let time_utc = extract_xml_attr(xml, "TimeCreated", "SystemTime")
        .unwrap_or_default()
        .chars()
        .take(19)
        .collect::<String>()
        .replace('T', " ");
    let data_vals = extract_all_event_data(xml);

    let (category, severity, headline, detail, advice, key_extra) = match (provider.as_str(), event_id) {
        ("Display", 4101) => {
            let drv = data_vals.first().cloned().unwrap_or_else(|| "GPU driver".into());
            (
                "GPU Reset (TDR)",
                HealthSeverity::Critical,
                format!("Display driver '{drv}' stopped responding & recovered"),
                "Windows Timeout Detection & Recovery (TDR) reset your GPU driver mid-frame.".into(),
                "Check GPU temps, unstable GPU undervolt/OC, or clean shader caches & update GPU driver.".into(),
                drv,
            )
        }
        ("Microsoft-Windows-Kernel-Power", 41) => (
            "Unexpected Shutdown",
            HealthSeverity::Critical,
            "System rebooted without cleanly shutting down (Kernel-Power 41)".into(),
            "Power loss, hard reset, thermal trip, or unstable CPU undervolt caused an abrupt shutdown.".into(),
            "Verify laptop AC adapter stability, CPU thermals, or ThrottleStop/XTU undervolt margins.".into(),
            "kp41".into(),
        ),
        ("BugCheck", 1001) | ("Microsoft-Windows-WER-SystemErrorReporting", 1001) => {
            let code = data_vals.first().cloned().unwrap_or_else(|| "BugCheck".into());
            (
                "Blue Screen (BSOD)",
                HealthSeverity::Critical,
                format!("Windows Blue Screen (Stop Code: {code})"),
                "A kernel-level stop error forced Windows to reboot and write a crash dump.".into(),
                "Check recent driver updates, RAM XMP stability, or CPU undervolt offsets.".into(),
                code,
            )
        }
        ("Microsoft-Windows-WHEA-Logger", 17..=20) => {
            let sev = if event_id == 18 || event_id == 20 {
                HealthSeverity::Critical
            } else {
                HealthSeverity::Warning
            };
            let kind = if event_id == 17 {
                "Corrected PCIe Hardware Error (WHEA 17)"
            } else if event_id == 19 {
                "Corrected CPU/Cache/Memory Error (WHEA 19)"
            } else {
                "Fatal Hardware Error (WHEA)"
            };
            (
                "WHEA Hardware",
                sev,
                kind.into(),
                "Hardware detected a link retry or cache/memory correction — repeated WHEA warnings cause micro-stutters.".into(),
                "Test RAM stability, slightly relax aggressive CPU undervolts/Curve Optimizer, and verify GPU/NVMe seating.".into(),
                format!("whea{event_id}"),
            )
        }
        ("Microsoft-Windows-Resource-Exhaustion-Detector", 2004) => {
            let top_app = data_vals.first().cloned().unwrap_or_else(|| "multiple apps".into());
            (
                "Low Memory (OOM)",
                HealthSeverity::Warning,
                format!("Windows ran low on virtual memory (top consumer: {top_app})"),
                "Commit limit was nearly exhausted — causes severe stutter or sudden game crashes on 16 GB systems.".into(),
                "Run ZeroState 'Clean now' before gaming and ensure Windows System-Managed Pagefile is enabled.".into(),
                top_app,
            )
        }
        ("disk", 7 | 11 | 51 | 153) | ("Ntfs", 55 | 98 | 140) => (
            "Storage / SSD Error",
            HealthSeverity::Critical,
            format!("Drive/Filesystem I/O error ({provider} Event {event_id})"),
            "Windows logged a retried read, I/O timeout, or NTFS corruption warning on a storage drive.".into(),
            "Run 'chkdsk' / check SSD SMART wear & NVMe temperatures; back up important files if repeating.".into(),
            format!("{provider}{event_id}"),
        ),
        ("Microsoft-Windows-Kernel-Processor-Power", 37) => (
            "CPU Thermal / Power Throttle",
            HealthSeverity::Warning,
            "CPU clock speed limited by firmware thermal or power cap (Event 37)".into(),
            "Laptop EC/BIOS throttled CPU frequency due to heat, battery power, or shared TDP limits.".into(),
            "Ensure AC charger is firmly connected, clean laptop fans/vents, and use ZeroState's Laptop Thermal Governor.".into(),
            "kpp37".into(),
        ),
        ("Application Error", 1000) => {
            let app = data_vals.first().cloned().unwrap_or_else(|| "Unknown app".into());
            let module = data_vals.get(3).cloned().unwrap_or_else(|| "unknown module".into());
            (
                "App / Game Crash",
                HealthSeverity::Warning,
                format!("{app} crashed (faulting module: {module})"),
                format!("Windows Application Error 1000 recorded for {app} inside {module}."),
                "If this is a game crash, clean GPU shader caches and verify game files via Steam/launcher.".into(),
                format!("{app}|{module}"),
            )
        }
        ("Application Hang", 1002) => {
            let app = data_vals.first().cloned().unwrap_or_else(|| "Unknown app".into());
            (
                "App / Game Freeze",
                HealthSeverity::Warning,
                format!("{app} stopped interacting with Windows (Hang 1002)"),
                format!("Windows recorded a UI/render thread freeze for {app}."),
                "Check for background disk/RAM pressure or driver hangs coinciding with this timestamp.".into(),
                app,
            )
        }
        _ => return None,
    };

    let group_key = format!("{provider}:{event_id}:{key_extra}");
    Some((
        group_key,
        WindowsErrorEntry {
            category: category.to_string(),
            severity,
            provider,
            event_id,
            count: 1,
            latest_utc: time_utc,
            headline,
            detail,
            advice,
        },
    ))
}

fn extract_xml_attr(xml: &str, tag: &str, attr: &str) -> Option<String> {
    let tag_needle = format!("<{tag}");
    let start = xml.find(&tag_needle)?;
    let rest = &xml[start..];
    let tag_end = rest.find('>')?;
    let header = &rest[..tag_end];
    let attr_needle = format!("{attr}='");
    if let Some(a) = header.find(&attr_needle) {
        let v = &header[a + attr_needle.len()..];
        return Some(v[..v.find('\'')?].to_string());
    }
    let attr_needle_dq = format!("{attr}=\"");
    if let Some(a) = header.find(&attr_needle_dq) {
        let v = &header[a + attr_needle_dq.len()..];
        return Some(v[..v.find('"')?].to_string());
    }
    None
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let s = xml.find(&open)?;
    let after_open = &xml[s..];
    let gt = after_open.find('>')?;
    let body = &after_open[gt + 1..];
    let e = body.find(&close)?;
    Some(body[..e].to_string())
}

fn extract_all_event_data(xml: &str) -> Vec<String> {
    let mut vals = Vec::new();
    let mut rest = xml;
    while let Some(pos) = rest.find("<Data") {
        let after = &rest[pos..];
        let Some(gt) = after.find('>') else { break };
        if after[..gt].ends_with('/') {
            rest = &after[gt + 1..];
            continue;
        }
        let body = &after[gt + 1..];
        let Some(end) = body.find("</Data>") else {
            break;
        };
        let val = body[..end].trim();
        if !val.is_empty() {
            vals.push(val.to_string());
        }
        rest = &body[end + 7..];
    }
    vals
}

// ---------------- 4. Read-Only Real-Time OS Timer & Scheduling Latency Probe ----------------

/// Execute a strictly read-only, zero-driver, zero-handle OS scheduling wake-up jitter probe.
/// Uses a `1.25 ms` (1250 µs) high-resolution interval (immune to `0.500 ms` timer aliasing)
/// on a `THREAD_PRIORITY_TIME_CRITICAL` thread to measure true OS scheduling stalls.
pub fn run_latency_jitter_probe(duration_secs: u32) -> LatencyProbeReport {
    let secs = duration_secs.clamp(2, 15);
    let timer_res_ms = crate::os_env::query_timer_resolution_100ns()
        .map(|(_, _, cur)| (cur as f64) / 10_000.0)
        .unwrap_or(15.625);

    // Run on a dedicated short-lived thread with elevated priority so we never mutate caller thread priority
    let handle = std::thread::spawn(move || {
        unsafe {
            let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
        }

        // Target interval: 1,250 us (1.25 ms) — prime relative to 500 us / 1000 us timer ticks
        let target_us: f64 = 1250.0;
        let sleep_step = Duration::from_micros(1250);

        // Brief 150 ms warm-up so CPU frequency ramps cleanly before measuring
        let warmup_end = Instant::now() + Duration::from_millis(150);
        while Instant::now() < warmup_end {
            std::thread::sleep(sleep_step);
        }

        let mut jitters_us: Vec<f64> = Vec::with_capacity((secs as usize) * 800);
        let end = Instant::now() + Duration::from_secs(secs as u64);
        while Instant::now() < end {
            let t0 = Instant::now();
            std::thread::sleep(sleep_step);
            let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
            let overshoot = (elapsed_us - target_us).max(0.0);
            jitters_us.push(overshoot);
        }
        jitters_us
    });

    let mut samples = handle.join().unwrap_or_default();
    if samples.is_empty() {
        return LatencyProbeReport {
            duration_secs: secs,
            timer_resolution_ms: timer_res_ms,
            verdict: "Unavailable".into(),
            advice: "Could not collect scheduling jitter samples.".into(),
            ..Default::default()
        };
    }

    samples.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = samples.len();
    let pct = |p: f64| -> f64 {
        let idx = ((p * (n.saturating_sub(1) as f64)).round() as usize).min(n - 1);
        (samples[idx] * 10.0).round() / 10.0
    };

    let p50 = pct(0.50);
    let p95 = pct(0.95);
    let p99 = pct(0.99);
    let max_us = (samples[n - 1] * 10.0).round() / 10.0;
    let stalls_500 = samples.iter().filter(|&&x| x > 500.0).count();
    let stalls_2000 = samples.iter().filter(|&&x| x > 2000.0).count();

    // Interpret honestly relative to Windows' default 15.6 ms vs gaming 1.0 ms timer tick!
    let (verdict, advice) = if timer_res_ms > 2.5 {
        (
            format!("Idle OS Timer ({timer_res_ms:.1} ms tick)"),
            "Windows is currently at its power-saving desktop timer tick (~15.6 ms) because no game is open. When a game launches, timer resolution drops to ~0.5–1.0 ms automatically.".into(),
        )
    } else if p99 <= 400.0 && stalls_2000 == 0 {
        (
            "Razor-Clean Latency".into(),
            format!("p99 wake-up jitter is {p99:.0} µs with zero >2 ms stalls — OS scheduler is clean and ready for low-stutter gameplay."),
        )
    } else if stalls_2000 == 0 && p99 <= 1200.0 {
        (
            "Good / Normal".into(),
            format!("p99 wake-up jitter is {p99:.0} µs ({stalls_500} spikes >500 µs). Click 'Clean now' before gaming to quiet background timers."),
        )
    } else {
        (
            "Elevated Scheduling Stalls".into(),
            format!("Detected {stalls_2000} severe >2 ms wake-up stalls (max {max_us:.0} µs). Check Windows Errors for GPU/WHEA warnings, run 'Clean now', and verify AC power."),
        )
    };

    LatencyProbeReport {
        duration_secs: secs,
        sample_count: n,
        timer_resolution_ms: (timer_res_ms * 1000.0).round() / 1000.0,
        p50_jitter_us: p50,
        p95_jitter_us: p95,
        p99_jitter_us: p99,
        max_jitter_us: max_us,
        stalls_over_500us: stalls_500,
        stalls_over_2000us: stalls_2000,
        verdict,
        advice,
    }
}

// ---------------- Registry & UTF-16 Helpers ----------------

fn enum_subkeys(root: HKEY, subkey: &str) -> Vec<String> {
    let mut out = Vec::new();
    let (hkey, close_needed) = if subkey.is_empty() {
        (root, false)
    } else {
        let w = to_wide_nul(subkey);
        let mut h = HKEY::default();
        if unsafe { RegOpenKeyExW(root, PCWSTR(w.as_ptr()), 0, KEY_ENUMERATE_SUB_KEYS, &mut h) }
            != ERROR_SUCCESS
        {
            return out;
        }
        (h, true)
    };

    let mut idx = 0u32;
    let mut name_buf = vec![0u16; 256];
    loop {
        let mut len = name_buf.len() as u32;
        let st = unsafe {
            RegEnumKeyExW(
                hkey,
                idx,
                PWSTR(name_buf.as_mut_ptr()),
                &mut len,
                None,
                PWSTR::null(),
                None,
                None,
            )
        };
        if st != ERROR_SUCCESS {
            break;
        }
        idx += 1;
        out.push(String::from_utf16_lossy(&name_buf[..len as usize]));
    }

    if close_needed {
        let _ = unsafe { RegCloseKey(hkey) };
    }
    out
}

fn read_reg_dword(root: HKEY, subkey: &str, value_name: &str) -> Option<u32> {
    let sk = to_wide_nul(subkey);
    let vn = to_wide_nul(value_name);
    let mut hkey = HKEY::default();
    if unsafe { RegOpenKeyExW(root, PCWSTR(sk.as_ptr()), 0, KEY_READ, &mut hkey) } != ERROR_SUCCESS
    {
        return None;
    }
    let mut data: u32 = 0;
    let mut size: u32 = std::mem::size_of::<u32>() as u32;
    let mut typ = windows::Win32::System::Registry::REG_VALUE_TYPE(0);
    let ok = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(vn.as_ptr()),
            None,
            Some(&mut typ),
            Some((&mut data as *mut u32).cast()),
            Some(&mut size),
        )
    } == ERROR_SUCCESS
        && typ == REG_DWORD;
    let _ = unsafe { RegCloseKey(hkey) };
    ok.then_some(data)
}

fn read_reg_string(root: HKEY, subkey: &str, value_name: &str) -> Option<String> {
    let sk = to_wide_nul(subkey);
    let vn = to_wide_nul(value_name);
    let mut hkey = HKEY::default();
    if unsafe { RegOpenKeyExW(root, PCWSTR(sk.as_ptr()), 0, KEY_READ, &mut hkey) } != ERROR_SUCCESS
    {
        return None;
    }
    let mut size: u32 = 0;
    let mut typ = windows::Win32::System::Registry::REG_VALUE_TYPE(0);
    let st = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(vn.as_ptr()),
            None,
            Some(&mut typ),
            None,
            Some(&mut size),
        )
    };
    if st != ERROR_SUCCESS
        || size < 2
        || (typ != REG_SZ && typ != REG_EXPAND_SZ && typ != REG_MULTI_SZ)
    {
        let _ = unsafe { RegCloseKey(hkey) };
        return None;
    }
    let mut buf = vec![0u16; (size as usize / 2) + 2];
    let ok = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(vn.as_ptr()),
            None,
            Some(&mut typ),
            Some(buf.as_mut_ptr().cast()),
            Some(&mut size),
        )
    } == ERROR_SUCCESS;
    let _ = unsafe { RegCloseKey(hkey) };
    if !ok {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..end]))
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    let mut w: Vec<u16> = OsStr::new(s).encode_wide().collect();
    w.push(0);
    w
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smbios_type17_parser_detects_dual_channel_and_xmp_mismatch() {
        // Synthetic SMBIOS stream: 2 populated Type 17 DIMMs (rated 3600 MT/s, configured 2133 MT/s)
        let mut raw = Vec::new();
        for _ in 0..2 {
            let mut rec = vec![0u8; 34];
            rec[0] = 17; // Type 17 Memory Device
            rec[1] = 34; // Length
            rec[12..14].copy_from_slice(&8192u16.to_le_bytes()); // 8 GB DIMM
            rec[21..23].copy_from_slice(&3600u16.to_le_bytes()); // Rated 3600 MT/s
            rec[32..34].copy_from_slice(&2133u16.to_le_bytes()); // Configured 2133 MT/s (XMP off!)
            raw.extend_from_slice(&rec);
            raw.extend_from_slice(&[0, 0]); // Double NUL string terminator
        }
        let parsed = parse_smbios_type17_memory(&raw);
        assert_eq!(parsed.total_slots, 2);
        assert_eq!(parsed.populated_dimms, 2);
        assert_eq!(parsed.rated_mts, Some(3600));
        assert_eq!(parsed.configured_mts, Some(2133));
    }

    #[test]
    fn event_xml_classifier_detects_gpu_tdr_and_whea_errors() {
        let tdr_xml = r#"<Event><System><Provider Name='Display'/><EventID>4101</EventID><TimeCreated SystemTime='2026-12-20T12:00:00.000Z'/></System><EventData><Data>nvlddmkm</Data></EventData></Event>"#;
        let (_, e1) = classify_event_xml(tdr_xml).expect("TDR classified");
        assert_eq!(e1.category, "GPU Reset (TDR)");
        assert_eq!(e1.severity, HealthSeverity::Critical);
        assert!(e1.headline.contains("nvlddmkm"));

        let whea_xml = r#"<Event><System><Provider Name='Microsoft-Windows-WHEA-Logger'/><EventID>17</EventID><TimeCreated SystemTime='2026-12-20T12:05:00.000Z'/></System></Event>"#;
        let (_, e2) = classify_event_xml(whea_xml).expect("WHEA classified");
        assert_eq!(e2.category, "WHEA Hardware");
        assert_eq!(e2.severity, HealthSeverity::Warning);
    }

    #[test]
    fn pc_diagnostics_and_quick_latency_probe_run_cleanly_readonly() {
        let rep = run_pc_diagnostics();
        assert!(
            rep.checks.len() >= 10,
            "expected >=10 PC gaming health checks"
        );
        assert!(!rep.plain_text_summary.is_empty());

        let lat = run_latency_jitter_probe(2);
        assert!(lat.sample_count > 10);
        assert!(lat.timer_resolution_ms > 0.0);
    }
}
