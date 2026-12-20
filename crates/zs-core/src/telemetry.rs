//! Passive, 100% Zero-Handle System Telemetry, GPU Power/VRAM & Thermal Monitor (v2.0 Anti-Cheat Safe).
//!
//! HARD ANTI-CHEAT & ZERO-IDLE-RESOURCE INVARIANTS:
//! - Opens ZERO `OpenProcess` handles against ANY target game or anti-cheat PID — ever!
//! - Uses strictly passive OS-wide read-only queries (`GetSystemTimes`, `GlobalMemoryStatusEx`,
//!   `GetSystemPowerStatus`, `pdh.dll`, `nvml.dll`, and read-only DXGI `IDXGIAdapter3`).
//! - NEVER runs a background polling loop when idle or when the UI is closed — `collect_live_telemetry`
//!   is invoked strictly ON-DEMAND while the Dashboard UI is open (or via CLI `telemetry`).
//! - Calls `nvmlShutdown()` after each on-demand snapshot so Optimus laptop dGPUs can sleep when UI closes.
//! - NEVER writes MSRs, fan curves, undervolts, registry keys, or process memory.

use std::ffi::{c_char, c_void, CStr, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::sync::OnceLock;
use windows::core::{Interface, PCSTR, PCWSTR};
use windows::Win32::Foundation::FILETIME;
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, IDXGIAdapter3, IDXGIFactory1, DXGI_ADAPTER_FLAG_SOFTWARE,
    DXGI_MEMORY_SEGMENT_GROUP_LOCAL, DXGI_QUERY_VIDEO_MEMORY_INFO,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};
use windows::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
use windows::Win32::System::Threading::GetSystemTimes;
use zs_common::ipc::LiveHardwareTelemetry;

// ---------------- Read-only NVML GPU Sensors (dynamic load, zero link dep) ----------------

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NvmlUtilization {
    gpu: u32,
    memory: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NvmlMemory {
    total: u64,
    free: u64,
    used: u64,
}

type FarProc = unsafe extern "system" fn() -> isize;

type NvmlInitV2Fn = unsafe extern "C" fn() -> i32;
type NvmlShutdownFn = unsafe extern "C" fn() -> i32;
type NvmlDeviceGetHandleByIndexV2Fn = unsafe extern "C" fn(u32, *mut *mut c_void) -> i32;
type NvmlDeviceGetNameFn = unsafe extern "C" fn(*mut c_void, *mut c_char, u32) -> i32;
type NvmlDeviceGetTemperatureFn = unsafe extern "C" fn(*mut c_void, u32, *mut u32) -> i32;
type NvmlDeviceGetUtilizationRatesFn =
    unsafe extern "C" fn(*mut c_void, *mut NvmlUtilization) -> i32;
type NvmlDeviceGetMemoryInfoFn = unsafe extern "C" fn(*mut c_void, *mut NvmlMemory) -> i32;
type NvmlDeviceGetPowerUsageFn = unsafe extern "C" fn(*mut c_void, *mut u32) -> i32;
type NvmlDeviceGetPowerLimitFn = unsafe extern "C" fn(*mut c_void, *mut u32) -> i32;
type NvmlDeviceGetClockInfoFn = unsafe extern "C" fn(*mut c_void, u32, *mut u32) -> i32;

const NVML_TEMPERATURE_GPU: u32 = 0;
const NVML_CLOCK_GRAPHICS: u32 = 0;
const NVML_CLOCK_MEM: u32 = 2;

struct NvmlApi {
    init: NvmlInitV2Fn,
    shutdown: NvmlShutdownFn,
    get_handle: NvmlDeviceGetHandleByIndexV2Fn,
    get_name: Option<NvmlDeviceGetNameFn>,
    get_temp: Option<NvmlDeviceGetTemperatureFn>,
    get_utilization: Option<NvmlDeviceGetUtilizationRatesFn>,
    get_memory: Option<NvmlDeviceGetMemoryInfoFn>,
    get_power_usage: Option<NvmlDeviceGetPowerUsageFn>,
    get_enforced_power_limit: Option<NvmlDeviceGetPowerLimitFn>,
    get_mgmt_power_limit: Option<NvmlDeviceGetPowerLimitFn>,
    get_clock: Option<NvmlDeviceGetClockInfoFn>,
}

static NVML_API: OnceLock<Option<NvmlApi>> = OnceLock::new();

fn load_nvml() -> Option<&'static NvmlApi> {
    NVML_API
        .get_or_init(|| {
            // SAFETY: Official NVIDIA Management Library (`nvml.dll`) shipped with NVIDIA drivers.
            let hmod = unsafe { LoadLibraryA(PCSTR(c"nvml.dll".as_ptr().cast())) }.ok()?;
            unsafe {
                let init = GetProcAddress(hmod, PCSTR(c"nvmlInit_v2".as_ptr().cast()))
                    .or_else(|| GetProcAddress(hmod, PCSTR(c"nvmlInit".as_ptr().cast())))?;
                let shutdown = GetProcAddress(hmod, PCSTR(c"nvmlShutdown".as_ptr().cast()))?;
                let get_handle = GetProcAddress(
                    hmod,
                    PCSTR(c"nvmlDeviceGetHandleByIndex_v2".as_ptr().cast()),
                )
                .or_else(|| {
                    GetProcAddress(hmod, PCSTR(c"nvmlDeviceGetHandleByIndex".as_ptr().cast()))
                })?;

                let get_name = GetProcAddress(hmod, PCSTR(c"nvmlDeviceGetName".as_ptr().cast()))
                    .map(|f| std::mem::transmute::<FarProc, NvmlDeviceGetNameFn>(f));
                let get_temp =
                    GetProcAddress(hmod, PCSTR(c"nvmlDeviceGetTemperature".as_ptr().cast()))
                        .map(|f| std::mem::transmute::<FarProc, NvmlDeviceGetTemperatureFn>(f));
                let get_utilization = GetProcAddress(
                    hmod,
                    PCSTR(c"nvmlDeviceGetUtilizationRates".as_ptr().cast()),
                )
                .map(|f| std::mem::transmute::<FarProc, NvmlDeviceGetUtilizationRatesFn>(f));
                let get_memory =
                    GetProcAddress(hmod, PCSTR(c"nvmlDeviceGetMemoryInfo".as_ptr().cast()))
                        .map(|f| std::mem::transmute::<FarProc, NvmlDeviceGetMemoryInfoFn>(f));
                let get_power_usage =
                    GetProcAddress(hmod, PCSTR(c"nvmlDeviceGetPowerUsage".as_ptr().cast()))
                        .map(|f| std::mem::transmute::<FarProc, NvmlDeviceGetPowerUsageFn>(f));
                let get_enforced_power_limit = GetProcAddress(
                    hmod,
                    PCSTR(c"nvmlDeviceGetEnforcedPowerLimit".as_ptr().cast()),
                )
                .map(|f| std::mem::transmute::<FarProc, NvmlDeviceGetPowerLimitFn>(f));
                let get_mgmt_power_limit = GetProcAddress(
                    hmod,
                    PCSTR(c"nvmlDeviceGetPowerManagementLimit".as_ptr().cast()),
                )
                .map(|f| std::mem::transmute::<FarProc, NvmlDeviceGetPowerLimitFn>(f));
                let get_clock =
                    GetProcAddress(hmod, PCSTR(c"nvmlDeviceGetClockInfo".as_ptr().cast()))
                        .map(|f| std::mem::transmute::<FarProc, NvmlDeviceGetClockInfoFn>(f));

                Some(NvmlApi {
                    init: std::mem::transmute::<FarProc, NvmlInitV2Fn>(init),
                    shutdown: std::mem::transmute::<FarProc, NvmlShutdownFn>(shutdown),
                    get_handle: std::mem::transmute::<FarProc, NvmlDeviceGetHandleByIndexV2Fn>(
                        get_handle,
                    ),
                    get_name,
                    get_temp,
                    get_utilization,
                    get_memory,
                    get_power_usage,
                    get_enforced_power_limit,
                    get_mgmt_power_limit,
                    get_clock,
                })
            }
        })
        .as_ref()
}

/// Complete read-only GPU live sensor snapshot (NVIDIA NVML primary, DXGI fallback for AMD/Intel).
#[derive(Debug, Clone, Default)]
pub struct GpuLiveMetrics {
    pub gpu_name: Option<String>,
    pub gpu_usage_percent: Option<u32>,
    pub gpu_mem_ctrl_percent: Option<u32>,
    pub gpu_power_watts: Option<f32>,
    pub gpu_power_limit_watts: Option<f32>,
    pub gpu_temp_c: Option<f32>,
    pub gpu_clock_mhz: Option<u32>,
    pub gpu_mem_clock_mhz: Option<u32>,
    pub vram_used_mb: Option<u64>,
    pub vram_total_mb: Option<u64>,
    pub source: &'static str,
}

/// Query full NVIDIA GPU metrics via read-only `nvml.dll` and immediately call `nvmlShutdown()`
/// so Optimus laptop GPUs can return to low-power sleep as soon as the UI closes.
fn query_nvml_full() -> Option<GpuLiveMetrics> {
    let api = load_nvml()?;
    // SAFETY: Standard read-only NVML query sequence; `nvmlShutdown` always paired with `nvmlInit_v2`.
    unsafe {
        if (api.init)() != 0 {
            return None;
        }

        let mut dev: *mut c_void = std::ptr::null_mut();
        let got_dev = (api.get_handle)(0, &mut dev) == 0 && !dev.is_null();
        if !got_dev {
            let _ = (api.shutdown)();
            return None;
        }

        let mut out = GpuLiveMetrics {
            source: "NVML + Win32",
            ..Default::default()
        };

        if let Some(f) = api.get_name {
            let mut buf = [0i8; 96];
            if f(dev, buf.as_mut_ptr(), buf.len() as u32) == 0 {
                buf[buf.len() - 1] = 0;
                if let Ok(s) = CStr::from_ptr(buf.as_ptr()).to_str() {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        out.gpu_name = Some(trimmed.to_string());
                    }
                }
            }
        }

        if let Some(f) = api.get_utilization {
            let mut util = NvmlUtilization::default();
            if f(dev, &mut util) == 0 {
                out.gpu_usage_percent = Some(util.gpu.min(100));
                out.gpu_mem_ctrl_percent = Some(util.memory.min(100));
            }
        }

        if let Some(f) = api.get_memory {
            let mut mem = NvmlMemory::default();
            if f(dev, &mut mem) == 0 && mem.total > 0 {
                out.vram_used_mb = Some(mem.used / (1024 * 1024));
                out.vram_total_mb = Some(mem.total / (1024 * 1024));
            }
        }

        if let Some(f) = api.get_power_usage {
            let mut mw: u32 = 0;
            if f(dev, &mut mw) == 0 && mw > 0 && mw < 2_000_000 {
                out.gpu_power_watts = Some((mw as f32) / 1000.0);
            }
        }

        let mut limit_mw: u32 = 0;
        if let Some(f) = api.get_enforced_power_limit {
            if f(dev, &mut limit_mw) == 0 && limit_mw > 0 && limit_mw < 2_000_000 {
                out.gpu_power_limit_watts = Some((limit_mw as f32) / 1000.0);
            }
        }
        if out.gpu_power_limit_watts.is_none() {
            if let Some(f) = api.get_mgmt_power_limit {
                if f(dev, &mut limit_mw) == 0 && limit_mw > 0 && limit_mw < 2_000_000 {
                    out.gpu_power_limit_watts = Some((limit_mw as f32) / 1000.0);
                }
            }
        }

        if let Some(f) = api.get_temp {
            let mut temp_c: u32 = 0;
            if f(dev, NVML_TEMPERATURE_GPU, &mut temp_c) == 0 && temp_c > 0 && temp_c < 130 {
                out.gpu_temp_c = Some(temp_c as f32);
            }
        }

        if let Some(f) = api.get_clock {
            let mut gfx_mhz: u32 = 0;
            if f(dev, NVML_CLOCK_GRAPHICS, &mut gfx_mhz) == 0 && gfx_mhz > 0 {
                out.gpu_clock_mhz = Some(gfx_mhz);
            }
            let mut mem_mhz: u32 = 0;
            if f(dev, NVML_CLOCK_MEM, &mut mem_mhz) == 0 && mem_mhz > 0 {
                out.gpu_mem_clock_mhz = Some(mem_mhz);
            }
        }

        let _ = (api.shutdown)();
        Some(out)
    }
}

/// Universal read-only DXGI fallback selecting the primary discrete hardware GPU
/// (highest `DedicatedVideoMemory`, skipping Microsoft Basic Render Driver).
fn query_dxgi_primary_gpu() -> Option<GpuLiveMetrics> {
    // SAFETY: Strictly read-only DXGI factory & hardware adapter enumeration.
    let factory = unsafe { CreateDXGIFactory1::<IDXGIFactory1>() }.ok()?;

    let mut best_name: Option<String> = None;
    let mut best_total_bytes: u64 = 0;
    let mut best_used_bytes: u64 = 0;

    let mut index: u32 = 0;
    loop {
        let Ok(adapter1) = (unsafe { factory.EnumAdapters1(index) }) else {
            break;
        };
        index += 1;

        let Ok(desc) = (unsafe { adapter1.GetDesc1() }) else {
            continue;
        };
        if (desc.Flags & (DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32)) != 0 {
            continue;
        }

        let total_vram = desc.DedicatedVideoMemory as u64;
        if best_name.is_none() || total_vram > best_total_bytes {
            let end = desc
                .Description
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(desc.Description.len());
            let name = String::from_utf16_lossy(&desc.Description[..end])
                .trim()
                .to_string();

            let mut used_bytes: u64 = 0;
            if let Ok(adapter3) = adapter1.cast::<IDXGIAdapter3>() {
                let mut info = DXGI_QUERY_VIDEO_MEMORY_INFO::default();
                if unsafe {
                    adapter3.QueryVideoMemoryInfo(0, DXGI_MEMORY_SEGMENT_GROUP_LOCAL, &mut info)
                }
                .is_ok()
                {
                    used_bytes = info.CurrentUsage;
                }
            }

            best_name = if name.is_empty() { None } else { Some(name) };
            best_total_bytes = total_vram;
            best_used_bytes = used_bytes;
        }
    }

    best_name.map(|name| GpuLiveMetrics {
        gpu_name: Some(name),
        vram_used_mb: Some(best_used_bytes / (1024 * 1024)),
        vram_total_mb: if best_total_bytes > 0 {
            Some(best_total_bytes / (1024 * 1024))
        } else {
            None
        },
        source: "DXGI + Win32",
        ..Default::default()
    })
}

/// Query full live GPU sensors (NVML primary on NVIDIA, DXGI universal fallback on AMD/Intel).
pub fn query_gpu_live_metrics() -> GpuLiveMetrics {
    if let Some(mut nv) = query_nvml_full() {
        // Fill any missing name/VRAM from DXGI if needed
        if nv.gpu_name.is_none() || nv.vram_total_mb.is_none() {
            if let Some(dx) = query_dxgi_primary_gpu() {
                if nv.gpu_name.is_none() {
                    nv.gpu_name = dx.gpu_name;
                }
                if nv.vram_total_mb.is_none() {
                    nv.vram_total_mb = dx.vram_total_mb;
                    nv.vram_used_mb = dx.vram_used_mb;
                }
            }
        }
        return nv;
    }

    query_dxgi_primary_gpu().unwrap_or(GpuLiveMetrics {
        source: "Win32",
        ..Default::default()
    })
}

/// Passive read-only GPU temperature (°C) via NVML if an NVIDIA GPU is present.
pub fn read_gpu_temperature_c() -> Option<f32> {
    let api = load_nvml()?;
    let get_temp = api.get_temp?;
    // SAFETY: Standard read-only NVML query sequence; `nvmlShutdown` paired with `nvmlInit_v2`.
    unsafe {
        if (api.init)() != 0 {
            return None;
        }
        let mut dev: *mut c_void = std::ptr::null_mut();
        let mut temp_c: u32 = 0;
        let ok = (api.get_handle)(0, &mut dev) == 0
            && !dev.is_null()
            && get_temp(dev, NVML_TEMPERATURE_GPU, &mut temp_c) == 0;
        let _ = (api.shutdown)();
        if ok && temp_c > 0 && temp_c < 130 {
            Some(temp_c as f32)
        } else {
            None
        }
    }
}

/// Collect a complete on-demand live hardware telemetry snapshot (CPU %, CPU temp, RAM, Processes,
/// GPU Name, GPU Usage %, GPU Electricity/Watts & Limit, GPU Temp, Clocks, VRAM Used/Total, Power).
///
/// - Zero `OpenProcess` calls on any game or anti-cheat!
/// - Non-blocking after the first sample when `prev_sys_times` is persisted across UI ticks.
pub fn collect_live_telemetry_snapshot(
    prev_sys_times: &mut Option<(u64, u64, u64)>,
) -> LiveHardwareTelemetry {
    // 1. OS-wide CPU % via GetSystemTimes delta (zero OpenProcess handles!)
    let cpu_usage_percent = match (prev_sys_times.as_ref(), query_system_times()) {
        (Some(&prev), Some(cur)) => {
            *prev_sys_times = Some(cur);
            compute_cpu_delta_percent(prev, cur)
        }
        (None, Some(t0)) => {
            std::thread::sleep(std::time::Duration::from_millis(180));
            if let Some(t1) = query_system_times() {
                *prev_sys_times = Some(t1);
                compute_cpu_delta_percent(t0, t1)
            } else {
                0.0
            }
        }
        _ => 0.0,
    };

    // 2. Physical RAM snapshot (`GlobalMemoryStatusEx`)
    let mem = crate::mem_purge::query_memory_snapshot();
    let ram_used_mb = mem
        .total_physical_mb
        .saturating_sub(mem.available_physical_mb);

    // 3. Live process count (`TH32CS_SNAPPROCESS`, zero OpenProcess handles)
    let live_process_count = crate::proc_control::count_live_processes();

    // 4. GPU Name, Usage %, Electricity (Watts / Limit), Temp, Clocks, VRAM Used/Total
    let gpu = query_gpu_live_metrics();

    // 5. Optional ACPI CPU temperature (best-effort, non-blocking single read)
    let cpu_temp_c = read_acpi_cpu_temp_once();

    // 6. AC Power / Battery status (`GetSystemPowerStatus`)
    let (on_ac_power, battery_percent) = query_power_status();

    LiveHardwareTelemetry {
        cpu_usage_percent: (cpu_usage_percent * 10.0).round() / 10.0,
        cpu_temp_c,
        ram_used_mb,
        ram_total_mb: mem.total_physical_mb,
        ram_available_mb: mem.available_physical_mb,
        ram_load_percent: mem.memory_load_percent,
        live_process_count,
        gpu_name: gpu.gpu_name,
        gpu_usage_percent: gpu.gpu_usage_percent,
        gpu_mem_ctrl_percent: gpu.gpu_mem_ctrl_percent,
        gpu_power_watts: gpu.gpu_power_watts.map(|w| (w * 10.0).round() / 10.0),
        gpu_power_limit_watts: gpu.gpu_power_limit_watts.map(|w| (w * 10.0).round() / 10.0),
        gpu_temp_c: gpu.gpu_temp_c,
        gpu_clock_mhz: gpu.gpu_clock_mhz,
        gpu_mem_clock_mhz: gpu.gpu_mem_clock_mhz,
        vram_used_mb: gpu.vram_used_mb,
        vram_total_mb: gpu.vram_total_mb,
        on_ac_power,
        battery_percent,
        sensor_source: gpu.source.to_string(),
    }
}

fn query_power_status() -> (bool, Option<u8>) {
    let mut sps = SYSTEM_POWER_STATUS::default();
    // SAFETY: Stack-allocated `SYSTEM_POWER_STATUS` for read-only Win32 query.
    if unsafe { GetSystemPowerStatus(&mut sps) }.is_ok() {
        let on_ac = sps.ACLineStatus != 0;
        let pct = if sps.BatteryLifePercent <= 100 {
            Some(sps.BatteryLifePercent)
        } else {
            None
        };
        (on_ac, pct)
    } else {
        (true, None)
    }
}

fn read_acpi_cpu_temp_once() -> Option<f32> {
    let api = load_pdh()?;
    let mut query: *mut c_void = std::ptr::null_mut();
    // SAFETY: Short-lived read-only PDH query for ACPI thermal zone; always closed before return.
    unsafe {
        if (api.open_query)(PCWSTR::null(), 0, &mut query) != 0 || query.is_null() {
            return None;
        }
        let mut counter: *mut c_void = std::ptr::null_mut();
        for path in [
            r"\Thermal Zone Information(\_TZ.TZ00)\Temperature",
            r"\Thermal Zone Information(*)\Temperature",
        ] {
            let w = to_wide_nul(path);
            let mut c: *mut c_void = std::ptr::null_mut();
            if (api.add_english_counter)(query, PCWSTR(w.as_ptr()), 0, &mut c) == 0 && !c.is_null()
            {
                counter = c;
                break;
            }
        }
        let mut temp_out = None;
        if !counter.is_null() && (api.collect_query_data)(query) == 0 {
            let mut val = PdhFmtCounterValue {
                c_status: 0,
                value: PdhFmtCounterValueUnion { double_value: 0.0 },
            };
            if (api.get_formatted)(counter, PDH_FMT_DOUBLE, std::ptr::null_mut(), &mut val) == 0
                && val.c_status == 0
            {
                temp_out = acpi_thermal_to_celsius(val.value.double_value);
            }
        }
        let _ = (api.close_query)(query);
        temp_out
    }
}

// ---------------- Read-only PDH Perf Counters (Hard Page Faults/sec + ACPI Thermal) ----------------

const PDH_FMT_DOUBLE: u32 = 0x0000_0200;

#[repr(C)]
#[derive(Clone, Copy)]
union PdhFmtCounterValueUnion {
    long_value: i32,
    double_value: f64,
    large_value: i64,
    ptr: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PdhFmtCounterValue {
    c_status: u32,
    value: PdhFmtCounterValueUnion,
}

type PdhOpenQueryWFn = unsafe extern "system" fn(PCWSTR, usize, *mut *mut c_void) -> u32;
type PdhAddEnglishCounterWFn =
    unsafe extern "system" fn(*mut c_void, PCWSTR, usize, *mut *mut c_void) -> u32;
type PdhCollectQueryDataFn = unsafe extern "system" fn(*mut c_void) -> u32;
type PdhGetFormattedCounterValueFn =
    unsafe extern "system" fn(*mut c_void, u32, *mut u32, *mut PdhFmtCounterValue) -> u32;
type PdhCloseQueryFn = unsafe extern "system" fn(*mut c_void) -> u32;

struct PdhApi {
    open_query: PdhOpenQueryWFn,
    add_english_counter: PdhAddEnglishCounterWFn,
    collect_query_data: PdhCollectQueryDataFn,
    get_formatted: PdhGetFormattedCounterValueFn,
    close_query: PdhCloseQueryFn,
}

static PDH_API: OnceLock<Option<PdhApi>> = OnceLock::new();

fn load_pdh() -> Option<&'static PdhApi> {
    PDH_API
        .get_or_init(|| {
            // SAFETY: Official Windows Performance Data Helper (`pdh.dll`).
            let hmod = unsafe { LoadLibraryA(PCSTR(c"pdh.dll".as_ptr().cast())) }.ok()?;
            unsafe {
                Some(PdhApi {
                    open_query: std::mem::transmute::<FarProc, PdhOpenQueryWFn>(GetProcAddress(
                        hmod,
                        PCSTR(c"PdhOpenQueryW".as_ptr().cast()),
                    )?),
                    add_english_counter: std::mem::transmute::<FarProc, PdhAddEnglishCounterWFn>(
                        GetProcAddress(hmod, PCSTR(c"PdhAddEnglishCounterW".as_ptr().cast()))?,
                    ),
                    collect_query_data: std::mem::transmute::<FarProc, PdhCollectQueryDataFn>(
                        GetProcAddress(hmod, PCSTR(c"PdhCollectQueryData".as_ptr().cast()))?,
                    ),
                    get_formatted: std::mem::transmute::<FarProc, PdhGetFormattedCounterValueFn>(
                        GetProcAddress(
                            hmod,
                            PCSTR(c"PdhGetFormattedCounterValue".as_ptr().cast()),
                        )?,
                    ),
                    close_query: std::mem::transmute::<FarProc, PdhCloseQueryFn>(GetProcAddress(
                        hmod,
                        PCSTR(c"PdhCloseQuery".as_ptr().cast()),
                    )?),
                })
            }
        })
        .as_ref()
}

/// Convert raw Windows ACPI Thermal Zone value (Kelvin or tenths-of-Kelvin) safely into Celsius.
/// Filters out OEM static dummy ACPI placeholders (e.g. `301.0 K` / `3010` = `27.85°C` commonly
/// hardcoded on Razer/Intel laptops when no live ACPI CPU die thermal zone is wired).
pub fn acpi_thermal_to_celsius(raw: f64) -> Option<f32> {
    if (raw - 301.0).abs() < 0.05 || (raw - 3010.0).abs() < 0.5 {
        return None;
    }
    let c = if raw > 2000.0 && raw < 4500.0 {
        (raw / 10.0) - 273.15
    } else if raw > 200.0 && raw < 450.0 {
        raw - 273.15
    } else if raw > 5.0 && raw < 130.0 {
        raw
    } else {
        return None;
    };
    if (31.0..125.0).contains(&c) {
        Some(c as f32)
    } else {
        None
    }
}

/// Read-only point-in-time sample returned by `SessionPerfSampler`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PerfSample {
    pub hard_page_faults_per_sec: Option<f64>,
    pub system_cpu_percent: Option<f64>,
    pub cpu_temp_c: Option<f32>,
    pub gpu_temp_c: Option<f32>,
}

/// Lightweight 100% zero-handle PDH + `GetSystemTimes` sampler held by the session watchdog.
/// NEVER calls `OpenProcess` on any game or anti-cheat process!
pub struct SessionPerfSampler {
    pdh_query: *mut c_void,
    pages_input_counter: *mut c_void,
    thermal_counter: *mut c_void,
    prev_sys_times: Option<(u64, u64, u64)>,
}

// SAFETY: `SessionPerfSampler` is moved to and owned exclusively by the single watchdog thread.
unsafe impl Send for SessionPerfSampler {}

impl SessionPerfSampler {
    /// Initialize read-only OS-wide PDH counters (`\Memory\Pages Input/sec`, `\Thermal Zone Information`)
    /// and take an initial system CPU baseline snapshot — opening ZERO process handles.
    pub fn new() -> Self {
        let mut pdh_query: *mut c_void = std::ptr::null_mut();
        let mut pages_input_counter: *mut c_void = std::ptr::null_mut();
        let mut thermal_counter: *mut c_void = std::ptr::null_mut();

        if let Some(api) = load_pdh() {
            // SAFETY: Valid pointers for read-only PDH query initialization.
            unsafe {
                if (api.open_query)(PCWSTR::null(), 0, &mut pdh_query) == 0 && !pdh_query.is_null()
                {
                    let pages_path = to_wide_nul(r"\Memory\Pages Input/sec");
                    let _ = (api.add_english_counter)(
                        pdh_query,
                        PCWSTR(pages_path.as_ptr()),
                        0,
                        &mut pages_input_counter,
                    );

                    for path in [
                        r"\Thermal Zone Information(\_TZ.TZ00)\Temperature",
                        r"\Thermal Zone Information(*)\Temperature",
                    ] {
                        let w = to_wide_nul(path);
                        let mut c: *mut c_void = std::ptr::null_mut();
                        if (api.add_english_counter)(pdh_query, PCWSTR(w.as_ptr()), 0, &mut c) == 0
                            && !c.is_null()
                        {
                            thermal_counter = c;
                            break;
                        }
                    }

                    let _ = (api.collect_query_data)(pdh_query);
                }
            }
        }

        let prev_sys_times = query_system_times();

        Self {
            pdh_query,
            pages_input_counter,
            thermal_counter,
            prev_sys_times,
        }
    }

    /// Collect one read-only OS-wide sample (zero `OpenProcess` calls!).
    pub fn sample(&mut self) -> PerfSample {
        let mut out = PerfSample::default();

        if let Some(api) = load_pdh() {
            if !self.pdh_query.is_null() {
                // SAFETY: Valid PDH query handle opened in `new`.
                unsafe {
                    if (api.collect_query_data)(self.pdh_query) == 0 {
                        if !self.pages_input_counter.is_null() {
                            let mut val = PdhFmtCounterValue {
                                c_status: 0,
                                value: PdhFmtCounterValueUnion { double_value: 0.0 },
                            };
                            if (api.get_formatted)(
                                self.pages_input_counter,
                                PDH_FMT_DOUBLE,
                                std::ptr::null_mut(),
                                &mut val,
                            ) == 0
                                && val.c_status == 0
                            {
                                out.hard_page_faults_per_sec =
                                    Some(val.value.double_value.max(0.0));
                            }
                        }

                        if !self.thermal_counter.is_null() {
                            let mut val = PdhFmtCounterValue {
                                c_status: 0,
                                value: PdhFmtCounterValueUnion { double_value: 0.0 },
                            };
                            if (api.get_formatted)(
                                self.thermal_counter,
                                PDH_FMT_DOUBLE,
                                std::ptr::null_mut(),
                                &mut val,
                            ) == 0
                                && val.c_status == 0
                            {
                                out.cpu_temp_c = acpi_thermal_to_celsius(val.value.double_value);
                            }
                        }
                    }
                }
            }
        }

        // Pure OS-wide GetSystemTimes delta — zero OpenProcess calls against any game PID!
        if let Some(cur_sys) = query_system_times() {
            if let Some(prev_sys) = self.prev_sys_times {
                out.system_cpu_percent = Some(compute_cpu_delta_percent(prev_sys, cur_sys));
            }
            self.prev_sys_times = Some(cur_sys);
        }

        out.gpu_temp_c = read_gpu_temperature_c();
        out
    }
}

impl Default for SessionPerfSampler {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for SessionPerfSampler {
    fn drop(&mut self) {
        if !self.pdh_query.is_null() {
            if let Some(api) = load_pdh() {
                // SAFETY: Closing valid PDH query handle opened in `new`.
                let _ = unsafe { (api.close_query)(self.pdh_query) };
            }
            self.pdh_query = std::ptr::null_mut();
        }
    }
}

/// Measure a quick read-only OS-wide CPU % baseline over `window_ms` without opening ANY process handles.
pub fn sample_system_cpu_percent(window_ms: u64) -> f64 {
    let Some(t0) = query_system_times() else {
        return 0.0;
    };
    std::thread::sleep(std::time::Duration::from_millis(window_ms));
    let Some(t1) = query_system_times() else {
        return 0.0;
    };
    compute_cpu_delta_percent(t0, t1)
}

fn compute_cpu_delta_percent(prev: (u64, u64, u64), cur: (u64, u64, u64)) -> f64 {
    let idle_d = cur.0.saturating_sub(prev.0);
    let kern_d = cur.1.saturating_sub(prev.1);
    let user_d = cur.2.saturating_sub(prev.2);
    let total_d = kern_d.saturating_add(user_d);
    if total_d == 0 {
        return 0.0;
    }
    let busy_d = total_d.saturating_sub(idle_d);
    ((busy_d as f64) / (total_d as f64) * 100.0).clamp(0.0, 100.0)
}

fn query_system_times() -> Option<(u64, u64, u64)> {
    let (mut idle, mut kern, mut user) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    // SAFETY: Stack-allocated `FILETIME` outputs for read-only `GetSystemTimes`.
    unsafe { GetSystemTimes(Some(&mut idle), Some(&mut kern), Some(&mut user)) }.ok()?;
    Some((ft_to_u64(idle), ft_to_u64(kern), ft_to_u64(user)))
}

fn ft_to_u64(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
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
    fn acpi_thermal_kelvin_and_tenths_kelvin_convert_accurately() {
        // 301.0 K (27.85 C) is a common static OEM ACPI dummy sentinel and must be filtered out
        assert!(acpi_thermal_to_celsius(301.0).is_none());
        assert!(acpi_thermal_to_celsius(3010.0).is_none());
        let c1 = acpi_thermal_to_celsius(338.15).expect("kelvin");
        assert!((c1 - 65.0).abs() < 0.1);
        let c2 = acpi_thermal_to_celsius(3652.0).expect("tenths kelvin");
        assert!((c2 - 92.05).abs() < 0.1);
        assert!(acpi_thermal_to_celsius(0.0).is_none());
    }

    #[test]
    fn cpu_delta_percent_handles_zero_and_normal_deltas() {
        assert_eq!(compute_cpu_delta_percent((100, 100, 0), (100, 100, 0)), 0.0);
        // 50 idle out of 100 total (60 kernel + 40 user) => 50% busy
        let pct = compute_cpu_delta_percent((100, 200, 100), (150, 260, 140));
        assert!((pct - 50.0).abs() < 0.01);
    }

    #[test]
    fn live_telemetry_snapshot_reads_ram_cpu_and_gpu_safely() {
        let mut prev = None;
        let snap = collect_live_telemetry_snapshot(&mut prev);
        assert!(snap.ram_total_mb > 0, "expected physical RAM total > 0");
        assert!(
            snap.live_process_count > 5,
            "expected live process count > 5"
        );
        assert!(prev.is_some(), "expected prev_sys_times initialized");
        assert!(
            (0.0..=100.0).contains(&snap.cpu_usage_percent),
            "CPU % out of bounds: {}",
            snap.cpu_usage_percent
        );
    }
}
