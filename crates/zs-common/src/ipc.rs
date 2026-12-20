//! IPC protocol messages and 4-byte length-prefixed framing shared with `ZeroState.exe` (C#).

use crate::{
    profiles::{GameShieldManifest, ProfileStore},
    MAX_IPC_PAYLOAD_BYTES,
};
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};

/// Finite State Machine state of `ZeroStateCore.exe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DaemonState {
    Idle,
    Arming,
    Isolated,
    Restoring,
}

/// Isolation intensity level configured per game/workload profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IsolationTier {
    /// EcoQoS + surgical bloat RAM trim + CPU quarantine + Power plan. No hard process freeze.
    Balanced,
    /// Safe background bloat freeze + Service pause + Wi-Fi/DWM tuning (NEVER WFP blocking, NEVER touches games/anti-cheats).
    Aggressive,
    /// Everything in Aggressive + deadlock-safe `explorer.exe` exit & relaunch (automatically downgraded under Anti-Cheat Hard-Safe).
    TotalBlackout,
}

/// Hardware-aware Power Governor mode (auto-selected per Laptop vs. Desktop form factor).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PowerGovernorMode {
    /// Automatically picks LaptopGpuPriorityThermalBoost on laptops or DesktopUnparked on PCs.
    Auto,
    /// Laptop AAA/GPU-bound: reins in excessive CPU turbo heat to hand 10-20W shared TDP to GPU.
    LaptopGpuPriorityThermalBoost,
    /// Laptop Esports/CPU-bound: unparked P-cores + high boost (AC-power guarded).
    LaptopEsportsUnparked,
    /// Desktop PC: 100% min core unparking, PCIe ASPM Off, USB Selective Suspend Disabled.
    DesktopUnparked,
    /// Leave Windows power scheme untouched.
    Disabled,
}

/// Strategy for reclaiming GPU VRAM from background apps before gameplay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VramReclaimMode {
    /// Only pause animated wallpapers (Wallpaper Engine / Lively).
    SafePauseOnly,
    /// Also gracefully close & restore browsers with session preservation.
    SessionSafeHibernate,
    /// Disabled.
    Off,
}

/// Detected physical machine form factor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HardwareFormFactor {
    Laptop,
    Desktop,
    Unknown,
}

/// Detected CPU microarchitecture topology for intelligent Core Quarantine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CpuTopologyKind {
    /// Intel 12th+ Gen / Core Ultra with distinct Performance (P) and Efficiency (E) classes.
    IntelHybridPE,
    /// AMD Ryzen Dual-CCD (e.g. 7900X3D/7950X3D/9950X3D) with multiple L3 cache groups.
    AmdMultiCcd,
    /// Homogeneous multi-core CPU (e.g. 4-core/6-core/8-core laptop or desktop).
    HomogeneousSmt,
}

/// Classification bucket assigned to every running process by the 5-stage Safety Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProcessBucket {
    /// Kernel, PPL, OS core, anti-cheat, game install trees, launchers (in Anti-Cheat Hard-Safe),
    /// signed hardware drivers, ZeroState itself. Strictly zero write/quota/suspend handles.
    Protected,
    /// Active game/AI workload target. Strictly zero handles opened during gameplay.
    Target,
    /// Non-anti-cheat game launchers or user Keep-Alive apps. EcoQoS + Core Quarantine only.
    ThrottleOnly,
    /// Safe-to-freeze background desktop bloat (browsers, updaters, cloud sync, RGB bloat, office apps).
    Freeze,
}

/// Audit record for a single live process evaluated during `DryRunScan` or `ARMING`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessAuditEntry {
    pub pid: u32,
    pub parent_pid: u32,
    pub creation_time_100ns: u64,
    pub exe_name: String,
    pub full_path: Option<String>,
    pub bucket: ProcessBucket,
    pub reason: String,
    pub signer: Option<String>,
    pub is_ppl: bool,
    pub vram_heavy_flag: bool,
    pub working_set_mb: u64,
}

/// Static immutable shield entry surfaced in the Protected tab even when a game is NOT currently running.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaticShieldEntry {
    pub category: String,
    pub name: String,
    pub source_game: String,
    pub detail: String,
}

/// Complete Dry-Run preview returned to UI / CLI without modifying any OS state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DryRunReport {
    pub scan_duration_ms: u64,
    pub target_hint: Option<String>,
    pub total_processes: usize,
    pub protected_count: usize,
    pub throttle_count: usize,
    pub freeze_count: usize,
    pub estimated_reclaimable_ram_mb: u64,
    pub vram_heavy_candidates: Vec<String>,
    #[serde(default)]
    pub anticheat_hard_safe_active: bool,
    #[serde(default)]
    pub active_anticheats_detected: Vec<String>,
    #[serde(default)]
    pub static_shields: Vec<StaticShieldEntry>,
    pub entries: Vec<ProcessAuditEntry>,
}

/// Summary of the machine's detected hardware topology & optimal isolation plan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareSummary {
    pub form_factor: HardwareFormFactor,
    pub on_ac_power: bool,
    pub battery_percent: Option<u8>,
    pub topology_kind: CpuTopologyKind,
    pub logical_core_count: usize,
    pub physical_core_count: usize,
    pub p_core_logical_count: usize,
    pub e_core_logical_count: usize,
    pub l3_cache_group_count: usize,
    pub quarantine_cpu_set_ids: Vec<u32>,
    pub recommended_power_mode: PowerGovernorMode,
    pub explanation: String,
}

/// Post-session anti-cheat-safe telemetry & bottleneck diagnosis report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionReport {
    pub target_name: String,
    pub target_exe: String,
    pub tier: IsolationTier,
    pub duration_secs: u64,
    pub ram_available_before_mb: u64,
    pub ram_available_after_arm_mb: u64,
    pub ram_reclaimed_mb: u64,
    #[serde(default)]
    pub vram_reclaimed_mb: u64,
    #[serde(default)]
    pub mid_session_standby_purges: u32,
    #[serde(default)]
    pub hard_page_faults_per_sec_avg: f64,
    #[serde(default)]
    pub background_cpu_percent_before: f64,
    #[serde(default)]
    pub background_cpu_percent_during: f64,
    #[serde(default)]
    pub actual_timer_resolution_ms: f64,
    #[serde(default)]
    pub thermal_guard_triggered: bool,
    #[serde(default)]
    pub peak_cpu_temp_c: Option<f32>,
    #[serde(default)]
    pub peak_gpu_temp_c: Option<f32>,
    #[serde(default)]
    pub bottleneck_verdict: String,
    pub frozen_process_count: usize,
    pub throttled_process_count: usize,
    pub paused_service_count: usize,
    pub wfp_active: bool,
    pub wifi_scan_suppressed: bool,
    pub precision_timer_active: bool,
    #[serde(default)]
    pub anticheat_hard_safe_active: bool,
    pub vram_actions_taken: Vec<String>,
    pub bottleneck_advice: Vec<String>,
}

/// Result of a live on-demand Deep Process & Memory Clean (`DeepCleanNow`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanReport {
    pub processes_before: usize,
    pub processes_after: usize,
    pub services_stopped: usize,
    pub bloat_terminated: usize,
    pub apps_trimmed: usize,
    pub ram_reclaimed_mb: u64,
    pub ram_available_after_mb: u64,
    pub ram_total_mb: u64,
    pub duration_ms: u64,
    #[serde(default)]
    pub anticheat_hard_safe_active: bool,
    #[serde(default)]
    pub notes: Vec<String>,
}

/// Live read-only hardware sensor snapshot (collected strictly ON-DEMAND while UI is open;
/// NEVER polled in the background when idle or during gameplay — 0% idle resource guarantee).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LiveHardwareTelemetry {
    pub cpu_usage_percent: f64,
    pub cpu_temp_c: Option<f32>,
    pub ram_used_mb: u64,
    pub ram_total_mb: u64,
    pub ram_available_mb: u64,
    pub ram_load_percent: u32,
    pub live_process_count: usize,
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
    pub on_ac_power: bool,
    pub battery_percent: Option<u8>,
    pub sensor_source: String,
}

/// Health check severity badge for a single PC Gaming Diagnostics finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HealthSeverity {
    Ok,
    Info,
    Warning,
    Critical,
}

/// Single read-only PC Gaming Health Check item (Zero-Handle, zero system mutations).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthCheckItem {
    pub id: String,
    pub category: String,
    pub title: String,
    pub status: HealthSeverity,
    pub value: String,
    pub detail: String,
    pub recommendation: Option<String>,
}

/// Complete read-only PC Gaming Diagnostics report (displays, SMBIOS RAM/XMP, MSI mode,
/// PCIe/ReBAR, mouse accel, Steam WebHelper, Edge boost, shader caches, Device Manager, security).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PcDiagnosticsReport {
    pub scan_duration_ms: u64,
    pub ok_count: usize,
    pub info_count: usize,
    pub warning_count: usize,
    pub critical_count: usize,
    pub checks: Vec<HealthCheckItem>,
    pub caches: Vec<CacheFolderSummary>,
    pub total_cleanable_cache_mb: u64,
    pub plain_text_summary: String,
}

/// Measured safe-to-clean shader / temp cache directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheFolderSummary {
    pub id: String,
    pub name: String,
    pub path: String,
    pub exists: bool,
    pub size_mb: u64,
    pub file_count: usize,
}

/// Result of a safe symlink-guarded GPU shader & temp cache clean.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CacheCleanReport {
    pub freed_mb: u64,
    pub files_deleted: usize,
    pub skipped_locked: usize,
    pub duration_ms: u64,
    pub per_cache_notes: Vec<String>,
}

/// Grouped Windows stability / gaming error entry parsed natively from Windows Event Log (last 14 days).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowsErrorEntry {
    pub category: String,
    pub severity: HealthSeverity,
    pub provider: String,
    pub event_id: u32,
    pub count: usize,
    pub latest_utc: String,
    pub headline: String,
    pub detail: String,
    pub advice: String,
}

/// Read-only Windows Gaming Errors & Stability report (GPU TDR 4101, App crashes, BSOD, WHEA, OOM, Disk, Thermal).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WindowsErrorsReport {
    pub scan_duration_ms: u64,
    pub lookback_days: u32,
    pub total_events_matched: usize,
    pub critical_groups: usize,
    pub warning_groups: usize,
    pub entries: Vec<WindowsErrorEntry>,
}

/// Read-only real-time OS timer & scheduling wake-up jitter probe (zero kernel driver, zero game handles).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LatencyProbeReport {
    pub duration_secs: u32,
    pub sample_count: usize,
    pub timer_resolution_ms: f64,
    pub p50_jitter_us: f64,
    pub p95_jitter_us: f64,
    pub p99_jitter_us: f64,
    pub max_jitter_us: f64,
    pub stalls_over_500us: usize,
    pub stalls_over_2000us: usize,
    pub verdict: String,
    pub advice: String,
}

/// Commands sent from `ZeroState.exe` or `ZeroStateCore.exe tray` to `ZeroStateCore.exe --service`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", content = "payload")]
pub enum IpcCommand {
    GetStatus,
    GetHardwareSummary,
    /// On-demand live CPU/RAM/GPU/VRAM/Power telemetry snapshot (ONLY queried while UI is visible).
    GetLiveTelemetry,
    /// On-demand 14-point read-only PC Gaming Diagnostics & Shader Cache scan.
    RunPcDiagnostics,
    /// On-demand read-only Windows Gaming Errors & Stability scan (last 14 days via Event Log).
    GetWindowsErrors {
        #[serde(default = "default_error_days")]
        lookback_days: u32,
    },
    /// On-demand read-only real-time OS timer & scheduling jitter probe (5..=15 seconds).
    RunLatencyProbe {
        #[serde(default = "default_probe_secs")]
        duration_secs: u32,
    },
    /// On-demand safe symlink-guarded GPU shader cache & temp cleaner.
    CleanShaderCaches,
    GetProfiles,
    DryRunScan {
        target_exe_hint: Option<String>,
        tier: IsolationTier,
    },
    /// On-demand desktop/background process & memory clean (strictly skips games, anti-cheats & critical OS).
    DeepCleanNow {
        #[serde(default = "default_clean_true")]
        stop_services: bool,
        #[serde(default = "default_clean_true")]
        terminate_bloat: bool,
        #[serde(default = "default_clean_true")]
        purge_ram: bool,
    },
    SyncProfiles(ProfileStore),
    AddManualExe {
        display_name: String,
        exe_path: String,
        tier: IsolationTier,
        launcher_stubs: Vec<String>,
    },
    /// Run the 7-Phase Deep Game Genome Analyzer on an executable & optionally save its `GameShieldManifest`.
    AnalyzeGame {
        display_name: String,
        exe_path: String,
        #[serde(default = "default_clean_true")]
        save_to_profile: bool,
        #[serde(default = "default_aggressive")]
        tier: IsolationTier,
    },
    AddWatchedFolder {
        directory: String,
        default_tier: IsolationTier,
    },
    CaptureForegroundTarget {
        pid: u32,
        exe_path: String,
        arm_immediately: bool,
    },
    ForceArm {
        target_path: String,
        tier: IsolationTier,
    },
    EmergencyRestore,
    GetConfigPresets,
    ApplyConfigPreset {
        game_id: String,
        preset: crate::config_optimizer::ConfigPresetKind,
        #[serde(default)]
        config_path: Option<String>,
    },
    RevertConfigPreset {
        game_id: String,
        #[serde(default)]
        config_path: Option<String>,
    },
    SetHighPerfGpu {
        exe_path: String,
    },
    AddDefenderExclusion {
        folder_path: String,
    },
    DisableGameDvr,
    GetLastSessionReport,
    /// True Zero-Resource Exit: restores any active session, stops ETW, and exits the Windows Service cleanly (0 MB / 0% CPU).
    ShutdownService,
}

fn default_clean_true() -> bool {
    true
}

fn default_aggressive() -> IsolationTier {
    IsolationTier::Aggressive
}

fn default_error_days() -> u32 {
    14
}

fn default_probe_secs() -> u32 {
    5
}

/// Responses / push events sent from `ZeroStateCore.exe` to clients.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum IpcResponse {
    Ack {
        message: String,
    },
    Error {
        message: String,
    },
    Status {
        state: DaemonState,
        active_target: Option<String>,
        active_tier: Option<IsolationTier>,
        ram_freed_mb: u64,
        frozen_process_count: usize,
        wfp_rule_count: usize,
        #[serde(default)]
        live_process_count: usize,
        #[serde(default)]
        paused_service_count: usize,
    },
    StateChanged {
        state: DaemonState,
        target: Option<String>,
    },
    Hardware(HardwareSummary),
    LiveTelemetry(LiveHardwareTelemetry),
    PcDiagnostics(PcDiagnosticsReport),
    WindowsErrors(WindowsErrorsReport),
    LatencyProbe(LatencyProbeReport),
    CacheCleaned(CacheCleanReport),
    Profiles(ProfileStore),
    DryRun(DryRunReport),
    CleanResult(CleanReport),
    GameAnalyzed(GameShieldManifest),
    ConfigPresets(Vec<crate::config_optimizer::ConfigPresetInfo>),
    ConfigApplied(crate::config_optimizer::ConfigApplyResult),
    SessionReport(Option<SessionReport>),
}

/// Encode a JSON message with a 4-byte little-endian `u32` length prefix.
pub fn write_framed_message<W: Write, T: Serialize>(writer: &mut W, msg: &T) -> io::Result<()> {
    let payload =
        serde_json::to_vec(msg).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if payload.len() > MAX_IPC_PAYLOAD_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "IPC payload {} exceeds cap {}",
                payload.len(),
                MAX_IPC_PAYLOAD_BYTES
            ),
        ));
    }
    let len_bytes = (payload.len() as u32).to_le_bytes();
    writer.write_all(&len_bytes)?;
    writer.write_all(&payload)?;
    writer.flush()
}

/// Decode a 4-byte little-endian length-prefixed JSON message.
pub fn read_framed_message<R: Read, T: for<'de> Deserialize<'de>>(reader: &mut R) -> io::Result<T> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_IPC_PAYLOAD_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Invalid IPC payload length: {len}"),
        ));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    serde_json::from_slice(&payload).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn framed_ipc_roundtrip() {
        let cmd = IpcCommand::AnalyzeGame {
            display_name: "Call of Duty".to_string(),
            exe_path: r"C:\Games\COD\cod.exe".to_string(),
            save_to_profile: true,
            tier: IsolationTier::Aggressive,
        };
        let mut buf = Vec::new();
        write_framed_message(&mut buf, &cmd).expect("encode");

        let mut cursor = Cursor::new(buf);
        let decoded: IpcCommand = read_framed_message(&mut cursor).expect("decode");
        assert_eq!(
            match decoded {
                IpcCommand::AnalyzeGame {
                    display_name,
                    exe_path,
                    save_to_profile,
                    tier,
                } => (display_name, exe_path, save_to_profile, tier),
                other => panic!("unexpected variant: {other:?}"),
            },
            (
                "Call of Duty".to_string(),
                r"C:\Games\COD\cod.exe".to_string(),
                true,
                IsolationTier::Aggressive
            )
        );
    }

    #[test]
    fn telemetry_and_shutdown_ipc_roundtrip() {
        for cmd in [IpcCommand::GetLiveTelemetry, IpcCommand::ShutdownService] {
            let mut buf = Vec::new();
            write_framed_message(&mut buf, &cmd).expect("encode");
            let mut cursor = Cursor::new(buf);
            let decoded: IpcCommand = read_framed_message(&mut cursor).expect("decode");
            assert_eq!(
                serde_json::to_string(&cmd).unwrap(),
                serde_json::to_string(&decoded).unwrap()
            );
        }

        let tel = IpcResponse::LiveTelemetry(LiveHardwareTelemetry {
            cpu_usage_percent: 18.5,
            ram_used_mb: 7200,
            ram_total_mb: 16384,
            ram_available_mb: 9184,
            ram_load_percent: 44,
            live_process_count: 185,
            gpu_name: Some("NVIDIA GeForce RTX 2070 with Max-Q Design".into()),
            gpu_usage_percent: Some(24),
            gpu_power_watts: Some(28.4),
            gpu_power_limit_watts: Some(90.0),
            gpu_temp_c: Some(52.0),
            vram_used_mb: Some(1200),
            vram_total_mb: Some(8192),
            on_ac_power: true,
            sensor_source: "NVML + Win32".into(),
            ..Default::default()
        });
        let mut buf = Vec::new();
        write_framed_message(&mut buf, &tel).expect("encode tel");
        let mut cursor = Cursor::new(buf);
        let decoded: IpcResponse = read_framed_message(&mut cursor).expect("decode tel");
        match decoded {
            IpcResponse::LiveTelemetry(t) => {
                assert_eq!(t.gpu_power_watts, Some(28.4));
                assert_eq!(t.vram_total_mb, Some(8192));
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }
}
