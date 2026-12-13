//! IPC protocol messages and 4-byte length-prefixed framing shared with `ZeroStateUI.exe` (C#).

use crate::{profiles::ProfileStore, MAX_IPC_PAYLOAD_BYTES};
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};

/// Finite State Machine state of `ZeroStateDaemon.exe`.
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
    /// EcoQoS + RAM purge + CPU quarantine + Power plan. No hard process freeze.
    Balanced,
    /// Full freeze of non-essential userspace + Dynamic WFP + Service pause + Wi-Fi/DWM/Timer tuning.
    Aggressive,
    /// Everything in Aggressive + deadlock-safe `explorer.exe` clean exit & relaunch.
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
    /// Only pause animated wallpapers (Wallpaper Engine / Lively) and trim Steam WebHelper.
    SafePauseOnly,
    /// Also gracefully close & restore browsers/Electron apps with session preservation.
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
    /// Kernel, PPL, OS core, anti-cheat, signed hardware drivers, ZeroState itself. Untouchable.
    Protected,
    /// Active game/AI workload target. Never modified or opened with write permissions.
    Target,
    /// Game launchers (DRM heartbeats), active WASAPI audio/voice apps, or user Keep-Alive apps.
    /// Receives EcoQoS + Quarantine + Low Disk I/O, never hard-suspended.
    ThrottleOnly,
    /// Safe-to-freeze userspace apps (browsers, updaters, cloud sync, RGB bloat, office apps).
    Freeze,
}

/// Audit record for a single process evaluated during `DryRunScan` or `ARMING`.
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

/// Post-session anti-cheat-safe telemetry & bottleneck diagnosis report (Update #10).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionReport {
    pub target_name: String,
    pub target_exe: String,
    pub tier: IsolationTier,
    pub duration_secs: u64,
    pub ram_available_before_mb: u64,
    pub ram_available_after_arm_mb: u64,
    pub ram_reclaimed_mb: u64,
    pub frozen_process_count: usize,
    pub throttled_process_count: usize,
    pub paused_service_count: usize,
    pub wfp_active: bool,
    pub wifi_scan_suppressed: bool,
    pub precision_timer_active: bool,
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
}

/// Commands sent from `ZeroState.exe` or `ZeroStateCore.exe tray` to `ZeroStateCore.exe --service`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", content = "payload")]
pub enum IpcCommand {
    GetStatus,
    GetHardwareSummary,
    GetProfiles,
    DryRunScan {
        target_exe_hint: Option<String>,
        tier: IsolationTier,
    },
    /// On-demand desktop/background process & memory clean (stops non-essential services, terminates stateless bloat, trims RAM).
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
    },
    RevertConfigPreset {
        game_id: String,
    },
    SetHighPerfGpu {
        exe_path: String,
    },
    AddDefenderExclusion {
        folder_path: String,
    },
    DisableGameDvr,
    GetLastSessionReport,
}

fn default_clean_true() -> bool {
    true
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
    Profiles(ProfileStore),
    DryRun(DryRunReport),
    CleanResult(CleanReport),
    ConfigPresets(Vec<crate::config_optimizer::ConfigPresetInfo>),
    ConfigApplied(crate::config_optimizer::ConfigApplyResult),
    SessionReport(Option<SessionReport>),
}

/// Encode a JSON message with a 4-byte little-endian `u32` length prefix.
pub fn write_framed_message<W: Write, T: Serialize>(writer: &mut W, msg: &T) -> io::Result<()> {
    let payload = serde_json::to_vec(msg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if payload.len() > MAX_IPC_PAYLOAD_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("IPC payload {} exceeds cap {}", payload.len(), MAX_IPC_PAYLOAD_BYTES),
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
        let cmd = IpcCommand::ForceArm {
            target_path: r"C:\Games\RDR2\RDR2.exe".to_string(),
            tier: IsolationTier::Aggressive,
        };
        let mut buf = Vec::new();
        write_framed_message(&mut buf, &cmd).expect("encode");

        let mut cursor = Cursor::new(buf);
        let decoded: IpcCommand = read_framed_message(&mut cursor).expect("decode");
        match decoded {
            IpcCommand::ForceArm { target_path, tier } => {
                assert_eq!(target_path, r"C:\Games\RDR2\RDR2.exe");
                assert_eq!(tier, IsolationTier::Aggressive);
            }
            other => panic!("unexpected variant: {other:?}"),
        }
    }
}
