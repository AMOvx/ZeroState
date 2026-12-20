//! Shared protocol schemas, profile definitions, ACID crash-recovery journal,
//! and embedded deterministic safety rulesets for all ZeroState binaries.

pub mod config_optimizer;
pub mod ipc;
pub mod journal;
pub mod profiles;
pub mod ruleset;

/// Named pipe endpoint shared between `ZeroStateDaemon.exe`, `ZeroStateUI.exe`, and `ZeroStateTray.exe`.
pub const PIPE_NAME: &str = r"\\.\pipe\ZeroState_IPC_v1";

/// Maximum IPC message payload length (4 MiB) to accommodate full Dry-Run & Game Shield manifests cleanly.
pub const MAX_IPC_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

/// Default ProgramData directory for ZeroState persistent state.
pub const PROGRAM_DATA_DIR: &str = r"C:\ProgramData\ZeroState";

/// Path to the ACID write-ahead lockfile written before any OS modification.
pub const DIRTY_LOCK_PATH: &str = r"C:\ProgramData\ZeroState\dirty_state.lock";

/// Path to the install-time baseline snapshot used for `--force-baseline` recovery.
pub const BASELINE_SNAPSHOT_PATH: &str = r"C:\ProgramData\ZeroState\baseline_snapshot.json";

/// Path to user game profiles & manual executable rules.
pub const PROFILES_PATH: &str = r"C:\ProgramData\ZeroState\profiles.json";

/// Normalize a Windows executable filename to lowercase basename for deterministic comparisons.
pub fn normalize_exe_name(path_or_name: &str) -> String {
    let trimmed = path_or_name.trim().trim_matches('"');
    let basename = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed);
    basename.to_ascii_lowercase()
}

/// Normalize a Windows full path for case-insensitive exact comparisons.
pub fn normalize_windows_path(path: &str) -> String {
    path.trim()
        .trim_matches('"')
        .replace('/', "\\")
        .to_ascii_lowercase()
}
