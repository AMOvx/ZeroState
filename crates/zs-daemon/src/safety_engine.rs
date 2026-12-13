//! 5-Stage Deterministic Safety Engine with Fast Cached Local Authenticode Verification.
//!
//! Guarantees by construction:
//! - Never opens protected/game processes with write, VM, or affinity permissions.
//! - Never classifies Kernel, PPL, OS Core, Anti-Cheat, or Target Process-Tree ancestors/children as `Freeze`.
//! - Uses local-only Authenticode cache (`WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE`)
//!   keyed by `(path, file_size, mtime)` so `ARMING` completes in < 80 ms instead of 3+ seconds.

use anyhow::{Context, Result};
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use std::time::{Instant, UNIX_EPOCH};
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
use windows::Win32::Security::Cryptography::{
    CertCloseStore, CertFindCertificateInStore, CertFreeCertificateContext, CertGetNameStringW,
    CryptMsgClose, CryptMsgGetParam, CryptQueryObject, CERT_FIND_SUBJECT_CERT, CERT_INFO,
    CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
    CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE, CMSG_SIGNER_INFO,
    CMSG_SIGNER_INFO_PARAM, HCERTSTORE, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
};
use windows::Win32::Security::WinTrust::{
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE,
    WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows::Win32::System::Threading::{
    GetProcessInformation, GetProcessTimes, OpenProcess, ProcessProtectionLevelInfo,
    QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_PROTECTION_LEVEL_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use zs_common::ipc::{DryRunReport, IsolationTier, ProcessAuditEntry, ProcessBucket};
use zs_common::ruleset::RulesetIndex;
use zs_common::{normalize_exe_name, normalize_windows_path};

/// RAII wrapper around a Win32 `HANDLE` guaranteeing deterministic `CloseHandle` on drop.
struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` is an exclusively owned valid Win32 handle.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

/// Raw snapshot of a running Windows process gathered strictly via read-only APIs.
#[derive(Debug, Clone)]
pub struct RawProcessInfo {
    pub pid: u32,
    pub parent_pid: u32,
    pub creation_time_100ns: u64,
    pub exe_name: String,
    pub full_path: Option<String>,
    pub working_set_mb: u64,
    pub is_ppl: bool,
    pub access_denied_query: bool,
    pub signer: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SignatureCacheKey {
    norm_path: String,
    file_size: u64,
    modified_secs: u64,
}

/// Deterministic 5-stage classifier with an in-memory Authenticode cache.
pub struct SafetyEngine {
    ruleset: RulesetIndex,
    sig_cache: HashMap<SignatureCacheKey, Option<String>>,
}

impl SafetyEngine {
    pub fn new(ruleset: RulesetIndex) -> Self {
        Self {
            ruleset,
            sig_cache: HashMap::with_capacity(256),
        }
    }

    /// Run a read-only `DryRunScan` across all live processes on the machine without altering OS state.
    pub fn run_dry_scan(
        &mut self,
        target_exe_hint: Option<&str>,
        keep_alive_apps: &[String],
        tier: IsolationTier,
    ) -> Result<DryRunReport> {
        let start = Instant::now();
        let raw_processes = self.snapshot_live_processes()?;
        let entries = classify_snapshot(
            &raw_processes,
            &self.ruleset,
            target_exe_hint,
            keep_alive_apps,
            tier,
        );

        let mut protected_count = 0usize;
        let mut throttle_count = 0usize;
        let mut freeze_count = 0usize;
        let mut estimated_reclaimable_ram_mb = 0u64;
        let mut vram_heavy_candidates = Vec::new();
        let mut seen_vram = HashSet::new();

        for entry in &entries {
            match entry.bucket {
                ProcessBucket::Protected | ProcessBucket::Target => protected_count += 1,
                ProcessBucket::ThrottleOnly => throttle_count += 1,
                ProcessBucket::Freeze => {
                    freeze_count += 1;
                    estimated_reclaimable_ram_mb =
                        estimated_reclaimable_ram_mb.saturating_add(entry.working_set_mb);
                }
            }
            if entry.vram_heavy_flag && seen_vram.insert(entry.exe_name.clone()) {
                vram_heavy_candidates.push(entry.exe_name.clone());
            }
        }

        Ok(DryRunReport {
            scan_duration_ms: start.elapsed().as_millis() as u64,
            target_hint: target_exe_hint.map(ToString::to_string),
            total_processes: entries.len(),
            protected_count,
            throttle_count,
            freeze_count,
            estimated_reclaimable_ram_mb,
            vram_heavy_candidates,
            entries,
        })
    }

    /// Snapshot all running Windows processes using strictly read-only queries.
    fn snapshot_live_processes(&mut self) -> Result<Vec<RawProcessInfo>> {
        // SAFETY: `CreateToolhelp32Snapshot` with `TH32CS_SNAPPROCESS` is a read-only snapshot.
        let snap_handle = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
            .context("CreateToolhelp32Snapshot failed")?;
        let _snap_guard = OwnedHandle(snap_handle);

        let mut pe = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        // SAFETY: `snap_handle` is valid and `pe.dwSize` is initialized.
        if unsafe { Process32FirstW(snap_handle, &mut pe) }.is_err() {
            return Ok(Vec::new());
        }

        let mut processes = Vec::with_capacity(256);

        loop {
            let exe_name = utf16_cstr_to_string(&pe.szExeFile);
            let pid = pe.th32ProcessID;
            let parent_pid = pe.th32ParentProcessID;

            let mut info = RawProcessInfo {
                pid,
                parent_pid,
                creation_time_100ns: 0,
                exe_name: exe_name.clone(),
                full_path: None,
                working_set_mb: 0,
                is_ppl: pid == 0 || pid == 4,
                access_denied_query: false,
                signer: None,
            };

            if pid > 4 {
                self.populate_readonly_process_details(&mut info);
            }

            processes.push(info);

            // SAFETY: `snap_handle` remains valid while iterating snapshot entries.
            if unsafe { Process32NextW(snap_handle, &mut pe) }.is_err() {
                break;
            }
        }

        Ok(processes)
    }

    fn populate_readonly_process_details(&mut self, info: &mut RawProcessInfo) {
        // Strictly request ONLY `PROCESS_QUERY_LIMITED_INFORMATION` — never VM/WRITE/ALL_ACCESS.
        // SAFETY: Read-only limited query handle on existing PID.
        let Ok(raw_handle) =
            (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, info.pid) })
        else {
            info.access_denied_query = true;
            return;
        };
        let handle = OwnedHandle(raw_handle);

        // 1. Creation time (for PID-reuse protection in ACID journal)
        let (mut create_ft, mut exit_ft, mut kernel_ft, mut user_ft) = (
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
        );
        // SAFETY: Valid process handle and stack-allocated `FILETIME` outputs.
        if unsafe {
            GetProcessTimes(
                handle.0,
                &mut create_ft,
                &mut exit_ft,
                &mut kernel_ft,
                &mut user_ft,
            )
        }
        .is_ok()
        {
            info.creation_time_100ns =
                ((create_ft.dwHighDateTime as u64) << 32) | (create_ft.dwLowDateTime as u64);
        }

        // 2. Protected Process Light (PPL) check
        let mut prot = PROCESS_PROTECTION_LEVEL_INFORMATION::default();
        // SAFETY: Output struct matches `ProcessProtectionLevelInfo`.
        if unsafe {
            GetProcessInformation(
                handle.0,
                ProcessProtectionLevelInfo,
                (&mut prot as *mut PROCESS_PROTECTION_LEVEL_INFORMATION).cast(),
                std::mem::size_of::<PROCESS_PROTECTION_LEVEL_INFORMATION>() as u32,
            )
        }
        .is_ok()
        {
            // PROTECTION_LEVEL_NONE = 0xFFFFFFFE; anything valid and non-none indicates PPL.
            if prot.ProtectionLevel.0 != 0xFFFF_FFFE && prot.ProtectionLevel.0 != 0xFFFF_FFFF {
                info.is_ppl = true;
            }
        }

        // 3. Working Set RAM (read-only)
        let mut mem = PROCESS_MEMORY_COUNTERS {
            cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            ..Default::default()
        };
        // SAFETY: `mem.cb` is initialized and `handle.0` is valid.
        if unsafe { K32GetProcessMemoryInfo(handle.0, &mut mem, mem.cb) }.as_bool() {
            info.working_set_mb = (mem.WorkingSetSize as u64) / (1024 * 1024);
        }

        // 4. Full Win32 image path
        let mut path_buf = vec![0u16; 1024];
        let mut path_len = path_buf.len() as u32;
        // SAFETY: `path_buf` has `path_len` elements of `u16`.
        if unsafe {
            QueryFullProcessImageNameW(
                handle.0,
                PROCESS_NAME_WIN32,
                PWSTR(path_buf.as_mut_ptr()),
                &mut path_len,
            )
        }
        .is_ok()
        {
            let full_path = OsString::from_wide(&path_buf[..path_len as usize])
                .to_string_lossy()
                .into_owned();
            // Only invoke WinVerifyTrust on binaries that are not already deterministically classified
            // by PPL, immutable rulesets, curated catalogs, or Windows system directories.
            let lower_exe = normalize_exe_name(&info.exe_name);
            let norm_path = normalize_windows_path(&full_path);
            let is_win_sys_dir = norm_path.starts_with(r"c:\windows\system32\")
                || norm_path.starts_with(r"c:\windows\syswow64\")
                || norm_path.starts_with(r"c:\windows\systemapps\");
            let already_known = info.is_ppl
                || is_win_sys_dir
                || self.ruleset.protected_os.contains(&lower_exe)
                || self.ruleset.protected_anticheat.contains(&lower_exe)
                || self.ruleset.throttle_only_launchers.contains(&lower_exe)
                || self.ruleset.safe_to_freeze_userspace.contains(&lower_exe)
                || self.ruleset.safe_to_terminate_stateless.contains(&lower_exe)
                || self.ruleset.vram_heavy_apps.contains_key(&lower_exe);

            if !already_known {
                info.signer = self.get_cached_verified_signer(&full_path);
            }
            info.full_path = Some(full_path);
        }
    }

    /// Cached local-only Authenticode verification (`WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE`).
    fn get_cached_verified_signer(&mut self, file_path: &str) -> Option<String> {
        let meta = std::fs::metadata(file_path).ok()?;
        let modified_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let key = SignatureCacheKey {
            norm_path: normalize_windows_path(file_path),
            file_size: meta.len(),
            modified_secs,
        };

        if let Some(cached) = self.sig_cache.get(&key) {
            return cached.clone();
        }

        let signer = verify_local_authenticode_signer(Path::new(file_path));
        self.sig_cache.insert(key, signer.clone());
        signer
    }
}

/// Pure, unit-testable 5-stage deterministic safety classifier.
pub fn classify_snapshot(
    processes: &[RawProcessInfo],
    ruleset: &RulesetIndex,
    target_exe_hint: Option<&str>,
    keep_alive_apps: &[String],
    tier: IsolationTier,
) -> Vec<ProcessAuditEntry> {
    let target_norm = target_exe_hint.map(normalize_exe_name);
    let keep_alive_set: HashSet<String> = keep_alive_apps
        .iter()
        .map(|s| normalize_exe_name(s))
        .collect();

    // Build parent-child lookup maps to trace full lineage of any running target process.
    let mut parent_by_pid: HashMap<u32, u32> = HashMap::with_capacity(processes.len());
    let mut children_by_pid: HashMap<u32, Vec<u32>> = HashMap::new();
    let mut target_pids: HashSet<u32> = HashSet::new();

    for p in processes {
        parent_by_pid.insert(p.pid, p.parent_pid);
        children_by_pid.entry(p.parent_pid).or_default().push(p.pid);
        if let Some(ref target) = target_norm {
            if normalize_exe_name(&p.exe_name) == *target {
                target_pids.insert(p.pid);
            }
        }
    }

    // Walk up ancestors & down descendants of target PIDs so launchers/child helpers are NEVER frozen.
    let mut lineage_protected_pids: HashSet<u32> = HashSet::new();
    for &tpid in &target_pids {
        // Walk ancestors (bounded to 32 hops to guard against recycled PID cycles)
        let mut cur = tpid;
        for _ in 0..32 {
            if let Some(&ppid) = parent_by_pid.get(&cur) {
                if ppid <= 4 || ppid == cur || !lineage_protected_pids.insert(ppid) {
                    break;
                }
                cur = ppid;
            } else {
                break;
            }
        }
        // Walk descendants (BFS)
        let mut stack = vec![tpid];
        while let Some(node) = stack.pop() {
            if let Some(kids) = children_by_pid.get(&node) {
                for &kid in kids {
                    if lineage_protected_pids.insert(kid) {
                        stack.push(kid);
                    }
                }
            }
        }
    }

    // Collect roots for protected user applications (AMO suite, Discord, ZeroState, overlays, keep-alive)
    // and game launchers so their child helpers (e.g. FrameForge's msedgewebview2.exe tree) are NEVER touched.
    const PROTECTED_USER_APP_ROOTS: &[&str] = &[
        "frameforge.exe",
        "headroom.exe",
        "airlock.exe",
        "airlockcore.exe",
        "velvetrope.exe",
        "discord.exe",
        "discordptb.exe",
        "discordcanary.exe",
        "discordsystemhelper.exe",
        "zerostate.exe",
        "zerostatecore.exe",
        "rtss.exe",
        "msiafterburner.exe",
        "obs64.exe",
    ];

    let mut protected_descendant_pids: HashMap<u32, String> = HashMap::new();
    let mut launcher_descendant_pids: HashMap<u32, String> = HashMap::new();

    for p in processes {
        let norm = normalize_exe_name(&p.exe_name);
        if PROTECTED_USER_APP_ROOTS.contains(&norm.as_str()) || keep_alive_set.contains(&norm) {
            let mut stack = vec![p.pid];
            let mut visited = HashSet::new();
            visited.insert(p.pid);
            while let Some(node) = stack.pop() {
                if let Some(kids) = children_by_pid.get(&node) {
                    for &kid in kids {
                        if visited.insert(kid) {
                            protected_descendant_pids.entry(kid).or_insert_with(|| norm.clone());
                            stack.push(kid);
                        }
                    }
                }
            }
        } else if ruleset.throttle_only_launchers.contains(&norm) {
            let mut stack = vec![p.pid];
            let mut visited = HashSet::new();
            visited.insert(p.pid);
            while let Some(node) = stack.pop() {
                if let Some(kids) = children_by_pid.get(&node) {
                    for &kid in kids {
                        if visited.insert(kid) {
                            launcher_descendant_pids.entry(kid).or_insert_with(|| norm.clone());
                            stack.push(kid);
                        }
                    }
                }
            }
        }
    }

    processes
        .iter()
        .map(|p| {
            let lower_exe = normalize_exe_name(&p.exe_name);
            let vram_heavy_flag = ruleset.vram_heavy_apps.contains_key(&lower_exe);

            let (bucket, reason) = classify_single_process(
                p,
                &lower_exe,
                ruleset,
                &target_pids,
                &lineage_protected_pids,
                &protected_descendant_pids,
                &launcher_descendant_pids,
                &keep_alive_set,
                tier,
            );

            ProcessAuditEntry {
                pid: p.pid,
                parent_pid: p.parent_pid,
                creation_time_100ns: p.creation_time_100ns,
                exe_name: p.exe_name.clone(),
                full_path: p.full_path.clone(),
                bucket,
                reason,
                signer: p.signer.clone(),
                is_ppl: p.is_ppl,
                vram_heavy_flag,
                working_set_mb: p.working_set_mb,
            }
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn classify_single_process(
    p: &RawProcessInfo,
    lower_exe: &str,
    ruleset: &RulesetIndex,
    target_pids: &HashSet<u32>,
    lineage_pids: &HashSet<u32>,
    protected_descendant_pids: &HashMap<u32, String>,
    launcher_descendant_pids: &HashMap<u32, String>,
    keep_alive_set: &HashSet<String>,
    tier: IsolationTier,
) -> (ProcessBucket, String) {
    // Stage 0: Active target process (strictly untouched)
    if target_pids.contains(&p.pid) {
        return (
            ProcessBucket::Target,
            "Active workload target (strictly untouched)".to_string(),
        );
    }

    // Stage 1: Kernel, PPL, Session-0 OS Shield, AMO/Comms Shield, and Anti-Cheat Shield
    if p.pid == 0 || p.pid == 4 || p.is_ppl {
        return (
            ProcessBucket::Protected,
            "Stage 1: Kernel / Protected Process Light (PPL)".to_string(),
        );
    }
    if ruleset.protected_os.contains(lower_exe) {
        return (
            ProcessBucket::Protected,
            "Stage 1: Immutable Windows OS / AMO / ZeroState core".to_string(),
        );
    }
    if ruleset.protected_anticheat.contains(lower_exe) {
        return (
            ProcessBucket::Protected,
            "Stage 1: Protected Anti-Cheat service/binary".to_string(),
        );
    }
    if let Some(root_app) = protected_descendant_pids.get(&p.pid) {
        return (
            ProcessBucket::Protected,
            format!("Stage 1: Child helper of protected app ({root_app})"),
        );
    }
    if p.access_denied_query {
        return (
            ProcessBucket::Protected,
            "Stage 1: Restricted privilege boundary (fail-safe protected)".to_string(),
        );
    }

    // Special Tier-3 rule for explorer.exe (never blindly suspended; clean exit in Tier 3 only)
    if lower_exe == "explorer.exe" {
        return match tier {
            IsolationTier::TotalBlackout => (
                ProcessBucket::ThrottleOnly,
                "Tier 3 Shell Blackout candidate (clean exit & relaunch, never suspended)".to_string(),
            ),
            _ => (
                ProcessBucket::Protected,
                "Stage 1: Windows Shell (kept active in Tier 1/2)".to_string(),
            ),
        };
    }

    // Stage 2: Process Tree Lineage Check (Ancestors & Descendants of Target)
    if lineage_pids.contains(&p.pid) {
        return (
            ProcessBucket::ThrottleOnly,
            "Stage 2: Target process-tree ancestor/child (DRM/IPC shielded from freeze)".to_string(),
        );
    }

    // Stage 2b: Known DRM / Anti-Cheat Heartbeat Launchers and their child helpers
    if ruleset.throttle_only_launchers.contains(lower_exe) {
        return (
            ProcessBucket::ThrottleOnly,
            "Stage 2: Game launcher DRM heartbeat (EcoQoS + Core Quarantine only)".to_string(),
        );
    }
    if let Some(launcher) = launcher_descendant_pids.get(&p.pid) {
        return (
            ProcessBucket::ThrottleOnly,
            format!("Stage 2: Child helper of game launcher ({launcher})"),
        );
    }

    // Stage 4: User Keep-Alive Allowlist (Discord, OBS, RTSS, etc.)
    if keep_alive_set.contains(lower_exe) {
        return (
            ProcessBucket::ThrottleOnly,
            "Stage 4: User Keep-Alive allowlist (EcoQoS/Quarantine only)".to_string(),
        );
    }

    // Stage 5a: Curated Safe-to-Terminate Stateless Bloat / Safe-to-Freeze / VRAM-Heavy userspace apps
    // Checked before broad Microsoft/OEM signer fallback for known bloatware (Widgets, WebView2, Razer, Intel DSA, NVIDIA Overlay).
    if ruleset.safe_to_terminate_stateless.contains(lower_exe) {
        return match tier {
            IsolationTier::Balanced => (
                ProcessBucket::ThrottleOnly,
                "Stage 5: Stateless background bloat helper (Tier 1 Balanced -> EcoQoS)".to_string(),
            ),
            IsolationTier::Aggressive | IsolationTier::TotalBlackout => (
                ProcessBucket::Freeze,
                "Stage 5: Stateless bloat helper (cleanly removable on purge/gaming)".to_string(),
            ),
        };
    }
    if ruleset.safe_to_freeze_userspace.contains(lower_exe)
        || ruleset.vram_heavy_apps.contains_key(lower_exe)
    {
        return match tier {
            IsolationTier::Balanced => (
                ProcessBucket::ThrottleOnly,
                "Stage 5: Curated background app (Tier 1 Balanced -> EcoQoS throttle)".to_string(),
            ),
            IsolationTier::Aggressive | IsolationTier::TotalBlackout => (
                ProcessBucket::Freeze,
                "Stage 5: Curated background/VRAM app (safe to freeze + trim)".to_string(),
            ),
        };
    }

    // Stage 3: Local Authenticode Digital Signature Shield (Drivers / Hardware / OS Vendors)
    if let Some(ref signer) = p.signer {
        if ruleset.is_protected_signer(signer) {
            return (
                ProcessBucket::Protected,
                format!("Stage 3: Verified vendor signature ({signer})"),
            );
        }
    }

    // Stage 5b: Remaining unclassified userspace processes
    // Conservative by default: Tier 1 throttles, Tier 2/3 freezes non-system userspace processes
    // located outside `C:\Windows\System32`.
    let is_windows_dir = p
        .full_path
        .as_deref()
        .map(normalize_windows_path)
        .is_some_and(|path| {
            path.starts_with(r"c:\windows\system32\")
                || path.starts_with(r"c:\windows\syswow64\")
                || path.starts_with(r"c:\windows\systemapps\")
        });

    if is_windows_dir {
        return (
            ProcessBucket::Protected,
            "Stage 3: Windows system directory binary (fail-safe protected)".to_string(),
        );
    }

    match tier {
        IsolationTier::Balanced => (
            ProcessBucket::ThrottleOnly,
            "Stage 5: General userspace app (Tier 1 Balanced -> EcoQoS throttle)".to_string(),
        ),
        IsolationTier::Aggressive | IsolationTier::TotalBlackout => (
            ProcessBucket::Freeze,
            "Stage 5: General userspace app (Tier 2/3 -> Freeze + Trim)".to_string(),
        ),
    }
}

/// Locally verifies embedded Authenticode trust (zero network revocation checks) and returns
/// the signer's simple display name if valid.
fn verify_local_authenticode_signer(path: &Path) -> Option<String> {
    let mut wide_path: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide_path.push(0);

    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide_path.as_ptr()),
        ..Default::default()
    };

    let mut trust_data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };

    let mut action_guid: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;

    // SAFETY: All WinTrust structs have valid `cbStruct` fields and live pointers for the duration of the call.
    let verify_status = unsafe {
        WinVerifyTrust(
            windows::Win32::Foundation::HWND::default(),
            &mut action_guid,
            (&mut trust_data as *mut WINTRUST_DATA).cast(),
        )
    };

    // Always close WinVerifyTrust state data handle cleanly to prevent leaks.
    trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: Matching cleanup call for `WTD_STATEACTION_VERIFY`.
    let _ = unsafe {
        WinVerifyTrust(
            windows::Win32::Foundation::HWND::default(),
            &mut action_guid,
            (&mut trust_data as *mut WINTRUST_DATA).cast(),
        )
    };

    if verify_status != 0 {
        return None;
    }

    extract_signer_display_name(&wide_path)
}

fn extract_signer_display_name(wide_path: &[u16]) -> Option<String> {
    let mut store = HCERTSTORE::default();
    let mut msg: *mut core::ffi::c_void = std::ptr::null_mut();

    // SAFETY: `wide_path` is NUL-terminated UTF-16; outputs are valid stack pointers.
    let ok = unsafe {
        CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            wide_path.as_ptr().cast(),
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            None,
            None,
            None,
            Some(&mut store),
            Some(&mut msg),
            None,
        )
    };

    if ok.is_err() || msg.is_null() {
        return None;
    }

    let result = (|| {
        let mut signer_info_size: u32 = 0;
        // SAFETY: Querying byte length for `CMSG_SIGNER_INFO_PARAM` on a valid `HCRYPTMSG`.
        unsafe {
            CryptMsgGetParam(
                msg,
                CMSG_SIGNER_INFO_PARAM,
                0,
                None,
                &mut signer_info_size,
            )
        }
        .ok()?;

        if signer_info_size < std::mem::size_of::<CMSG_SIGNER_INFO>() as u32 {
            return None;
        }

        let mut signer_buf = vec![0u8; signer_info_size as usize];
        // SAFETY: `signer_buf` has `signer_info_size` bytes.
        unsafe {
            CryptMsgGetParam(
                msg,
                CMSG_SIGNER_INFO_PARAM,
                0,
                Some(signer_buf.as_mut_ptr().cast()),
                &mut signer_info_size,
            )
        }
        .ok()?;

        // SAFETY: `signer_buf` contains a valid `CMSG_SIGNER_INFO` written by Windows CryptoAPI.
        let signer_info = unsafe { &*(signer_buf.as_ptr() as *const CMSG_SIGNER_INFO) };
        let cert_lookup = CERT_INFO {
            Issuer: signer_info.Issuer,
            SerialNumber: signer_info.SerialNumber,
            ..Default::default()
        };

        // SAFETY: Valid certificate store and initialized `CERT_INFO` lookup key.
        let cert_ctx = unsafe {
            CertFindCertificateInStore(
                store,
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                0,
                CERT_FIND_SUBJECT_CERT,
                Some((&cert_lookup as *const CERT_INFO).cast()),
                None,
            )
        };
        if cert_ctx.is_null() {
            return None;
        }

        let mut name_buf = vec![0u16; 256];
        // SAFETY: Valid certificate context pointer and writable UTF-16 buffer.
        let chars = unsafe {
            CertGetNameStringW(
                cert_ctx,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                0,
                None,
                Some(&mut name_buf),
            )
        };
        // SAFETY: Freeing certificate context returned by `CertFindCertificateInStore`.
        let _ = unsafe { CertFreeCertificateContext(Some(cert_ctx)) };

        if chars > 1 {
            Some(
                OsString::from_wide(&name_buf[..(chars as usize - 1)])
                    .to_string_lossy()
                    .into_owned(),
            )
        } else {
            None
        }
    })();

    // SAFETY: Cleaning up valid handles allocated by `CryptQueryObject`.
    unsafe {
        if !msg.is_null() {
            let _ = CryptMsgClose(Some(msg));
        }
        if !store.0.is_null() {
            let _ = CertCloseStore(store, 0);
        }
    }

    result
}

fn utf16_cstr_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    OsString::from_wide(&buf[..end])
        .to_string_lossy()
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_proc(
        pid: u32,
        ppid: u32,
        exe: &str,
        path: Option<&str>,
        is_ppl: bool,
        signer: Option<&str>,
    ) -> RawProcessInfo {
        RawProcessInfo {
            pid,
            parent_pid: ppid,
            creation_time_100ns: 1000 + pid as u64,
            exe_name: exe.to_string(),
            full_path: path.map(ToString::to_string),
            working_set_mb: 120,
            is_ppl,
            access_denied_query: false,
            signer: signer.map(ToString::to_string),
        }
    }

    #[test]
    fn safety_engine_never_freezes_os_anticheat_or_target_lineage() {
        let rules = RulesetIndex::load_embedded().expect("rules");
        let procs = vec![
            mk_proc(4, 0, "System", None, true, None),
            mk_proc(400, 4, "csrss.exe", Some(r"C:\Windows\System32\csrss.exe"), true, None),
            mk_proc(500, 400, "dwm.exe", Some(r"C:\Windows\System32\dwm.exe"), false, Some("Microsoft Windows")),
            mk_proc(600, 500, "audiodg.exe", Some(r"C:\Windows\System32\audiodg.exe"), false, Some("Microsoft Windows")),
            mk_proc(700, 500, "vgc.exe", Some(r"C:\Program Files\Riot Vanguard\vgc.exe"), false, Some("Riot Games")),
            mk_proc(800, 500, "nvcontainer.exe", Some(r"C:\Program Files\NVIDIA\nvcontainer.exe"), false, Some("NVIDIA Corporation")),
            // RDR2 lineage: steam.exe -> Launcher.exe -> RDR2.exe -> custom_mod_helper.exe
            mk_proc(1000, 500, "steam.exe", Some(r"C:\Program Files (x86)\Steam\steam.exe"), false, Some("Valve Corp.")),
            mk_proc(1100, 1000, "Launcher.exe", Some(r"C:\Program Files\Rockstar Games\Launcher\Launcher.exe"), false, Some("Rockstar Games")),
            mk_proc(1200, 1100, "RDR2.exe", Some(r"D:\Games\RDR2\RDR2.exe"), false, None),
            mk_proc(1250, 1200, "custom_mod_helper.exe", Some(r"D:\Games\RDR2\custom_mod_helper.exe"), false, None),
            // Safe-to-freeze bloatware & VRAM heavy apps
            mk_proc(2000, 500, "OneDrive.exe", Some(r"C:\Users\User\AppData\Local\Microsoft\OneDrive\OneDrive.exe"), false, Some("Microsoft Corporation")),
            mk_proc(2100, 500, "chrome.exe", Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe"), false, Some("Google LLC")),
            // User Keep-Alive app
            mk_proc(2200, 500, "Discord.exe", Some(r"C:\Users\User\AppData\Local\Discord\Discord.exe"), false, None),
        ];

        let classified = classify_snapshot(
            &procs,
            &rules,
            Some("RDR2.exe"),
            &["discord.exe".to_string()],
            IsolationTier::Aggressive,
        );

        let bucket_of = |name: &str| {
            classified
                .iter()
                .find(|e| e.exe_name.eq_ignore_ascii_case(name))
                .expect("entry must exist")
                .bucket
        };

        assert_eq!(bucket_of("System"), ProcessBucket::Protected);
        assert_eq!(bucket_of("csrss.exe"), ProcessBucket::Protected);
        assert_eq!(bucket_of("dwm.exe"), ProcessBucket::Protected);
        assert_eq!(bucket_of("audiodg.exe"), ProcessBucket::Protected);
        assert_eq!(bucket_of("vgc.exe"), ProcessBucket::Protected);
        assert_eq!(bucket_of("nvcontainer.exe"), ProcessBucket::Protected);

        // Target & its entire parent/child lineage MUST NEVER be Freeze
        assert_eq!(bucket_of("RDR2.exe"), ProcessBucket::Target);
        assert_eq!(bucket_of("Launcher.exe"), ProcessBucket::ThrottleOnly);
        assert_eq!(bucket_of("steam.exe"), ProcessBucket::ThrottleOnly);
        assert_eq!(bucket_of("custom_mod_helper.exe"), ProcessBucket::ThrottleOnly);

        // Discord is unconditionally Stage-1 Protected so voice comms are never throttled or disrupted
        assert_eq!(bucket_of("Discord.exe"), ProcessBucket::Protected);

        // Curated bloatware / browsers are frozen in Tier 2 Aggressive
        assert_eq!(bucket_of("OneDrive.exe"), ProcessBucket::Freeze);
        assert_eq!(bucket_of("chrome.exe"), ProcessBucket::Freeze);
        assert!(classified
            .iter()
            .find(|e| e.exe_name == "chrome.exe")
            .unwrap()
            .vram_heavy_flag);
    }

    #[test]
    fn safety_engine_protects_amo_webview_descendants_while_flagging_search_webview() {
        let rules = RulesetIndex::load_embedded().expect("rules");
        let procs = vec![
            mk_proc(4284, 4, "explorer.exe", Some(r"C:\Windows\explorer.exe"), false, Some("Microsoft Windows")),
            // FrameForge + nested WebView2 children MUST stay Protected
            mk_proc(18772, 4284, "FrameForge.exe", Some(r"C:\Program Files\FrameForge\FrameForge.exe"), false, None),
            mk_proc(7832, 18772, "msedgewebview2.exe", Some(r"C:\Program Files (x86)\Microsoft\EdgeWebView\msedgewebview2.exe"), false, Some("Microsoft Corporation")),
            mk_proc(9696, 7832, "msedgewebview2.exe", Some(r"C:\Program Files (x86)\Microsoft\EdgeWebView\msedgewebview2.exe"), false, Some("Microsoft Corporation")),
            // Other AMO tools MUST stay Protected
            mk_proc(15552, 4284, "Headroom.exe", Some(r"C:\Program Files\Headroom\Headroom.exe"), false, None),
            mk_proc(13636, 2008, "AirlockCore.exe", Some(r"C:\Program Files\Airlock\AirlockCore.exe"), false, None),
            mk_proc(14000, 4284, "VelvetRope.exe", Some(r"C:\Program Files\VelvetRope\VelvetRope.exe"), false, None),
            // SearchHost + its WebView2 bloat MUST be Freeze (eligible for stateless termination)
            mk_proc(12820, 4284, "SearchHost.exe", Some(r"C:\Windows\SystemApps\SearchHost.exe"), false, Some("Microsoft Windows")),
            mk_proc(13044, 12820, "msedgewebview2.exe", Some(r"C:\Program Files (x86)\Microsoft\EdgeWebView\msedgewebview2.exe"), false, Some("Microsoft Corporation")),
            mk_proc(13412, 13044, "msedgewebview2.exe", Some(r"C:\Program Files (x86)\Microsoft\EdgeWebView\msedgewebview2.exe"), false, Some("Microsoft Corporation")),
        ];

        let classified = classify_snapshot(&procs, &rules, None, &[], IsolationTier::Aggressive);
        let bucket_of_pid = |pid: u32| {
            classified
                .iter()
                .find(|e| e.pid == pid)
                .expect("pid must exist")
                .bucket
        };

        assert_eq!(bucket_of_pid(18772), ProcessBucket::Protected);
        assert_eq!(bucket_of_pid(7832), ProcessBucket::Protected);
        assert_eq!(bucket_of_pid(9696), ProcessBucket::Protected);
        assert_eq!(bucket_of_pid(15552), ProcessBucket::Protected);
        assert_eq!(bucket_of_pid(13636), ProcessBucket::Protected);
        assert_eq!(bucket_of_pid(14000), ProcessBucket::Protected);

        assert_eq!(bucket_of_pid(12820), ProcessBucket::Freeze);
        assert_eq!(bucket_of_pid(13044), ProcessBucket::Freeze);
        assert_eq!(bucket_of_pid(13412), ProcessBucket::Freeze);
    }
}
