//! 5-Stage Deterministic Safety Engine v2.0 (Zero-Handle Anti-Cheat Shield + Game Genome Integration).
//!
//! HARD ANTI-CHEAT GUARANTEES BY CONSTRUCTION:
//! 1. ZERO-HANDLE PRE-CHECK: Never calls `OpenProcess` (not even `PROCESS_QUERY_LIMITED_INFORMATION`!)
//!    on any active game target, anti-cheat binary, or executable registered in ANY tracked game's
//!    `GameShieldManifest`!
//! 2. PATH-BASED INSTALL-ROOT SHIELD: Any process executing from inside ANY tracked game's
//!    `install_root` is unconditionally Stage-1 `Protected`.
//! 3. TARGET DESCENDANTS ARE `Protected` (NEVER `ThrottleOnly` or `Freeze`).
//! 4. AUTHENTICODE SIGNER SHIELD (Stage 3) runs BEFORE launcher-descendant throttling!
//! 5. ANTI-CHEAT HARD-SAFE LAUNCHER LOCK: Whenever a kernel anti-cheat game is tracked/active OR
//!    a kernel anti-cheat driver (`atvi-randgrid*`, `vgk`, `EasyAntiCheat*`, `BEDaisy`, etc.) is
//!    running on the host, ALL game launchers (Steam, Battle.net, Epic, Riot, Xbox, EA, Ubisoft,
//!    Rockstar) and their child helpers stay strictly `Protected` (zero handles, zero throttling).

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
use zs_common::ipc::{
    DryRunReport, IsolationTier, ProcessAuditEntry, ProcessBucket, StaticShieldEntry,
};
use zs_common::profiles::{ProfileStore, SafetyPosture};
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

/// Complete live & static Game Shield Context fed into the Safety Engine.
#[derive(Debug, Clone, Default)]
pub struct GameShieldContext {
    /// Normalized lowercase install roots (`c:\...\call of duty hq\`) — every process under these is Protected.
    pub shielded_roots: Vec<String>,
    /// All shielded executable basenames (lowercase) from every tracked game & `GameShieldManifest`.
    pub shielded_exes: HashSet<String>,
    /// All verified Authenticode signer substrings discovered across tracked game trees.
    pub shielded_signers: Vec<String>,
    /// Active kernel anti-cheat drivers / processes detected on the host right now.
    pub active_anticheats: Vec<String>,
    /// Whether `AntiCheatHardSafe` mode is active (target is kernel-AC OR live kernel AC detected).
    pub anticheat_hard_safe_active: bool,
    /// Human-readable static shield rows displayed in the UI `Safety → Protected` tab.
    pub static_shields: Vec<StaticShieldEntry>,
}

impl GameShieldContext {
    /// Construct full shield context from `ProfileStore` + live host kernel anti-cheat driver check.
    pub fn build(
        profiles: &ProfileStore,
        target_exe_hint: Option<&str>,
        force_hard_safe: bool,
    ) -> Self {
        let shielded_roots = profiles.collect_all_shielded_roots();
        let mut shielded_exes = profiles.collect_all_shielded_exes();
        let shielded_signers = profiles.collect_all_shielded_signers();
        if let Some(hint) = target_exe_hint {
            shielded_exes.insert(normalize_exe_name(hint));
        }

        let mut active_anticheats = zs_core::os_env::detect_active_kernel_anticheat_drivers();

        // Check if the targeted game itself requires AntiCheatHardSafe
        let target_requires_hard_safe = if let Some(hint) = target_exe_hint {
            let norm = normalize_exe_name(hint);
            profiles.profiles.iter().any(|p| {
                p.exe_name.eq_ignore_ascii_case(&norm)
                    && p.shield
                        .as_ref()
                        .is_some_and(|s| s.safety_posture == SafetyPosture::AntiCheatHardSafe)
            })
        } else {
            false
        };

        let mut static_shields: Vec<StaticShieldEntry> = Vec::new();
        for p in &profiles.profiles {
            if let Some(ref shield) = p.shield {
                let posture_tag = match shield.safety_posture {
                    SafetyPosture::AntiCheatHardSafe => "Anti-Cheat Hard-Safe (Zero-Handle)",
                    SafetyPosture::StandardSafe => "Game Genome Shield (Zero-Handle)",
                };
                if !shield.install_root.is_empty() {
                    static_shields.push(StaticShieldEntry {
                        category: "Game Folder".to_string(),
                        name: shield.install_root.clone(),
                        source_game: p.display_name.clone(),
                        detail: format!(
                            "{} · {} EXEs · {} drivers · {} services",
                            posture_tag,
                            shield.shielded_executables.len(),
                            shield.shielded_drivers.len(),
                            shield.shielded_services.len()
                        ),
                    });
                }
                for ac in &shield.detected_anticheats {
                    static_shields.push(StaticShieldEntry {
                        category: "Anti-Cheat".to_string(),
                        name: ac.clone(),
                        source_game: p.display_name.clone(),
                        detail: "Immutably Shielded · Zero OpenProcess handles · Zero file access"
                            .to_string(),
                    });
                }
                for exe in &shield.shielded_executables {
                    static_shields.push(StaticShieldEntry {
                        category: "Executable".to_string(),
                        name: exe.clone(),
                        source_game: p.display_name.clone(),
                        detail: format!("{posture_tag} · Discovered inside game install tree"),
                    });
                }
                for drv in &shield.shielded_drivers {
                    static_shields.push(StaticShieldEntry {
                        category: "Kernel Driver".to_string(),
                        name: drv.clone(),
                        source_game: p.display_name.clone(),
                        detail: "Immutably Shielded Kernel Driver".to_string(),
                    });
                }
                for svc in &shield.shielded_services {
                    static_shields.push(StaticShieldEntry {
                        category: "Service".to_string(),
                        name: svc.clone(),
                        source_game: p.display_name.clone(),
                        detail: "Immutably Shielded Windows Service (never paused)".to_string(),
                    });
                }
            } else {
                static_shields.push(StaticShieldEntry {
                    category: "Executable".to_string(),
                    name: p.exe_name.clone(),
                    source_game: p.display_name.clone(),
                    detail: "Tracked Game Target (Zero-Handle Shield)".to_string(),
                });
            }
        }

        // Always surface built-in Immutable Core Anti-Cheat Shields in Safety -> Protected
        // (even before any game is tracked or launched) so users can verify Ricochet/CoD,
        // Vanguard, EAC, BattlEye, and EA Javelin are permanently shielded from Day 1.
        let mut seen_shield_names: HashSet<String> = static_shields
            .iter()
            .map(|s| s.name.to_ascii_lowercase())
            .collect();
        let builtin_ac_shields = [
            (
                "Anti-Cheat",
                "cod.exe",
                "Call of Duty (Built-in)",
                "Zero-Handle Protected — never opened, trimmed, or modified",
            ),
            (
                "Kernel Driver",
                "Randgrid.sys",
                "RICOCHET Anti-Cheat",
                "Built-in Immutable Kernel Anti-Cheat Shield",
            ),
            (
                "Kernel Driver",
                "atvi-randgrid_sr",
                "RICOCHET Anti-Cheat",
                "Built-in Immutable Kernel Driver Service Shield",
            ),
            (
                "Service",
                "COD.Broker.Service",
                "Call of Duty (Built-in)",
                "Built-in Immutable Attestation Broker Service Shield",
            ),
            (
                "Anti-Cheat",
                "CODBrokerService.exe",
                "Call of Duty (Built-in)",
                "Zero-Handle Protected Attestation Component",
            ),
            (
                "Anti-Cheat",
                "CODSecureAttestationWizard.exe",
                "Call of Duty (Built-in)",
                "Zero-Handle Protected TPM/Secure Boot Attestation",
            ),
            (
                "Kernel Driver",
                "vgk.sys",
                "Riot Vanguard",
                "Built-in Immutable Kernel Anti-Cheat Shield",
            ),
            (
                "Anti-Cheat",
                "vgc.exe",
                "Riot Vanguard",
                "Zero-Handle Protected Vanguard User Service",
            ),
            (
                "Anti-Cheat",
                "EasyAntiCheat_EOS.exe",
                "Easy Anti-Cheat",
                "Zero-Handle Protected EAC / EOS Anti-Cheat",
            ),
            (
                "Kernel Driver",
                "BEDaisy.sys",
                "BattlEye",
                "Built-in Immutable Kernel Anti-Cheat Shield",
            ),
            (
                "Anti-Cheat",
                "BEService.exe",
                "BattlEye",
                "Zero-Handle Protected BattlEye Service",
            ),
            (
                "Anti-Cheat",
                "EAAntiCheat.GameService.exe",
                "EA Javelin",
                "Zero-Handle Protected EA Kernel Anti-Cheat",
            ),
        ];
        for (cat, name, src, detail) in builtin_ac_shields {
            if seen_shield_names.insert(name.to_ascii_lowercase()) {
                static_shields.push(StaticShieldEntry {
                    category: cat.to_string(),
                    name: name.to_string(),
                    source_game: src.to_string(),
                    detail: detail.to_string(),
                });
            }
        }

        active_anticheats.sort();
        active_anticheats.dedup();
        let anticheat_hard_safe_active =
            force_hard_safe || target_requires_hard_safe || !active_anticheats.is_empty();

        Self {
            shielded_roots,
            shielded_exes,
            shielded_signers,
            active_anticheats,
            anticheat_hard_safe_active,
            static_shields,
        }
    }
}

/// Raw snapshot of a running Windows process gathered strictly via read-only APIs
/// (and ZERO `OpenProcess` calls on any shielded game/anti-cheat binary!).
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
    pub zero_handle_shielded: bool,
    pub signer: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SignatureCacheKey {
    norm_path: String,
    file_size: u64,
    modified_secs: u64,
}

/// Deterministic 5-stage classifier with Zero-Handle Anti-Cheat Pre-Check and Authenticode cache.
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

    /// Run a read-only `DryRunScan` across all live processes without altering OS state and
    /// opening ZERO `OpenProcess` handles on any game target or anti-cheat process.
    pub fn run_dry_scan(
        &mut self,
        target_exe_hint: Option<&str>,
        keep_alive_apps: &[String],
        never_throttle_apps: &[String],
        shield_ctx: &GameShieldContext,
        tier: IsolationTier,
    ) -> Result<DryRunReport> {
        let start = Instant::now();
        let target_norm = target_exe_hint.map(normalize_exe_name);
        let raw_processes = self.snapshot_live_processes(target_norm.as_deref(), shield_ctx)?;

        // Also detect if any known anti-cheat process is currently running in user-mode
        let mut effective_ctx = shield_ctx.clone();
        for p in &raw_processes {
            let low = normalize_exe_name(&p.exe_name);
            if self.ruleset.protected_anticheat.contains(&low) {
                let tag = format!("Live Anti-Cheat / Protected Game Process ({})", p.exe_name);
                if !effective_ctx.active_anticheats.contains(&tag) {
                    effective_ctx.active_anticheats.push(tag);
                }
                effective_ctx.anticheat_hard_safe_active = true;
            }
        }

        let entries = classify_snapshot_v2(
            &raw_processes,
            &self.ruleset,
            target_exe_hint,
            keep_alive_apps,
            never_throttle_apps,
            &effective_ctx,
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
            if entry.vram_heavy_flag
                && entry.bucket == ProcessBucket::Freeze
                && seen_vram.insert(entry.exe_name.clone())
            {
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
            anticheat_hard_safe_active: effective_ctx.anticheat_hard_safe_active,
            active_anticheats_detected: effective_ctx.active_anticheats,
            static_shields: effective_ctx.static_shields,
            entries,
        })
    }

    /// Snapshot all running Windows processes using strictly read-only Toolhelp enumeration,
    /// NEVER calling `OpenProcess` on any game target, anti-cheat, or shielded game executable!
    fn snapshot_live_processes(
        &mut self,
        target_norm: Option<&str>,
        shield_ctx: &GameShieldContext,
    ) -> Result<Vec<RawProcessInfo>> {
        let snap_handle = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
            .context("CreateToolhelp32Snapshot failed")?;
        let _snap_guard = OwnedHandle(snap_handle);

        let mut pe = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        if unsafe { Process32FirstW(snap_handle, &mut pe) }.is_err() {
            return Ok(Vec::new());
        }

        let mut processes = Vec::with_capacity(280);

        loop {
            let exe_name = utf16_cstr_to_string(&pe.szExeFile);
            let lower_exe = normalize_exe_name(&exe_name);
            let pid = pe.th32ProcessID;
            let parent_pid = pe.th32ParentProcessID;

            // HARD ZERO-HANDLE PRE-CHECK:
            // Before calling even `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`, check if this
            // process is a game target, anti-cheat binary, or ANY executable from a GameShieldManifest!
            let is_zero_handle_shielded = target_norm.is_some_and(|t| t == lower_exe)
                || self.ruleset.protected_anticheat.contains(&lower_exe)
                || shield_ctx.shielded_exes.contains(&lower_exe)
                || (shield_ctx.anticheat_hard_safe_active
                    && self.ruleset.throttle_only_launchers.contains(&lower_exe));

            let mut info = RawProcessInfo {
                pid,
                parent_pid,
                creation_time_100ns: 0,
                exe_name,
                full_path: None,
                working_set_mb: 0,
                is_ppl: pid == 0 || pid == 4,
                access_denied_query: false,
                zero_handle_shielded: is_zero_handle_shielded,
                signer: None,
            };

            if pid > 4 && !is_zero_handle_shielded {
                self.populate_readonly_process_details(&mut info);
            }

            processes.push(info);

            if unsafe { Process32NextW(snap_handle, &mut pe) }.is_err() {
                break;
            }
        }

        Ok(processes)
    }

    fn populate_readonly_process_details(&mut self, info: &mut RawProcessInfo) {
        let Ok(raw_handle) =
            (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, info.pid) })
        else {
            info.access_denied_query = true;
            return;
        };
        let handle = OwnedHandle(raw_handle);

        // 1. Creation time (mandatory for PID-reuse protection in ACID journal)
        let (mut create_ft, mut exit_ft, mut kernel_ft, mut user_ft) = (
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
        );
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
        if unsafe {
            GetProcessInformation(
                handle.0,
                ProcessProtectionLevelInfo,
                (&mut prot as *mut PROCESS_PROTECTION_LEVEL_INFORMATION).cast(),
                std::mem::size_of::<PROCESS_PROTECTION_LEVEL_INFORMATION>() as u32,
            )
        }
        .is_ok()
            && prot.ProtectionLevel.0 != 0xFFFF_FFFE
            && prot.ProtectionLevel.0 != 0xFFFF_FFFF
        {
            info.is_ppl = true;
        }

        // 3. Working Set RAM (read-only)
        let mut mem = PROCESS_MEMORY_COUNTERS {
            cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            ..Default::default()
        };
        if unsafe { K32GetProcessMemoryInfo(handle.0, &mut mem, mem.cb) }.as_bool() {
            info.working_set_mb = (mem.WorkingSetSize as u64) / (1024 * 1024);
        }

        // 4. Full Win32 image path
        let mut path_buf = vec![0u16; 1024];
        let mut path_len = path_buf.len() as u32;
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
            let lower_exe = normalize_exe_name(&info.exe_name);
            let norm_path = normalize_windows_path(&full_path);
            let is_win_sys_dir = norm_path.starts_with(r"c:\windows\system32\")
                || norm_path.starts_with(r"c:\windows\syswow64\")
                || norm_path.starts_with(r"c:\windows\systemapps\");
            let already_known = info.is_ppl
                || is_win_sys_dir
                || self.ruleset.protected_os.contains(&lower_exe)
                || self.ruleset.protected_hardware_tools.contains(&lower_exe)
                || self.ruleset.protected_anticheat.contains(&lower_exe)
                || self.ruleset.throttle_only_launchers.contains(&lower_exe)
                || self.ruleset.safe_to_freeze_userspace.contains(&lower_exe)
                || self
                    .ruleset
                    .safe_to_terminate_stateless
                    .contains(&lower_exe)
                || self.ruleset.vram_heavy_apps.contains_key(&lower_exe);

            if !already_known {
                info.signer = self.get_cached_verified_signer(&full_path);
            }
            info.full_path = Some(full_path);
        }
    }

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

/// Pure, unit-testable v2.0 5-Stage Safety Engine with Game Genome Path Shield,
/// Target-Descendant Protection, Authenticode-Before-Launcher Ordering, and Anti-Cheat Hard-Safe.
pub fn classify_snapshot_v2(
    processes: &[RawProcessInfo],
    ruleset: &RulesetIndex,
    target_exe_hint: Option<&str>,
    keep_alive_apps: &[String],
    never_throttle_apps: &[String],
    shield_ctx: &GameShieldContext,
    tier: IsolationTier,
) -> Vec<ProcessAuditEntry> {
    let target_norm = target_exe_hint.map(normalize_exe_name);
    let keep_alive_set: HashSet<String> = keep_alive_apps
        .iter()
        .map(|s| normalize_exe_name(s))
        .collect();
    let never_throttle_set: HashSet<String> = never_throttle_apps
        .iter()
        .map(|s| normalize_exe_name(s))
        .collect();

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

    // Separate target ancestors vs target descendants:
    // - Target DESCENDANTS (child processes of the game — e.g. sp24-cod.exe, crash handlers, AC helpers)
    //   are ALWAYS Stage-1 Protected (NEVER ThrottleOnly, NEVER Freeze!).
    // - Target ANCESTORS (launchers) are Protected in AntiCheatHardSafe mode, ThrottleOnly otherwise.
    let mut target_ancestor_pids: HashSet<u32> = HashSet::new();
    let mut target_descendant_pids: HashSet<u32> = HashSet::new();

    for &tpid in &target_pids {
        let mut cur = tpid;
        for _ in 0..32 {
            if let Some(&ppid) = parent_by_pid.get(&cur) {
                if ppid <= 4 || ppid == cur || !target_ancestor_pids.insert(ppid) {
                    break;
                }
                cur = ppid;
            } else {
                break;
            }
        }
        let mut stack = vec![tpid];
        while let Some(node) = stack.pop() {
            if let Some(kids) = children_by_pid.get(&node) {
                for &kid in kids {
                    if target_descendant_pids.insert(kid) {
                        stack.push(kid);
                    }
                }
            }
        }
    }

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
        "throttlestop.exe",
        "msiafterburner.exe",
        "rtss.exe",
        "rtsshooksloader64.exe",
        "bladeturbocontrol.exe",
        "razercontroller.exe",
        "fancontrol.exe",
        "ghelper.exe",
        "hwinfo64.exe",
        "hwinfo32.exe",
        "capframex.exe",
        "openrgb.exe",
        "obs64.exe",
        "antigravity.exe",
    ];

    let mut protected_descendant_pids: HashMap<u32, String> = HashMap::new();
    let mut launcher_descendant_pids: HashMap<u32, String> = HashMap::new();

    for p in processes {
        let norm = normalize_exe_name(&p.exe_name);
        let is_shielded_root = PROTECTED_USER_APP_ROOTS.contains(&norm.as_str())
            || ruleset.protected_hardware_tools.contains(&norm)
            || ruleset.protected_anticheat.contains(&norm)
            || shield_ctx.shielded_exes.contains(&norm)
            || never_throttle_set.contains(&norm)
            || keep_alive_set.contains(&norm);

        if is_shielded_root {
            let mut stack = vec![p.pid];
            let mut visited = HashSet::new();
            visited.insert(p.pid);
            while let Some(node) = stack.pop() {
                if let Some(kids) = children_by_pid.get(&node) {
                    for &kid in kids {
                        if visited.insert(kid) {
                            protected_descendant_pids
                                .entry(kid)
                                .or_insert_with(|| norm.clone());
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
                            launcher_descendant_pids
                                .entry(kid)
                                .or_insert_with(|| norm.clone());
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
                shield_ctx,
                &target_pids,
                &target_ancestor_pids,
                &target_descendant_pids,
                &protected_descendant_pids,
                &launcher_descendant_pids,
                &keep_alive_set,
                &never_throttle_set,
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
    shield_ctx: &GameShieldContext,
    target_pids: &HashSet<u32>,
    target_ancestor_pids: &HashSet<u32>,
    target_descendant_pids: &HashSet<u32>,
    protected_descendant_pids: &HashMap<u32, String>,
    launcher_descendant_pids: &HashMap<u32, String>,
    keep_alive_set: &HashSet<String>,
    never_throttle_set: &HashSet<String>,
    tier: IsolationTier,
) -> (ProcessBucket, String) {
    // Stage 0: Active workload target (strictly ZERO handles opened)
    if target_pids.contains(&p.pid) {
        return (
            ProcessBucket::Target,
            "Stage 0: Active game target (Zero-Handle Shield — untouched)".to_string(),
        );
    }

    // Stage 1: Kernel, PPL, Anti-Cheat, Game Genome Install-Root & Shielded Exes, Target Descendants,
    //          OS Core, Hardware Thermal/Fan Tools, Protected App Descendants
    if p.pid == 0 || p.pid == 4 || p.is_ppl {
        return (
            ProcessBucket::Protected,
            "Stage 1: Kernel / Protected Process Light (PPL)".to_string(),
        );
    }
    if ruleset.protected_anticheat.contains(lower_exe) {
        return (
            ProcessBucket::Protected,
            "Stage 1: Immutable Anti-Cheat Shield (Zero-Handle — untouched)".to_string(),
        );
    }
    if shield_ctx.shielded_exes.contains(lower_exe) {
        return (
            ProcessBucket::Protected,
            "Stage 1: Game Genome Shielded Binary (Zero-Handle — untouched)".to_string(),
        );
    }
    if let Some(ref full_path) = p.full_path {
        let norm_p = normalize_windows_path(full_path);
        if shield_ctx
            .shielded_roots
            .iter()
            .any(|root| norm_p.starts_with(root))
        {
            return (
                ProcessBucket::Protected,
                "Stage 1: Inside Game Genome install root (immutably protected)".to_string(),
            );
        }
    }
    if target_descendant_pids.contains(&p.pid) {
        return (
            ProcessBucket::Protected,
            "Stage 1: Child process of active game target (immutably protected)".to_string(),
        );
    }
    if ruleset.protected_hardware_tools.contains(lower_exe)
        || never_throttle_set.contains(lower_exe)
    {
        return (
            ProcessBucket::Protected,
            "Stage 1: Protected thermal/undervolt/fan-control hardware tool".to_string(),
        );
    }
    if ruleset.protected_os.contains(lower_exe) {
        return (
            ProcessBucket::Protected,
            "Stage 1: Immutable Windows OS / Security / AMO / ZeroState core".to_string(),
        );
    }
    if let Some(root_app) = protected_descendant_pids.get(&p.pid) {
        return (
            ProcessBucket::Protected,
            format!("Stage 1: Child helper of protected app ({root_app})"),
        );
    }
    if p.zero_handle_shielded {
        return (
            ProcessBucket::Protected,
            "Stage 1: Zero-Handle Anti-Cheat Shielded process".to_string(),
        );
    }
    if p.access_denied_query {
        return (
            ProcessBucket::Protected,
            "Stage 1: Restricted privilege boundary (fail-safe protected)".to_string(),
        );
    }

    // Explorer protection: never exited when AntiCheatHardSafe is active
    if lower_exe == "explorer.exe" {
        if shield_ctx.anticheat_hard_safe_active {
            return (
                ProcessBucket::Protected,
                "Stage 1: Windows Shell (kept active under Anti-Cheat Hard-Safe)".to_string(),
            );
        }
        return match tier {
            IsolationTier::TotalBlackout => (
                ProcessBucket::ThrottleOnly,
                "Tier 3 Shell Blackout candidate (clean exit & relaunch, never suspended)"
                    .to_string(),
            ),
            _ => (
                ProcessBucket::Protected,
                "Stage 1: Windows Shell (kept active in Tier 1/2)".to_string(),
            ),
        };
    }

    // Stage 2 (Anti-Cheat Hard-Safe Launcher Shield):
    // When ANY kernel anti-cheat is active/targeted, NEVER touch launchers or their helpers!
    let is_launcher_or_ancestor = target_ancestor_pids.contains(&p.pid)
        || ruleset.throttle_only_launchers.contains(lower_exe)
        || launcher_descendant_pids.contains_key(&p.pid);

    if is_launcher_or_ancestor && shield_ctx.anticheat_hard_safe_active {
        return (
            ProcessBucket::Protected,
            "Stage 2: Game launcher/DRM heartbeat shielded under Anti-Cheat Hard-Safe".to_string(),
        );
    }

    // Stage 3 (Authenticode Vendor Shield — runs BEFORE launcher-descendant throttling & unclassified fallback!)
    // Curated bloat (Widgets, WebView2, Intel DSA, Razer Synapse, OneDrive, Office) is excluded from broad Microsoft/OEM fallback.
    let is_curated_bloat = ruleset.safe_to_terminate_stateless.contains(lower_exe)
        || ruleset.safe_to_freeze_userspace.contains(lower_exe)
        || ruleset.vram_heavy_apps.contains_key(lower_exe);

    if !is_curated_bloat {
        if let Some(ref signer) = p.signer {
            let signer_low = signer.to_ascii_lowercase();
            let game_manifest_signed = shield_ctx
                .shielded_signers
                .iter()
                .any(|s| signer_low.contains(s));
            if game_manifest_signed || ruleset.is_protected_signer(signer) {
                return (
                    ProcessBucket::Protected,
                    format!("Stage 3: Verified game/vendor signature ({signer})"),
                );
            }
        }
    }

    // Stage 4: Non-Anti-Cheat Launchers & User Keep-Alive Allowlist
    if target_ancestor_pids.contains(&p.pid) {
        return (
            ProcessBucket::ThrottleOnly,
            "Stage 4: Target ancestor launcher (EcoQoS/Quarantine only)".to_string(),
        );
    }
    if ruleset.throttle_only_launchers.contains(lower_exe) {
        return (
            ProcessBucket::ThrottleOnly,
            "Stage 4: Game launcher DRM heartbeat (EcoQoS + Core Quarantine only)".to_string(),
        );
    }
    if let Some(launcher) = launcher_descendant_pids.get(&p.pid) {
        return (
            ProcessBucket::ThrottleOnly,
            format!("Stage 4: Child helper of game launcher ({launcher})"),
        );
    }
    if keep_alive_set.contains(lower_exe) {
        return (
            ProcessBucket::ThrottleOnly,
            "Stage 4: User Keep-Alive allowlist (EcoQoS/Quarantine only)".to_string(),
        );
    }

    // Stage 5a: Curated Safe-to-Terminate Stateless Bloat / Safe-to-Freeze / VRAM-Heavy userspace apps
    if ruleset.safe_to_terminate_stateless.contains(lower_exe) {
        return match tier {
            IsolationTier::Balanced => (
                ProcessBucket::ThrottleOnly,
                "Stage 5: Stateless background bloat helper (Tier 1 Balanced -> EcoQoS)"
                    .to_string(),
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

    // Stage 5b: Windows system directory fail-safe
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
pub(crate) fn verify_local_authenticode_signer(path: &Path) -> Option<String> {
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

    let verify_status = unsafe {
        WinVerifyTrust(
            windows::Win32::Foundation::HWND::default(),
            &mut action_guid,
            (&mut trust_data as *mut WINTRUST_DATA).cast(),
        )
    };

    trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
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
        unsafe { CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, None, &mut signer_info_size) }
            .ok()?;

        if signer_info_size < std::mem::size_of::<CMSG_SIGNER_INFO>() as u32 {
            return None;
        }

        let mut signer_buf = vec![0u8; signer_info_size as usize];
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

        let signer_info = unsafe { &*(signer_buf.as_ptr() as *const CMSG_SIGNER_INFO) };
        let cert_lookup = CERT_INFO {
            Issuer: signer_info.Issuer,
            SerialNumber: signer_info.SerialNumber,
            ..Default::default()
        };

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
        let chars = unsafe {
            CertGetNameStringW(
                cert_ctx,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                0,
                None,
                Some(&mut name_buf),
            )
        };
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
            zero_handle_shielded: false,
            signer: signer.map(ToString::to_string),
        }
    }

    #[test]
    fn cod_children_launchers_and_install_root_binaries_are_strictly_protected_never_throttled() {
        let rules = RulesetIndex::load_embedded().expect("rules");
        let shield_ctx = GameShieldContext {
            shielded_roots: vec![
                r"c:\program files (x86)\steam\steamapps\common\call of duty hq\".to_string(),
            ],
            shielded_exes: [
                "cod.exe",
                "bootstrapper.exe",
                "codbrokerservice.exe",
                "codsecureattestationwizard.exe",
                "sp24-cod.exe",
            ]
            .into_iter()
            .map(ToString::to_string)
            .collect(),
            shielded_signers: vec!["activision publishing".to_string()],
            active_anticheats: vec!["RICOCHET Kernel Driver (atvi-randgrid_sr)".to_string()],
            anticheat_hard_safe_active: true,
            static_shields: Vec::new(),
        };

        let procs = vec![
            mk_proc(
                1000,
                4,
                "steam.exe",
                Some(r"C:\Program Files (x86)\Steam\steam.exe"),
                false,
                Some("Valve Corp."),
            ),
            mk_proc(
                1010,
                1000,
                "Battle.net.exe",
                Some(r"C:\Program Files (x86)\Battle.net\Battle.net.exe"),
                false,
                Some("Blizzard Entertainment"),
            ),
            mk_proc(
                1100,
                1000,
                "cod.exe",
                Some(r"C:\Program Files (x86)\Steam\steamapps\common\Call of Duty HQ\cod.exe"),
                false,
                Some("Activision Publishing Inc"),
            ),
            mk_proc(
                1150,
                1100,
                "sp24-cod.exe",
                Some(
                    r"C:\Program Files (x86)\Steam\steamapps\common\Call of Duty HQ\sp24\sp24-cod.exe",
                ),
                false,
                Some("Activision Publishing Inc"),
            ),
            mk_proc(
                1160,
                1100,
                "unknown_future_cod_helper.exe",
                Some(
                    r"C:\Program Files (x86)\Steam\steamapps\common\Call of Duty HQ\unknown_future_cod_helper.exe",
                ),
                false,
                None,
            ),
            mk_proc(
                1170,
                4,
                "CODBrokerService.exe",
                Some(
                    r"C:\Program Files (x86)\Steam\steamapps\common\Call of Duty HQ\CODBrokerService.exe",
                ),
                false,
                Some("Activision Publishing Inc"),
            ),
            mk_proc(
                2000,
                4,
                "chrome.exe",
                Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
                false,
                Some("Google LLC"),
            ),
            mk_proc(
                2100,
                4,
                "OneDrive.exe",
                Some(r"C:\Users\U\OneDrive.exe"),
                false,
                Some("Microsoft Corporation"),
            ),
        ];

        let classified = classify_snapshot_v2(
            &procs,
            &rules,
            Some("cod.exe"),
            &[],
            &[],
            &shield_ctx,
            IsolationTier::Aggressive,
        );

        let bucket_of = |name: &str| {
            classified
                .iter()
                .find(|e| e.exe_name.eq_ignore_ascii_case(name))
                .expect("entry must exist")
                .bucket
        };

        assert_eq!(bucket_of("cod.exe"), ProcessBucket::Target);
        assert_eq!(bucket_of("sp24-cod.exe"), ProcessBucket::Protected);
        assert_eq!(
            bucket_of("unknown_future_cod_helper.exe"),
            ProcessBucket::Protected
        );
        assert_eq!(bucket_of("CODBrokerService.exe"), ProcessBucket::Protected);
        // Under AntiCheatHardSafe, Steam & Battle.net MUST stay strictly Protected (never ThrottleOnly)!
        assert_eq!(bucket_of("steam.exe"), ProcessBucket::Protected);
        assert_eq!(bucket_of("Battle.net.exe"), ProcessBucket::Protected);
        // Desktop bloat is still isolated cleanly to reclaim RAM & CPU!
        assert_eq!(bucket_of("chrome.exe"), ProcessBucket::Freeze);
        assert_eq!(bucket_of("OneDrive.exe"), ProcessBucket::Freeze);
    }

    #[test]
    fn non_anticheat_singleplayer_descendants_stay_protected_and_bloat_freezes() {
        let rules = RulesetIndex::load_embedded().expect("rules");
        let shield_ctx = GameShieldContext::default();
        let procs = vec![
            mk_proc(
                1000,
                4,
                "steam.exe",
                Some(r"C:\Program Files (x86)\Steam\steam.exe"),
                false,
                Some("Valve Corp."),
            ),
            mk_proc(
                1200,
                1000,
                "RDR2.exe",
                Some(r"C:\Games\RDR2\RDR2.exe"),
                false,
                None,
            ),
            mk_proc(
                1250,
                1200,
                "rdr2_child_helper.exe",
                Some(r"C:\Games\RDR2\rdr2_child_helper.exe"),
                false,
                None,
            ),
            mk_proc(
                2000,
                4,
                "Widgets.exe",
                Some(r"C:\Windows\Widgets.exe"),
                false,
                Some("Microsoft Corporation"),
            ),
        ];

        let classified = classify_snapshot_v2(
            &procs,
            &rules,
            Some("RDR2.exe"),
            &[],
            &[],
            &shield_ctx,
            IsolationTier::Aggressive,
        );
        let bucket_of = |name: &str| {
            classified
                .iter()
                .find(|e| e.exe_name.eq_ignore_ascii_case(name))
                .expect("entry must exist")
                .bucket
        };

        assert_eq!(bucket_of("RDR2.exe"), ProcessBucket::Target);
        assert_eq!(bucket_of("rdr2_child_helper.exe"), ProcessBucket::Protected);
        assert_eq!(bucket_of("Widgets.exe"), ProcessBucket::Freeze);
    }
}
