//! Self-Cleaning Kernel Network Exclusivity via Windows Filtering Platform (WFP).
//!
//! ACID Crash-Safety Guarantee:
//! - Opens the WFP engine with `FWPM_SESSION_FLAG_DYNAMIC (0x00000001)`.
//! - If `ZeroStateDaemon.exe` crashes, is killed via Task Manager, or loses power,
//!   Windows Base Filtering Engine (BFE) atomically deletes EVERY ZeroState filter
//!   in microseconds — making permanent internet lockout mathematically impossible.
//! - Trap #5 Fix: Permanently permits `127.0.0.0/8` & `::1/128` loopback IPC (required by
//!   Rockstar Social Club / RDR2, Steam, and anti-cheats) plus DNS/DHCP before blocking
//!   background network noise.

use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::sync::OnceLock;
use tracing::{debug, info, warn};
use windows::core::{GUID, PCSTR, PCWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};

const RPC_C_AUTHN_WINNT: u32 = 10;
const FWPM_SESSION_FLAG_DYNAMIC: u32 = 0x0000_0001;

const FWP_ACTION_BLOCK: u32 = 0x0000_0001 | 0x0000_1000;
const FWP_ACTION_PERMIT: u32 = 0x0000_0002 | 0x0000_1000;

const FWP_EMPTY: u32 = 0;
const FWP_UINT8: u32 = 1;
const FWP_UINT16: u32 = 2;
const FWP_BYTE_BLOB_TYPE: u32 = 12;
const FWP_V4_ADDR_MASK_TYPE: u32 = 0x100;
const FWP_V6_ADDR_MASK_TYPE: u32 = 0x101;

const FWP_MATCH_EQUAL: u32 = 0;

/// ZeroState dedicated WFP sublayer GUID `{7E89C14B-3D9A-4E6B-A712-90F4E2B51001}`.
const ZEROSTATE_SUBLAYER_GUID: GUID = GUID::from_u128(0x7e89c14b_3d9a_4e6b_a712_90f4e2b51001);

/// Official Windows WFP layer & condition GUIDs.
const FWPM_LAYER_ALE_AUTH_CONNECT_V4: GUID =
    GUID::from_u128(0xc38d57d1_05a7_4c33_904f_7fbceee60e82);
const FWPM_LAYER_ALE_AUTH_CONNECT_V6: GUID =
    GUID::from_u128(0x4a72393b_319f_44bc_84c3_ba54dcb3b6b4);
const FWPM_CONDITION_ALE_APP_ID: GUID = GUID::from_u128(0xd78e1e87_8644_4ea5_9437_d809ecefc971);
const FWPM_CONDITION_IP_REMOTE_ADDRESS: GUID =
    GUID::from_u128(0xb235ae9a_1d64_49b8_a44c_5ff3d9095045);
const FWPM_CONDITION_IP_REMOTE_PORT: GUID = GUID::from_u128(0xc35a604d_d22b_4e1a_91b4_68f674ee674b);

#[repr(C)]
#[derive(Default)]
struct FwpmDisplayData0 {
    name: *mut u16,
    description: *mut u16,
}

#[repr(C)]
struct FwpByteBlob {
    size: u32,
    data: *mut u8,
}

#[repr(C)]
struct FwpmSession0 {
    session_key: GUID,
    display_data: FwpmDisplayData0,
    flags: u32,
    txn_wait_timeout_in_ms: u32,
    process_id: u32,
    sid: *mut c_void,
    username: *mut u16,
    kernel_mode: i32,
}

#[repr(C)]
struct FwpmSublayer0 {
    sublayer_key: GUID,
    display_data: FwpmDisplayData0,
    flags: u32,
    provider_key: *const GUID,
    provider_data: FwpByteBlob,
    weight: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
union FwpValue0Union {
    uint8: u8,
    uint16: u16,
    uint32: u32,
    ptr: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FwpValue0 {
    val_type: u32,
    value: FwpValue0Union,
}

#[repr(C)]
struct FwpV4AddrAndMask {
    addr: u32,
    mask: u32,
}

#[repr(C)]
struct FwpV6AddrAndMask {
    addr: [u8; 16],
    prefix_length: u8,
}

#[repr(C)]
struct FwpmFilterCondition0 {
    field_key: GUID,
    match_type: u32,
    condition_value: FwpValue0,
}

#[repr(C)]
struct FwpmAction0 {
    action_type: u32,
    filter_type: GUID,
}

#[repr(C)]
struct FwpmFilter0 {
    filter_key: GUID,
    display_data: FwpmDisplayData0,
    flags: u32,
    provider_key: *const GUID,
    provider_data: FwpByteBlob,
    layer_key: GUID,
    sublayer_key: GUID,
    weight: FwpValue0,
    num_filter_conditions: u32,
    filter_condition: *mut FwpmFilterCondition0,
    action: FwpmAction0,
    raw_context: u64,
    reserved: *const GUID,
    filter_id: u64,
    effective_weight: FwpValue0,
}

type FwpmEngineOpen0Fn =
    unsafe extern "system" fn(PCWSTR, u32, *const c_void, *const FwpmSession0, *mut HANDLE) -> u32;
type FwpmEngineClose0Fn = unsafe extern "system" fn(HANDLE) -> u32;
type FwpmSubLayerAdd0Fn =
    unsafe extern "system" fn(HANDLE, *const FwpmSublayer0, *const c_void) -> u32;
type FwpmFilterAdd0Fn =
    unsafe extern "system" fn(HANDLE, *const FwpmFilter0, *const c_void, *mut u64) -> u32;
type FwpmGetAppIdFromFileName0Fn = unsafe extern "system" fn(PCWSTR, *mut *mut FwpByteBlob) -> u32;
type FwpmFreeMemory0Fn = unsafe extern "system" fn(*mut *mut c_void);

struct WfpApi {
    engine_open: FwpmEngineOpen0Fn,
    engine_close: FwpmEngineClose0Fn,
    sublayer_add: FwpmSubLayerAdd0Fn,
    filter_add: FwpmFilterAdd0Fn,
    get_app_id: FwpmGetAppIdFromFileName0Fn,
    free_memory: FwpmFreeMemory0Fn,
}

static WFP_API: OnceLock<Option<WfpApi>> = OnceLock::new();

fn load_wfp_api() -> Option<&'static WfpApi> {
    WFP_API
        .get_or_init(|| {
            // SAFETY: Official Windows Filtering Platform user-mode client DLL.
            let hmod = unsafe { LoadLibraryA(PCSTR(c"fwpuclnt.dll".as_ptr().cast())) }.ok()?;
            // SAFETY: Signatures match official `fwpmu.h`.
            type FarProc = unsafe extern "system" fn() -> isize;
            unsafe {
                Some(WfpApi {
                    engine_open: std::mem::transmute::<FarProc, FwpmEngineOpen0Fn>(GetProcAddress(
                        hmod,
                        PCSTR(c"FwpmEngineOpen0".as_ptr().cast()),
                    )?),
                    engine_close: std::mem::transmute::<FarProc, FwpmEngineClose0Fn>(
                        GetProcAddress(hmod, PCSTR(c"FwpmEngineClose0".as_ptr().cast()))?,
                    ),
                    sublayer_add: std::mem::transmute::<FarProc, FwpmSubLayerAdd0Fn>(
                        GetProcAddress(hmod, PCSTR(c"FwpmSubLayerAdd0".as_ptr().cast()))?,
                    ),
                    filter_add: std::mem::transmute::<FarProc, FwpmFilterAdd0Fn>(GetProcAddress(
                        hmod,
                        PCSTR(c"FwpmFilterAdd0".as_ptr().cast()),
                    )?),
                    get_app_id: std::mem::transmute::<FarProc, FwpmGetAppIdFromFileName0Fn>(
                        GetProcAddress(hmod, PCSTR(c"FwpmGetAppIdFromFileName0".as_ptr().cast()))?,
                    ),
                    free_memory: std::mem::transmute::<FarProc, FwpmFreeMemory0Fn>(GetProcAddress(
                        hmod,
                        PCSTR(c"FwpmFreeMemory0".as_ptr().cast()),
                    )?),
                })
            }
        })
        .as_ref()
}

/// Active RAII handle to a **`FWPM_SESSION_FLAG_DYNAMIC`** kernel firewall session.
/// Dropping this struct atomically vaporizes every ZeroState firewall rule in microseconds!
pub struct DynamicWfpGuard {
    engine_handle: HANDLE,
    rule_count: usize,
}

// SAFETY: WFP engine HANDLEs are thread-safe kernel handles across threads when synchronized by our mutex.
unsafe impl Send for DynamicWfpGuard {}

/// Public constant exposing the mandatory dynamic session flag (`FWPM_SESSION_FLAG_DYNAMIC = 1`).
pub const DYNAMIC_SESSION_FLAG: u32 = FWPM_SESSION_FLAG_DYNAMIC;

impl DynamicWfpGuard {
    /// Activate dynamic kernel network exclusivity allowing only loopback, DNS/DHCP,
    /// `svchost.exe` (system DNS/DHCP/networking), and the explicitly permitted executables
    /// (target game + sibling binaries, parent launcher, anti-cheat heartbeats, Keep-Alive voice apps).
    pub fn activate(permitted_exe_paths: &[String]) -> Option<Self> {
        let api = load_wfp_api()?;

        let mut session_name = to_wide_nul("ZeroState Dynamic Network Isolation");
        let session = FwpmSession0 {
            session_key: GUID::zeroed(),
            display_data: FwpmDisplayData0 {
                name: session_name.as_mut_ptr(),
                description: std::ptr::null_mut(),
            },
            // Strictly enforce FWPM_SESSION_FLAG_DYNAMIC so even TerminateProcess or BSOD
            // vaporizes every ZeroState filter instantaneously in Windows BFE.
            flags: DYNAMIC_SESSION_FLAG,
            txn_wait_timeout_in_ms: 5000,
            process_id: 0,
            sid: std::ptr::null_mut(),
            username: std::ptr::null_mut(),
            kernel_mode: 0,
        };

        let mut engine_handle = HANDLE::default();
        // SAFETY: Opening dynamic WFP engine session (`FWPM_SESSION_FLAG_DYNAMIC`).
        let status = unsafe {
            (api.engine_open)(
                PCWSTR::null(),
                RPC_C_AUTHN_WINNT,
                std::ptr::null(),
                &session,
                &mut engine_handle,
            )
        };
        if status != 0 || engine_handle.is_invalid() {
            debug!(
                status,
                "FwpmEngineOpen0 unavailable (requires Administrator/SYSTEM)"
            );
            return None;
        }

        let mut guard = Self {
            engine_handle,
            rule_count: 0,
        };

        // 1. Register dedicated ZeroState high-weight sublayer (auto-removed when dynamic session closes).
        let mut sub_name = to_wide_nul("ZeroState Isolation Sublayer");
        let sublayer = FwpmSublayer0 {
            sublayer_key: ZEROSTATE_SUBLAYER_GUID,
            display_data: FwpmDisplayData0 {
                name: sub_name.as_mut_ptr(),
                description: std::ptr::null_mut(),
            },
            flags: 0,
            provider_key: std::ptr::null(),
            provider_data: FwpByteBlob {
                size: 0,
                data: std::ptr::null_mut(),
            },
            weight: 0xFFFF,
        };
        // SAFETY: Valid dynamic engine handle.
        let sub_err = unsafe { (api.sublayer_add)(engine_handle, &sublayer, std::ptr::null()) };
        if sub_err != 0 {
            warn!(
                sub_err,
                "FwpmSubLayerAdd0 failed; rolling back dynamic WFP session"
            );
            return None;
        }

        // 2. Trap #5 Fix: Top-priority PERMIT for IPv4 127.0.0.0/8 & IPv6 ::1/128 loopback IPC
        // (essential for Rockstar Social Club / RDR2, Steam, and anti-cheat local pipes!).
        guard.add_v4_loopback_permit(api);
        guard.add_v6_loopback_permit(api);

        // 3. Top-priority PERMIT for DNS (53), DHCPv4 (67, 68), and DHCPv6 (546, 547)
        for port in [53u16, 67, 68, 546, 547] {
            guard.add_port_permit(api, FWPM_LAYER_ALE_AUTH_CONNECT_V4, port);
            guard.add_port_permit(api, FWPM_LAYER_ALE_AUTH_CONNECT_V6, port);
        }

        // 4. High-priority PERMIT filters for svchost.exe (DNS/DHCP/NCSI) + every allowed executable path
        //    (target game, sibling exes, parent launcher, anti-cheat heartbeats, Discord voice).
        let mut all_paths: Vec<String> = Vec::with_capacity(permitted_exe_paths.len() + 1);
        let svchost_path = r"C:\Windows\System32\svchost.exe";
        if std::path::Path::new(svchost_path).exists()
            && !permitted_exe_paths
                .iter()
                .any(|p| p.eq_ignore_ascii_case(svchost_path))
        {
            all_paths.push(svchost_path.to_string());
        }
        all_paths.extend(permitted_exe_paths.iter().cloned());

        for path in &all_paths {
            guard.add_app_permit(api, path);
        }

        // 5. Lowest-weight default BLOCK filter on ZeroState sublayer (blocks background updaters/telemetry)
        guard.add_default_block(api, FWPM_LAYER_ALE_AUTH_CONNECT_V4);
        guard.add_default_block(api, FWPM_LAYER_ALE_AUTH_CONNECT_V6);

        info!(
            rules = guard.rule_count,
            "Activated Dynamic WFP Kernel Network Exclusivity (auto-cleans on crash)"
        );
        Some(guard)
    }

    pub fn rule_count(&self) -> usize {
        self.rule_count
    }

    fn add_v4_loopback_permit(&mut self, api: &WfpApi) {
        let mut mask = FwpV4AddrAndMask {
            addr: 0x7F00_0000, // 127.0.0.0
            mask: 0xFF00_0000, // /8
        };
        let mut cond = FwpmFilterCondition0 {
            field_key: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            match_type: FWP_MATCH_EQUAL,
            condition_value: FwpValue0 {
                val_type: FWP_V4_ADDR_MASK_TYPE,
                value: FwpValue0Union {
                    ptr: (&mut mask as *mut FwpV4AddrAndMask).cast(),
                },
            },
        };
        if self.add_filter(
            api,
            "ZeroState Permit IPv4 Loopback",
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            15,
            FWP_ACTION_PERMIT,
            Some(&mut cond),
        ) {
            self.rule_count += 1;
        }
    }

    fn add_v6_loopback_permit(&mut self, api: &WfpApi) {
        let mut addr = [0u8; 16];
        addr[15] = 1; // ::1
        let mut mask = FwpV6AddrAndMask {
            addr,
            prefix_length: 128,
        };
        let mut cond = FwpmFilterCondition0 {
            field_key: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            match_type: FWP_MATCH_EQUAL,
            condition_value: FwpValue0 {
                val_type: FWP_V6_ADDR_MASK_TYPE,
                value: FwpValue0Union {
                    ptr: (&mut mask as *mut FwpV6AddrAndMask).cast(),
                },
            },
        };
        if self.add_filter(
            api,
            "ZeroState Permit IPv6 Loopback",
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            15,
            FWP_ACTION_PERMIT,
            Some(&mut cond),
        ) {
            self.rule_count += 1;
        }
    }

    fn add_port_permit(&mut self, api: &WfpApi, layer: GUID, port: u16) {
        let mut cond = FwpmFilterCondition0 {
            field_key: FWPM_CONDITION_IP_REMOTE_PORT,
            match_type: FWP_MATCH_EQUAL,
            condition_value: FwpValue0 {
                val_type: FWP_UINT16,
                value: FwpValue0Union { uint16: port },
            },
        };
        if self.add_filter(
            api,
            "ZeroState Permit DNS/DHCP",
            layer,
            14,
            FWP_ACTION_PERMIT,
            Some(&mut cond),
        ) {
            self.rule_count += 1;
        }
    }

    fn add_app_permit(&mut self, api: &WfpApi, exe_path: &str) {
        let wide = to_wide_nul(exe_path);
        let mut app_id_blob: *mut FwpByteBlob = std::ptr::null_mut();
        // SAFETY: Converts Win32 DOS path into kernel NT device path AppID blob.
        let err = unsafe { (api.get_app_id)(PCWSTR(wide.as_ptr()), &mut app_id_blob) };
        if err != 0 || app_id_blob.is_null() {
            return;
        }

        for layer in [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        ] {
            let mut cond = FwpmFilterCondition0 {
                field_key: FWPM_CONDITION_ALE_APP_ID,
                match_type: FWP_MATCH_EQUAL,
                condition_value: FwpValue0 {
                    val_type: FWP_BYTE_BLOB_TYPE,
                    value: FwpValue0Union {
                        ptr: app_id_blob.cast(),
                    },
                },
            };
            if self.add_filter(
                api,
                "ZeroState Permit App",
                layer,
                10,
                FWP_ACTION_PERMIT,
                Some(&mut cond),
            ) {
                self.rule_count += 1;
            }
        }

        let mut raw_ptr: *mut c_void = app_id_blob.cast();
        // SAFETY: Freeing AppID blob allocated by `FwpmGetAppIdFromFileName0`.
        unsafe { (api.free_memory)(&mut raw_ptr) };
    }

    fn add_default_block(&mut self, api: &WfpApi, layer: GUID) {
        if self.add_filter(
            api,
            "ZeroState Block Background Noise",
            layer,
            1,
            FWP_ACTION_BLOCK,
            None,
        ) {
            self.rule_count += 1;
        }
    }

    fn add_filter(
        &self,
        api: &WfpApi,
        name: &str,
        layer_key: GUID,
        weight_u8: u8,
        action_type: u32,
        condition: Option<&mut FwpmFilterCondition0>,
    ) -> bool {
        let mut wide_name = to_wide_nul(name);
        let (num_conds, cond_ptr) = match condition {
            Some(c) => (1u32, c as *mut FwpmFilterCondition0),
            None => (0u32, std::ptr::null_mut()),
        };

        let filter = FwpmFilter0 {
            filter_key: GUID::zeroed(),
            display_data: FwpmDisplayData0 {
                name: wide_name.as_mut_ptr(),
                description: std::ptr::null_mut(),
            },
            flags: 0,
            provider_key: std::ptr::null(),
            provider_data: FwpByteBlob {
                size: 0,
                data: std::ptr::null_mut(),
            },
            layer_key,
            sublayer_key: ZEROSTATE_SUBLAYER_GUID,
            weight: FwpValue0 {
                val_type: FWP_UINT8,
                value: FwpValue0Union { uint8: weight_u8 },
            },
            num_filter_conditions: num_conds,
            filter_condition: cond_ptr,
            action: FwpmAction0 {
                action_type,
                filter_type: GUID::zeroed(),
            },
            raw_context: 0,
            reserved: std::ptr::null(),
            filter_id: 0,
            effective_weight: FwpValue0 {
                val_type: FWP_EMPTY,
                value: FwpValue0Union { uint32: 0 },
            },
        };

        let mut filter_id = 0u64;
        // SAFETY: Valid dynamic engine handle and initialized `FwpmFilter0` struct.
        let status = unsafe {
            (api.filter_add)(
                self.engine_handle,
                &filter,
                std::ptr::null(),
                &mut filter_id,
            )
        };
        status == 0
    }
}

impl Drop for DynamicWfpGuard {
    fn drop(&mut self) {
        if !self.engine_handle.is_invalid() {
            if let Some(api) = load_wfp_api() {
                // SAFETY: Closing dynamic WFP session atomically removes all sublayer & filter rules.
                let _ = unsafe { (api.engine_close)(self.engine_handle) };
                info!(
                    rules = self.rule_count,
                    "Closed Dynamic WFP session — all firewall rules vaporized cleanly"
                );
            }
            self.engine_handle = HANDLE::default();
        }
    }
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    let mut w: Vec<u16> = OsStr::new(s).encode_wide().collect();
    w.push(0);
    w
}

/// Build the guaranteed-safe outbound WFP allowlist for a game session (Upgrade #6):
/// - Always includes `C:\Windows\System32\svchost.exe` (system DNS/DHCP/network services)
/// - Includes `target_exe_path` + sibling `.exe` files in the target game's directory
///   (e.g. `cod.exe` + `bootstrapper.exe` + anti-cheat helper in the same folder)
/// - Includes every `Target`, `Protected`, and `ThrottleOnly` process path from the safety audit
///   (anti-cheat `vgc.exe`/`easyanticheat*`/`beservice.exe`, voice `discord.exe`, launchers `steam.exe`/`battle.net.exe`)
pub fn build_wfp_permitted_paths(
    target_exe_path: &str,
    entries: &[zs_common::ipc::ProcessAuditEntry],
) -> Vec<String> {
    use std::collections::HashSet;
    use std::path::Path;
    use zs_common::ipc::ProcessBucket;

    let mut seen_lower = HashSet::new();
    let mut out = Vec::new();
    let mut push_unique = |raw: &str| {
        if raw.is_empty() {
            return;
        }
        let lower = raw.to_ascii_lowercase();
        if seen_lower.insert(lower) {
            out.push(raw.to_string());
        }
    };

    // Always permit Windows svchost.exe for DNS/DHCP/network stack
    push_unique(r"C:\Windows\System32\svchost.exe");

    // Permit target game executable + ALL sibling executables without entry cap
    if !target_exe_path.is_empty() {
        push_unique(target_exe_path);
        if let Some(parent_dir) = Path::new(target_exe_path).parent() {
            if let Ok(rd) = std::fs::read_dir(parent_dir) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.is_file()
                        && p.extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
                    {
                        if let Some(s) = p.to_str() {
                            push_unique(s);
                        }
                    }
                }
            }
        }
    }

    // Permit all Target, Protected (anti-cheat, Discord, system), and ThrottleOnly (Steam/Battle.net launchers)
    for e in entries {
        if matches!(
            e.bucket,
            ProcessBucket::Target | ProcessBucket::Protected | ProcessBucket::ThrottleOnly
        ) {
            if let Some(ref p) = e.full_path {
                push_unique(p);
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use zs_common::ipc::{ProcessAuditEntry, ProcessBucket};

    fn mk(exe: &str, path: &str, bucket: ProcessBucket) -> ProcessAuditEntry {
        ProcessAuditEntry {
            pid: 100,
            parent_pid: 4,
            creation_time_100ns: 1,
            exe_name: exe.to_string(),
            full_path: Some(path.to_string()),
            bucket,
            reason: "test".to_string(),
            signer: None,
            is_ppl: false,
            vram_heavy_flag: false,
            working_set_mb: 10,
        }
    }

    #[test]
    fn wfp_dynamic_flag_and_ranked_multiplayer_allowlist_invariants() {
        assert_eq!(DYNAMIC_SESSION_FLAG, 0x0000_0001);

        let entries = vec![
            mk(
                "vgc.exe",
                r"C:\Program Files\Riot Vanguard\vgc.exe",
                ProcessBucket::Protected,
            ),
            mk(
                "EasyAntiCheat_EOS.exe",
                r"C:\Program Files (x86)\EasyAntiCheat_EOS\EasyAntiCheat_EOS.exe",
                ProcessBucket::Protected,
            ),
            mk(
                "BEService.exe",
                r"C:\Program Files (x86)\Common Files\BattlEye\BEService.exe",
                ProcessBucket::Protected,
            ),
            mk(
                "bootstrapper.exe",
                r"C:\Games\COD\bootstrapper.exe",
                ProcessBucket::Protected,
            ),
            mk(
                "Discord.exe",
                r"C:\Users\U\AppData\Local\Discord\Discord.exe",
                ProcessBucket::Protected,
            ),
            mk(
                "steam.exe",
                r"C:\Program Files (x86)\Steam\steam.exe",
                ProcessBucket::ThrottleOnly,
            ),
            mk(
                "Battle.net.exe",
                r"C:\Program Files (x86)\Battle.net\Battle.net.exe",
                ProcessBucket::ThrottleOnly,
            ),
            mk(
                "OneDrive.exe",
                r"C:\Users\U\OneDrive.exe",
                ProcessBucket::Freeze,
            ),
        ];

        let allowed = build_wfp_permitted_paths(r"C:\Games\COD\cod.exe", &entries);
        let has = |needle: &str| allowed.iter().any(|p| p.eq_ignore_ascii_case(needle));

        assert!(has(r"C:\Windows\System32\svchost.exe"));
        assert!(has(r"C:\Games\COD\cod.exe"));
        assert!(has(r"C:\Games\COD\bootstrapper.exe"));
        assert!(has(r"C:\Program Files\Riot Vanguard\vgc.exe"));
        assert!(has(
            r"C:\Program Files (x86)\EasyAntiCheat_EOS\EasyAntiCheat_EOS.exe"
        ));
        assert!(has(
            r"C:\Program Files (x86)\Common Files\BattlEye\BEService.exe"
        ));
        assert!(has(r"C:\Users\U\AppData\Local\Discord\Discord.exe"));
        assert!(has(r"C:\Program Files (x86)\Steam\steam.exe"));
        assert!(has(r"C:\Program Files (x86)\Battle.net\Battle.net.exe"));
        // Frozen bloat MUST NOT be permitted outbound
        assert!(!has(r"C:\Users\U\OneDrive.exe"));
    }
}
