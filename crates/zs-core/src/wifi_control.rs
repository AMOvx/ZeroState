//! Wi-Fi Background Scan Suppression (Update #9 — Massive Ping-Spike Fix for Gaming Laptops).
//!
//! Dynamically loads `wlanapi.dll` and calls official `WlanSetInterface` with
//! `wlan_intf_opcode_background_scan_enabled = 10` -> `FALSE` during isolation,
//! eliminating periodic 60-second 50–250 ms Wi-Fi roaming/SSID scan lag spikes.
//! Cleanly re-enabled on `RESTORING` or crash recovery.

use crate::os_env::{format_guid, parse_guid};
use std::ffi::c_void;
use std::sync::OnceLock;
use tracing::{debug, info};
use windows::core::{GUID, PCSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};

/// `wlan_intf_opcode_background_scan_enabled` = 10 in Windows Native Wi-Fi API.
const WLAN_INTF_OPCODE_BACKGROUND_SCAN_ENABLED: u32 = 10;

#[repr(C)]
struct WlanInterfaceInfo {
    interface_guid: GUID,
    description: [u16; 256],
    state: u32,
}

#[repr(C)]
struct WlanInterfaceInfoList {
    number_of_items: u32,
    index: u32,
    interface_info: [WlanInterfaceInfo; 1],
}

type WlanOpenHandleFn = unsafe extern "system" fn(u32, *const c_void, *mut u32, *mut HANDLE) -> u32;
type WlanCloseHandleFn = unsafe extern "system" fn(HANDLE, *const c_void) -> u32;
type WlanEnumInterfacesFn =
    unsafe extern "system" fn(HANDLE, *const c_void, *mut *mut WlanInterfaceInfoList) -> u32;
type WlanSetInterfaceFn =
    unsafe extern "system" fn(HANDLE, *const GUID, u32, u32, *const c_void, *const c_void) -> u32;
type WlanFreeMemoryFn = unsafe extern "system" fn(*mut c_void);

struct WlanApi {
    open_handle: WlanOpenHandleFn,
    close_handle: WlanCloseHandleFn,
    enum_interfaces: WlanEnumInterfacesFn,
    set_interface: WlanSetInterfaceFn,
    free_memory: WlanFreeMemoryFn,
}

static WLAN_API: OnceLock<Option<WlanApi>> = OnceLock::new();

fn load_wlan_api() -> Option<&'static WlanApi> {
    WLAN_API
        .get_or_init(|| {
            // SAFETY: Dynamically loading official Windows `wlanapi.dll` (absent on headless/no-WiFi servers).
            let hmod = unsafe { LoadLibraryA(PCSTR(c"wlanapi.dll".as_ptr().cast())) }.ok()?;
            // SAFETY: Function signatures match official Microsoft `wlanapi.h`.
            type FarProc = unsafe extern "system" fn() -> isize;
            unsafe {
                Some(WlanApi {
                    open_handle: std::mem::transmute::<FarProc, WlanOpenHandleFn>(GetProcAddress(
                        hmod,
                        PCSTR(c"WlanOpenHandle".as_ptr().cast()),
                    )?),
                    close_handle: std::mem::transmute::<FarProc, WlanCloseHandleFn>(
                        GetProcAddress(hmod, PCSTR(c"WlanCloseHandle".as_ptr().cast()))?,
                    ),
                    enum_interfaces: std::mem::transmute::<FarProc, WlanEnumInterfacesFn>(
                        GetProcAddress(hmod, PCSTR(c"WlanEnumInterfaces".as_ptr().cast()))?,
                    ),
                    set_interface: std::mem::transmute::<FarProc, WlanSetInterfaceFn>(
                        GetProcAddress(hmod, PCSTR(c"WlanSetInterface".as_ptr().cast()))?,
                    ),
                    free_memory: std::mem::transmute::<FarProc, WlanFreeMemoryFn>(GetProcAddress(
                        hmod,
                        PCSTR(c"WlanFreeMemory".as_ptr().cast()),
                    )?),
                })
            }
        })
        .as_ref()
}

/// Disable Wi-Fi background SSID scanning on all active wireless interfaces.
/// Returns the list of modified interface GUID strings to record in `dirty_state.lock`.
pub fn suppress_wifi_background_scans() -> Vec<String> {
    let Some(api) = load_wlan_api() else {
        debug!("wlanapi.dll unavailable; skipping Wi-Fi scan suppression");
        return Vec::new();
    };

    let mut negotiated = 0u32;
    let mut client = HANDLE::default();
    // SAFETY: Opening WLAN client handle version 2.
    if unsafe { (api.open_handle)(2, std::ptr::null(), &mut negotiated, &mut client) } != 0 {
        return Vec::new();
    }

    let mut list_ptr: *mut WlanInterfaceInfoList = std::ptr::null_mut();
    let mut modified = Vec::new();

    // SAFETY: Valid WLAN client handle.
    if unsafe { (api.enum_interfaces)(client, std::ptr::null(), &mut list_ptr) } == 0
        && !list_ptr.is_null()
    {
        // SAFETY: `list_ptr` contains `number_of_items` contiguous `WlanInterfaceInfo` records.
        let count = unsafe { (*list_ptr).number_of_items } as usize;
        let first_ptr = unsafe { (*list_ptr).interface_info.as_ptr() };
        let disable_val: i32 = 0;

        for i in 0..count {
            // SAFETY: `i < count` within the array allocated by `WlanEnumInterfaces`.
            let guid = unsafe { (*first_ptr.add(i)).interface_guid };
            let err = unsafe {
                (api.set_interface)(
                    client,
                    &guid,
                    WLAN_INTF_OPCODE_BACKGROUND_SCAN_ENABLED,
                    std::mem::size_of::<i32>() as u32,
                    (&disable_val as *const i32).cast(),
                    std::ptr::null(),
                )
            };
            if err == 0 {
                let g = format_guid(&guid);
                info!(interface = %g, "Suppressed Wi-Fi background SSID scans during gameplay");
                modified.push(g);
            }
        }
        // SAFETY: Freeing interface list returned by `WlanEnumInterfaces`.
        unsafe { (api.free_memory)(list_ptr.cast()) };
    }

    // SAFETY: Closing WLAN client handle.
    let _ = unsafe { (api.close_handle)(client, std::ptr::null()) };
    modified
}

/// Re-enable Wi-Fi background SSID scanning on previously modified wireless interfaces.
pub fn restore_wifi_background_scans(interface_guids: &[String]) -> usize {
    if interface_guids.is_empty() {
        return 0;
    }
    let Some(api) = load_wlan_api() else {
        return 0;
    };

    let mut negotiated = 0u32;
    let mut client = HANDLE::default();
    if unsafe { (api.open_handle)(2, std::ptr::null(), &mut negotiated, &mut client) } != 0 {
        return 0;
    }

    let enable_val: i32 = 1;
    let mut restored = 0usize;
    for guid_str in interface_guids {
        let Some(guid) = parse_guid(guid_str) else {
            continue;
        };
        let err = unsafe {
            (api.set_interface)(
                client,
                &guid,
                WLAN_INTF_OPCODE_BACKGROUND_SCAN_ENABLED,
                std::mem::size_of::<i32>() as u32,
                (&enable_val as *const i32).cast(),
                std::ptr::null(),
            )
        };
        if err == 0 {
            restored += 1;
            debug!(interface = %guid_str, "Restored Wi-Fi background SSID scanning");
        }
    }

    let _ = unsafe { (api.close_handle)(client, std::ptr::null()) };
    restored
}
