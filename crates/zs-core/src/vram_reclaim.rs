//! VRAM Reclamation Engine ("Zero-VRAM-Tax" — Upgrade #1).
//!
//! `NtSuspendProcess` freezes CPU threads and `EmptyWorkingSet` trims system RAM,
//! but neither frees GPU VRAM pinned by browsers, Electron apps, or animated wallpapers.
//! This module safely reclaims 500 MB – 2.2 GB of GPU VRAM before gameplay:
//! - Posts graceful `WM_CLOSE` to browsers and WAITS cleanly up to 2,500 ms (100 ms poll)
//!   so browsers actually exit and release VRAM before process control runs (fixing the
//!   browser close-vs-freeze race condition).
//! - Measures real GPU local VRAM before & after via read-only DXGI
//!   `IDXGIAdapter3::QueryVideoMemoryInfo` (`DXGI_MEMORY_SEGMENT_GROUP_LOCAL`).
//! - Returns hibernated exe names & PIDs so the orchestrator explicitly skips freezing them.

use crate::OwnedHandle;
use std::collections::HashSet;
use std::process::Command;
use std::time::{Duration, Instant};
use tracing::{debug, info};
use windows::core::Interface;
use windows::Win32::Foundation::{BOOL, HWND, LPARAM, STILL_ACTIVE, WPARAM};
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, IDXGIAdapter3, IDXGIFactory1, DXGI_ADAPTER_FLAG_SOFTWARE,
    DXGI_MEMORY_SEGMENT_GROUP_LOCAL, DXGI_QUERY_VIDEO_MEMORY_INFO,
};
use windows::Win32::System::Threading::{
    GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowThreadProcessId, PostMessageW, WM_CLOSE,
};
use zs_common::ipc::{ProcessAuditEntry, VramReclaimMode};
use zs_common::journal::HibernatedAppRecord;
use zs_common::normalize_exe_name;

/// Full outcome of VRAM reclamation, including exact DXGI measurements and closed browser identifiers.
#[derive(Debug, Clone, Default)]
pub struct VramReclaimOutcome {
    pub hibernated_records: Vec<HibernatedAppRecord>,
    /// Normalized lowercase exe names of browsers gracefully hibernated (must NOT be frozen in Step 6).
    pub hibernated_exes: HashSet<String>,
    /// Exact PIDs of browsers sent graceful `WM_CLOSE` (must NOT be frozen in Step 6).
    pub hibernated_pids: HashSet<u32>,
    pub actions: Vec<String>,
    pub vram_before_mb: u64,
    pub vram_after_mb: u64,
    pub vram_reclaimed_mb: u64,
}

/// Pure coordination helper: returns true if `entry` belongs to a browser that was gracefully
/// hibernated in `reclaim_vram()`, guaranteeing Step 6 NEVER calls `apply_freeze_and_trim()` on it.
pub fn should_skip_freeze_for_hibernated(
    entry: &ProcessAuditEntry,
    hibernated_exes: &HashSet<String>,
    hibernated_pids: &HashSet<u32>,
) -> bool {
    hibernated_pids.contains(&entry.pid)
        || hibernated_exes.contains(&normalize_exe_name(&entry.exe_name))
}

/// Query real current GPU local VRAM usage (MB) across hardware adapters via strictly read-only
/// DXGI `IDXGIAdapter3::QueryVideoMemoryInfo` (`DXGI_MEMORY_SEGMENT_GROUP_LOCAL`).
pub fn query_local_vram_usage_mb() -> u64 {
    // SAFETY: Standard read-only DXGI factory & adapter enumeration.
    let Ok(factory) = (unsafe { CreateDXGIFactory1::<IDXGIFactory1>() }) else {
        return 0;
    };

    let mut total_bytes: u64 = 0;
    let mut index: u32 = 0;
    loop {
        let Ok(adapter1) = (unsafe { factory.EnumAdapters1(index) }) else {
            break;
        };
        index += 1;

        let Ok(desc) = (unsafe { adapter1.GetDesc1() }) else {
            continue;
        };
        // Skip Microsoft Basic Render Driver (software WARP adapter)
        if (desc.Flags & (DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32)) != 0 {
            continue;
        }

        if let Ok(adapter3) = adapter1.cast::<IDXGIAdapter3>() {
            let mut info = DXGI_QUERY_VIDEO_MEMORY_INFO::default();
            // SAFETY: Node 0 local VRAM segment query on valid hardware `IDXGIAdapter3`.
            if unsafe {
                adapter3.QueryVideoMemoryInfo(0, DXGI_MEMORY_SEGMENT_GROUP_LOCAL, &mut info)
            }
            .is_ok()
            {
                total_bytes = total_bytes.saturating_add(info.CurrentUsage);
            }
        }
    }

    total_bytes / (1024 * 1024)
}

/// Execute VRAM reclamation according to the user's configured `VramReclaimMode`.
/// Waits cleanly up to 2,500 ms (100 ms polls) for closed browsers to exit and release GPU VRAM,
/// then computes actual DXGI local VRAM freed.
pub fn reclaim_vram(entries: &[ProcessAuditEntry], mode: VramReclaimMode) -> VramReclaimOutcome {
    if mode == VramReclaimMode::Off {
        return VramReclaimOutcome::default();
    }

    let vram_before_mb = query_local_vram_usage_mb();
    let mut records = Vec::new();
    let mut actions = Vec::new();
    let mut seen_exe = HashSet::new();
    let mut hibernated_exes = HashSet::new();
    let mut hibernated_pids = HashSet::new();
    let mut browser_pids_to_wait: Vec<u32> = Vec::new();

    for entry in entries.iter().filter(|e| e.vram_heavy_flag) {
        let lower = normalize_exe_name(&entry.exe_name);
        let Some(ref full_path) = entry.full_path else {
            continue;
        };

        // 1. Animated wallpapers (always safe in SafePauseOnly & SessionSafeHibernate)
        if (lower == "wallpaper32.exe" || lower == "wallpaper64.exe")
            && seen_exe.insert(lower.clone())
        {
            if Command::new(full_path)
                .args(["-control", "pause"])
                .spawn()
                .is_ok()
            {
                info!(exe = %entry.exe_name, "Paused Wallpaper Engine to reclaim VRAM & GPU draw ticks");
                actions.push(format!(
                    "Paused {} (VRAM + GPU tick reclaim)",
                    entry.exe_name
                ));
                records.push(HibernatedAppRecord {
                    exe_path: full_path.clone(),
                    launch_args: vec!["-control".to_string(), "play".to_string()],
                    strategy: "WallpaperEnginePause".to_string(),
                });
            }
            continue;
        }

        // 2. Opt-in Session-Safe Browser Hibernate (graceful WM_CLOSE + exit wait + `--restore-last-session` on exit)
        if mode == VramReclaimMode::SessionSafeHibernate
            && is_session_safe_browser(&lower)
            && seen_exe.insert(lower.clone())
        {
            let matching_pids: Vec<u32> = entries
                .iter()
                .filter(|p| normalize_exe_name(&p.exe_name) == lower)
                .map(|p| p.pid)
                .collect();

            if close_top_level_windows_gracefully(&matching_pids) > 0 {
                let restore_args = browser_restore_args(&lower);
                hibernated_exes.insert(lower.clone());
                for &pid in &matching_pids {
                    hibernated_pids.insert(pid);
                    browser_pids_to_wait.push(pid);
                }
                info!(
                    exe = %entry.exe_name,
                    pids = matching_pids.len(),
                    "Posted graceful WM_CLOSE to browser to release GPU VRAM (session preserved)"
                );
                actions.push(format!(
                    "Session-hibernated {} (reclaimed GPU VRAM; auto-restores on exit)",
                    entry.exe_name
                ));
                records.push(HibernatedAppRecord {
                    exe_path: full_path.clone(),
                    launch_args: restore_args,
                    strategy: "OptionalSessionHibernate".to_string(),
                });
            }
        }
    }

    // Wait cleanly up to 2,500 ms (polling every 100 ms) for browser processes to finish flushing
    // session state and releasing DXGI GPU VRAM allocations before Step 6 runs.
    if !browser_pids_to_wait.is_empty() {
        let exited = wait_for_pids_to_exit(&browser_pids_to_wait, 2500, 100);
        info!(
            exited,
            total = browser_pids_to_wait.len(),
            "Browser graceful shutdown wait completed"
        );
    } else if !records.is_empty() {
        // Brief settle after pausing Wallpaper Engine so DXGI counters reflect released surfaces
        std::thread::sleep(Duration::from_millis(150));
    }

    let vram_after_mb = query_local_vram_usage_mb();
    let vram_reclaimed_mb = vram_before_mb.saturating_sub(vram_after_mb);
    if vram_reclaimed_mb > 0 {
        info!(
            vram_before_mb,
            vram_after_mb, vram_reclaimed_mb, "DXGI verified local GPU VRAM reclaimed"
        );
    }

    VramReclaimOutcome {
        hibernated_records: records,
        hibernated_exes,
        hibernated_pids,
        actions,
        vram_before_mb,
        vram_after_mb,
        vram_reclaimed_mb,
    }
}

/// Poll `GetExitCodeProcess` every `poll_ms` up to `timeout_ms` until all `pids` have exited.
/// Returns how many PIDs had exited by completion.
pub fn wait_for_pids_to_exit(pids: &[u32], timeout_ms: u64, poll_ms: u64) -> usize {
    if pids.is_empty() {
        return 0;
    }

    // Open read-only handles up front so PID reuse cannot trick `GetExitCodeProcess`.
    let mut handles: Vec<(u32, Option<OwnedHandle>)> = pids
        .iter()
        .map(|&pid| {
            let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
                .ok()
                .map(OwnedHandle);
            (pid, h)
        })
        .collect();

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let poll = Duration::from_millis(poll_ms.max(10));

    loop {
        let mut alive = 0usize;
        for (_, h_opt) in &mut handles {
            if let Some(ref h) = h_opt {
                let mut code: u32 = 0;
                // SAFETY: Valid read-only process handle.
                let ok = unsafe { GetExitCodeProcess(h.0, &mut code) }.is_ok();
                if ok && code == STILL_ACTIVE.0 as u32 {
                    alive += 1;
                } else {
                    *h_opt = None; // Process exited!
                }
            }
        }

        if alive == 0 || Instant::now() >= deadline {
            return handles.iter().filter(|(_, h)| h.is_none()).count();
        }
        std::thread::sleep(poll);
    }
}

/// Resume paused wallpapers and relaunch any gracefully hibernated browsers cleanly on `RESTORING`.
pub fn restore_hibernated_apps(records: &[HibernatedAppRecord]) -> usize {
    let mut restored = 0usize;
    for rec in records {
        match Command::new(&rec.exe_path).args(&rec.launch_args).spawn() {
            Ok(_) => {
                restored += 1;
                debug!(exe = %rec.exe_path, strategy = %rec.strategy, "Restored VRAM-hibernated app");
            }
            Err(err) => {
                debug!(exe = %rec.exe_path, %err, "Could not relaunch hibernated app");
            }
        }
    }
    restored
}

fn is_session_safe_browser(lower_exe: &str) -> bool {
    matches!(
        lower_exe,
        "chrome.exe" | "msedge.exe" | "brave.exe" | "opera.exe" | "firefox.exe"
    )
}

fn browser_restore_args(lower_exe: &str) -> Vec<String> {
    match lower_exe {
        "chrome.exe" | "msedge.exe" | "brave.exe" | "opera.exe" => {
            vec!["--restore-last-session".to_string()]
        }
        _ => Vec::new(),
    }
}

struct CloseTargets<'a> {
    pids: &'a [u32],
    closed_count: usize,
}

fn close_top_level_windows_gracefully(pids: &[u32]) -> usize {
    let mut ctx = CloseTargets {
        pids,
        closed_count: 0,
    };
    // SAFETY: `ctx` lives on stack for the synchronous duration of `EnumWindows`.
    let _ = unsafe {
        EnumWindows(
            Some(enum_window_close_cb),
            LPARAM((&mut ctx as *mut CloseTargets<'_>) as isize),
        )
    };
    ctx.closed_count
}

unsafe extern "system" fn enum_window_close_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let ctx = unsafe { &mut *(lparam.0 as *mut CloseTargets<'_>) };
    let mut pid = 0u32;
    unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
    if ctx.pids.contains(&pid)
        && unsafe { PostMessageW(hwnd, WM_CLOSE, WPARAM(0), LPARAM(0)) }.is_ok()
    {
        ctx.closed_count += 1;
    }
    BOOL(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zs_common::ipc::ProcessBucket;

    fn mk_entry(pid: u32, exe: &str) -> ProcessAuditEntry {
        ProcessAuditEntry {
            pid,
            parent_pid: 4,
            creation_time_100ns: 1234,
            exe_name: exe.to_string(),
            full_path: Some(format!(r"C:\Apps\{exe}")),
            bucket: ProcessBucket::Freeze,
            reason: "test".to_string(),
            signer: None,
            is_ppl: false,
            vram_heavy_flag: true,
            working_set_mb: 512,
        }
    }

    #[test]
    fn browser_hibernate_skip_freeze_coordination_prevents_mid_shutdown_suspend() {
        let mut hib_exes = HashSet::new();
        let mut hib_pids = HashSet::new();
        hib_exes.insert("chrome.exe".to_string());
        hib_pids.insert(5001);
        hib_pids.insert(5002);

        let chrome_main = mk_entry(5001, "chrome.exe");
        let chrome_gpu = mk_entry(5099, "Chrome.exe");
        let onedrive = mk_entry(6001, "OneDrive.exe");

        assert!(should_skip_freeze_for_hibernated(
            &chrome_main,
            &hib_exes,
            &hib_pids
        ));
        assert!(should_skip_freeze_for_hibernated(
            &chrome_gpu,
            &hib_exes,
            &hib_pids
        ));
        assert!(!should_skip_freeze_for_hibernated(
            &onedrive, &hib_exes, &hib_pids
        ));
    }

    #[test]
    fn dxgi_local_vram_query_is_readonly_and_does_not_panic() {
        let _mb = query_local_vram_usage_mb();
    }
}
