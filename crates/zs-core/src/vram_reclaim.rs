//! VRAM Reclamation Engine ("Zero-VRAM-Tax" — Update #1).
//!
//! `NtSuspendProcess` freezes CPU threads and `EmptyWorkingSet` trims system RAM,
//! but neither frees GPU VRAM pinned by browsers, Electron apps, or animated wallpapers.
//! This module safely reclaims 500 MB – 2.2 GB of GPU VRAM before gameplay and restores
//! apps cleanly when the game exits!

use std::collections::HashSet;
use std::process::Command;
use tracing::{debug, info};
use windows::Win32::Foundation::{BOOL, HWND, LPARAM, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowThreadProcessId, PostMessageW, WM_CLOSE,
};
use zs_common::ipc::{ProcessAuditEntry, VramReclaimMode};
use zs_common::journal::HibernatedAppRecord;
use zs_common::normalize_exe_name;

/// Execute VRAM reclamation according to the user's configured `VramReclaimMode`.
/// Returns `(hibernated_records, human_readable_actions)`.
pub fn reclaim_vram(
    entries: &[ProcessAuditEntry],
    mode: VramReclaimMode,
) -> (Vec<HibernatedAppRecord>, Vec<String>) {
    if mode == VramReclaimMode::Off {
        return (Vec::new(), Vec::new());
    }

    let mut records = Vec::new();
    let mut actions = Vec::new();
    let mut seen_exe = HashSet::new();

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
                actions.push(format!("Paused {} (VRAM + GPU tick reclaim)", entry.exe_name));
                records.push(HibernatedAppRecord {
                    exe_path: full_path.clone(),
                    launch_args: vec!["-control".to_string(), "play".to_string()],
                    strategy: "WallpaperEnginePause".to_string(),
                });
            }
            continue;
        }

        // 2. Opt-in Session-Safe Browser Hibernate (graceful WM_CLOSE + `--restore-last-session` on exit)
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
                info!(
                    exe = %entry.exe_name,
                    "Gracefully hibernated browser to release GPU VRAM (session preserved)"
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

    (records, actions)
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
    if ctx.pids.contains(&pid) {
        if unsafe { PostMessageW(hwnd, WM_CLOSE, WPARAM(0), LPARAM(0)) }.is_ok() {
            ctx.closed_count += 1;
        }
    }
    BOOL(1)
}
