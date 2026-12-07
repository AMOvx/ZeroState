//! Zero-Overhead Win32 System Tray & Global Hotkey Shield (`ZeroStateCore.exe tray`).
//!
//! Resource Budget: < 2 MB RAM, 0.0% idle CPU, 0% GPU, zero animations (pure blocking `GetMessageW`).
//! - `Ctrl + Alt + Shift + R` -> Sends `EmergencyRestore` over Named Pipe (or runs local guard rollback if service is down).
//! - `Ctrl + Alt + Shift + A` -> Captures active foreground game `.exe` and arms ZeroState on the fly.
//! - Left click / Right click Tray Icon -> Open ZeroState / Emergency Restore / Capture Active Game / Quit.

use anyhow::{bail, Result};
use std::ffi::{OsStr, OsString};
use std::fs::OpenOptions;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;
use std::process::Command;
use tracing::{info, warn};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE, HWND, LPARAM, LRESULT, POINT, WPARAM,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::{
    CreateMutexW, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    RegisterHotKey, UnregisterHotKey, HOT_KEY_MODIFIERS, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT,
    MOD_SHIFT,
};
use windows::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyMenu,
    DispatchMessageW, GetCursorPos, GetForegroundWindow, GetMessageW, GetWindowThreadProcessId,
    LoadIconW, LoadImageW, PostQuitMessage, RegisterClassW, SetForegroundWindow, TrackPopupMenu,
    TranslateMessage, CW_USEDEFAULT, HICON, IDI_SHIELD, IMAGE_ICON, LR_DEFAULTSIZE,
    LR_LOADFROMFILE, MF_SEPARATOR, MF_STRING, MSG, TPM_BOTTOMALIGN, TPM_LEFTALIGN, WM_APP,
    WM_COMMAND, WM_DESTROY, WM_HOTKEY, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_RBUTTONUP, WNDCLASSW,
    WS_OVERLAPPEDWINDOW,
};
use zs_common::ipc::{read_framed_message, write_framed_message, IpcCommand, IpcResponse};
use zs_common::PIPE_NAME;

const HOTKEY_EMERGENCY_RESTORE: i32 = 1;
const HOTKEY_LIVE_CAPTURE: i32 = 2;

const VK_R: u32 = 0x52;
const VK_A: u32 = 0x41;

const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
const MENU_OPEN_UI: usize = 1001;
const MENU_CAPTURE_GAME: usize = 1002;
const MENU_EMERGENCY_RESTORE: usize = 1003;
const MENU_EXIT: usize = 1004;

pub fn run_tray() -> Result<()> {
    // Single-instance mutex so duplicate tray icons are never spawned.
    let mutex_name = to_wide_nul("Local\\ZeroStateCore.TrayShield");
    let mutex: HANDLE = unsafe { CreateMutexW(None, true, PCWSTR(mutex_name.as_ptr())) }?;
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        let _ = unsafe { CloseHandle(mutex) };
        info!("ZeroStateCore tray shield is already running.");
        return Ok(());
    }

    let class_name = to_wide_nul("ZeroStateCoreTrayWindow");
    let hinstance = unsafe { GetModuleHandleW(PCWSTR::null()) }?;

    let wc = WNDCLASSW {
        lpfnWndProc: Some(tray_wnd_proc),
        hInstance: hinstance.into(),
        lpszClassName: PCWSTR(class_name.as_ptr()),
        ..Default::default()
    };
    unsafe { RegisterClassW(&wc) };

    let hwnd = unsafe {
        CreateWindowExW(
            Default::default(),
            PCWSTR(class_name.as_ptr()),
            PCWSTR(class_name.as_ptr()),
            WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            0,
            0,
            HWND::default(),
            None,
            hinstance,
            None,
        )
    }?;

    let (mut nid, custom_icon) = build_tray_icon_data(hwnd);
    let _ = unsafe { Shell_NotifyIconW(NIM_ADD, &nid) };

    let mods: HOT_KEY_MODIFIERS = MOD_CONTROL | MOD_ALT | MOD_SHIFT | MOD_NOREPEAT;
    if unsafe { RegisterHotKey(hwnd, HOTKEY_EMERGENCY_RESTORE, mods, VK_R) }.is_err() {
        let _ = unsafe { Shell_NotifyIconW(NIM_DELETE, &nid) };
        if let Some(ic) = custom_icon {
            let _ = unsafe { DestroyIcon(ic) };
        }
        let _ = unsafe { CloseHandle(mutex) };
        bail!("Failed to register emergency restore hotkey Ctrl+Alt+Shift+R");
    }
    if unsafe { RegisterHotKey(hwnd, HOTKEY_LIVE_CAPTURE, mods, VK_A) }.is_err() {
        warn!("Could not register live capture hotkey Ctrl+Alt+Shift+A (already in use)");
    }

    info!(pipe = PIPE_NAME, "ZeroStateCore Tray Shield active (0.0% idle CPU, blocking Win32 loop)");

    let mut msg = MSG::default();
    while unsafe { GetMessageW(&mut msg, HWND::default(), 0, 0) }.as_bool() {
        unsafe {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    unsafe {
        let _ = UnregisterHotKey(hwnd, HOTKEY_EMERGENCY_RESTORE);
        let _ = UnregisterHotKey(hwnd, HOTKEY_LIVE_CAPTURE);
        nid.uFlags = NIF_ICON;
        let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
        if let Some(ic) = custom_icon {
            let _ = DestroyIcon(ic);
        }
        let _ = CloseHandle(mutex);
    }

    Ok(())
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_HOTKEY => {
            match wparam.0 as i32 {
                HOTKEY_EMERGENCY_RESTORE => trigger_emergency_restore(),
                HOTKEY_LIVE_CAPTURE => trigger_live_foreground_capture(),
                _ => {}
            }
            LRESULT(0)
        }
        WM_TRAY_CALLBACK => {
            let mouse_evt = (lparam.0 & 0xFFFF) as u32;
            if mouse_evt == WM_LBUTTONUP || mouse_evt == WM_LBUTTONDBLCLK {
                launch_ui();
            } else if mouse_evt == WM_RBUTTONUP {
                show_tray_context_menu(hwnd);
            }
            LRESULT(0)
        }
        WM_COMMAND => {
            match wparam.0 & 0xFFFF {
                MENU_OPEN_UI => launch_ui(),
                MENU_CAPTURE_GAME => trigger_live_foreground_capture(),
                MENU_EMERGENCY_RESTORE => trigger_emergency_restore(),
                MENU_EXIT => unsafe { PostQuitMessage(0) },
                _ => {}
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            unsafe { PostQuitMessage(0) };
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

fn show_tray_context_menu(hwnd: HWND) {
    let Ok(hmenu) = (unsafe { CreatePopupMenu() }) else {
        return;
    };
    let open_txt = to_wide_nul("Open ZeroState");
    let capture_txt = to_wide_nul("Capture Active Game (Ctrl+Alt+Shift+A)");
    let restore_txt = to_wide_nul("Emergency Restore (Ctrl+Alt+Shift+R)");
    let exit_txt = to_wide_nul("Quit Tray Shield");

    unsafe {
        let _ = AppendMenuW(hmenu, MF_STRING, MENU_OPEN_UI, PCWSTR(open_txt.as_ptr()));
        let _ = AppendMenuW(hmenu, MF_STRING, MENU_CAPTURE_GAME, PCWSTR(capture_txt.as_ptr()));
        let _ = AppendMenuW(
            hmenu,
            MF_STRING,
            MENU_EMERGENCY_RESTORE,
            PCWSTR(restore_txt.as_ptr()),
        );
        let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, PCWSTR::null());
        let _ = AppendMenuW(hmenu, MF_STRING, MENU_EXIT, PCWSTR(exit_txt.as_ptr()));

        let mut pt = POINT::default();
        let _ = GetCursorPos(&mut pt);
        let _ = SetForegroundWindow(hwnd);
        let _ = TrackPopupMenu(
            hmenu,
            TPM_BOTTOMALIGN | TPM_LEFTALIGN,
            pt.x,
            pt.y,
            0,
            hwnd,
            None,
        );
        let _ = DestroyMenu(hmenu);
    }
}

fn trigger_emergency_restore() {
    warn!("Emergency Restore triggered (Ctrl+Alt+Shift+R)");
    match send_ipc_command(&IpcCommand::EmergencyRestore) {
        Ok(resp) => info!(?resp, "ZeroStateCore service executed EmergencyRestore cleanly"),
        Err(err) => {
            warn!(%err, "Service unreachable via Named Pipe — executing built-in guard rollback directly");
            let _ = crate::guard::run_guard(false, false, false);
        }
    }
}

fn trigger_live_foreground_capture() {
    let Some((pid, exe_path)) = capture_foreground_process() else {
        warn!("Could not resolve active foreground window executable");
        return;
    };
    info!(pid, %exe_path, "Captured foreground game .exe (Ctrl+Alt+Shift+A)");
    let cmd = IpcCommand::CaptureForegroundTarget {
        pid,
        exe_path,
        arm_immediately: true,
    };
    match send_ipc_command(&cmd) {
        Ok(resp) => info!(?resp, "ZeroStateCore registered & armed captured foreground target"),
        Err(err) => warn!(%err, "Failed to notify ZeroStateCore over Named Pipe"),
    }
}

fn send_ipc_command(cmd: &IpcCommand) -> Result<IpcResponse> {
    let mut pipe = OpenOptions::new().read(true).write(true).open(PIPE_NAME)?;
    write_framed_message(&mut pipe, cmd)?;
    let response: IpcResponse = read_framed_message(&mut pipe)?;
    Ok(response)
}

fn launch_ui() {
    let dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()));

    let candidate = dir
        .as_ref()
        .map(|d| d.join("ZeroState.exe"))
        .filter(|p| p.exists())
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files\ZeroState\ZeroState.exe"));

    let _ = Command::new(candidate).spawn();
}

fn build_tray_icon_data(hwnd: HWND) -> (NOTIFYICONDATAW, Option<HICON>) {
    let mut nid = NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: 1,
        uFlags: NIF_ICON | NIF_MESSAGE | NIF_TIP,
        uCallbackMessage: WM_TRAY_CALLBACK,
        ..Default::default()
    };

    // Prefer our custom ZeroState monochrome icon next to ZeroStateCore.exe
    let custom_icon = load_custom_tray_icon();
    if let Some(icon) = custom_icon {
        nid.hIcon = icon;
    } else if let Ok(icon) = unsafe { LoadIconW(None, IDI_SHIELD) } {
        nid.hIcon = icon;
    }

    let tip: Vec<u16> = OsStr::new("ZeroState — Shield Active (0% CPU)")
        .encode_wide()
        .collect();
    let max = tip.len().min(nid.szTip.len() - 1);
    nid.szTip[..max].copy_from_slice(&tip[..max]);
    (nid, custom_icon)
}

fn load_custom_tray_icon() -> Option<HICON> {
    let ico_path = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("zerostate.ico")))
        .filter(|p| p.exists())?;
    let wide = to_wide_nul(&ico_path.to_string_lossy());
    let h = unsafe {
        LoadImageW(
            None,
            PCWSTR(wide.as_ptr()),
            IMAGE_ICON,
            0,
            0,
            LR_LOADFROMFILE | LR_DEFAULTSIZE,
        )
    }
    .ok()?;
    if h.is_invalid() {
        None
    } else {
        Some(HICON(h.0))
    }
}

fn capture_foreground_process() -> Option<(u32, String)> {
    let hwnd = unsafe { GetForegroundWindow() };
    if hwnd.0.is_null() {
        return None;
    }
    let mut pid: u32 = 0;
    unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
    if pid <= 4 {
        return None;
    }
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    let ok = unsafe {
        QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len)
    };
    let _ = unsafe { CloseHandle(handle) };
    ok.ok()?;
    Some((
        pid,
        OsString::from_wide(&buf[..len as usize])
            .to_string_lossy()
            .into_owned(),
    ))
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    let mut w: Vec<u16> = OsStr::new(s).encode_wide().collect();
    w.push(0);
    w
}
