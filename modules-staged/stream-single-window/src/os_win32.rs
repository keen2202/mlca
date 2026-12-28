#![allow(unsafe_code)]

//! Native Windows Win32 single-window capture, clipboard, and occlusion-verified click backend
//! (`docs/04 §4.3`, `docs/05 §2`).
//!
//! Security guarantees:
//! - Strictly enumerates visible, non-minimized top-level application windows (never Desktop/Shell).
//! - Single-window capture uses `PrintWindow(hwnd, dc, PW_CLIENTONLY | PW_RENDERFULLCONTENT)` —
//!   NEVER `GetDC(NULL)` desktop screen scraping!
//! - Clipboard writes UTF-16 text to host clipboard ONLY (zero synthetic `Ctrl+V`).
//! - Click maps `[0.0, 1.0]` against live `GetClientRect(hwnd)` (high-DPI aligned), verifies
//!   `GetAncestor(WindowFromPoint(screen_pt), GA_ROOT) == hwnd` (activating window once if occluded
//!   and refusing the click if still occluded), and dispatches via `SendInput`.

use crate::png_encode::{encode_png_within_budget, RgbImage, DEFAULT_PREVIEW_MAX_EDGE};
use crate::{CapturedWindowFrame, LocalWindowGrant, WindowBackend};
use mlca_protocol::{DesktopWindowInfo, WindowClickButton};
use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::ptr::null_mut;
use std::time::Duration;
use windows_sys::Win32::Foundation::{GlobalFree, BOOL, HWND, LPARAM, POINT, RECT};
use windows_sys::Win32::Graphics::Gdi::{
    ClientToScreen, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC,
    GetDIBits, ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS,
};
use windows_sys::Win32::Storage::Xps::{PrintWindow, PW_CLIENTONLY};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows_sys::Win32::System::Ole::CF_UNICODETEXT;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    SendInput, INPUT, INPUT_0, INPUT_MOUSE, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_LEFTDOWN,
    MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE,
    MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK, MOUSEINPUT,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetAncestor, GetClientRect, GetDesktopWindow, GetShellWindow, GetSystemMetrics,
    GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId, IsIconic, IsWindow,
    IsWindowVisible, MessageBoxW, SetForegroundWindow, WindowFromPoint, GA_ROOT, IDYES,
    MB_DEFBUTTON2, MB_ICONWARNING, MB_TOPMOST, MB_YESNO, PW_RENDERFULLCONTENT, SM_CXVIRTUALSCREEN,
    SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
};

#[derive(Default)]
pub struct NativeHostWindowBackend;

pub fn describe_native_backend() -> (bool, String) {
    (
        true,
        "Windows Win32 single-window backend ready (EnumWindows + PrintWindow + verified SendInput)"
            .into(),
    )
}

/// Pops a native topmost Win32 `MessageBoxW` confirmation dialog so physical consent happens
/// directly on the Windows desktop before activating any single-window grant.
pub fn confirm_local_physical_consent(summary: &str) -> Result<bool, String> {
    let caption = to_wide_null("MLCA Single-Window Local Consent");
    let text = to_wide_null(summary);
    // SAFETY: valid NUL-terminated UTF-16 strings passed to MessageBoxW.
    let rc = unsafe {
        MessageBoxW(
            null_mut(),
            text.as_ptr(),
            caption.as_ptr(),
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_TOPMOST,
        )
    };
    Ok(rc == IDYES)
}

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn format_hwnd(hwnd: HWND) -> String {
    format!("hwnd-0x{:x}", hwnd as usize)
}

fn parse_hwnd(raw: &str) -> Result<HWND, String> {
    let stripped = raw
        .strip_prefix("hwnd-0x")
        .or_else(|| raw.strip_prefix("hwnd-0X"))
        .or_else(|| raw.strip_prefix("0x"))
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    let val = usize::from_str_radix(stripped, 16)
        .map_err(|_| format!("invalid Win32 window handle '{raw}' (expected 'hwnd-0x<hex>')"))?;
    if val == 0 {
        return Err("NULL HWND is forbidden".into());
    }
    Ok(val as HWND)
}

fn is_forbidden_system_hwnd(hwnd: HWND) -> bool {
    if hwnd.is_null() {
        return true;
    }
    // SAFETY: querying Win32 desktop and shell handles for comparison.
    unsafe { hwnd == GetDesktopWindow() || hwnd == GetShellWindow() }
}

fn read_window_title(hwnd: HWND) -> String {
    // SAFETY: reading window title length and UTF-16 buffer for a valid HWND.
    unsafe {
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return String::new();
        }
        let mut buf = vec![0u16; (len as usize) + 1];
        let copied = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        if copied <= 0 {
            return String::new();
        }
        String::from_utf16_lossy(&buf[..copied as usize])
            .trim()
            .to_owned()
    }
}

fn read_client_size(hwnd: HWND) -> Result<(u32, u32), String> {
    let mut rc: RECT = unsafe { std::mem::zeroed() };
    // SAFETY: querying client rectangle of an active HWND.
    if unsafe { GetClientRect(hwnd, &mut rc) } == 0 {
        return Err("GetClientRect failed for target window".into());
    }
    let w = rc.right.saturating_sub(rc.left);
    let h = rc.bottom.saturating_sub(rc.top);
    if w <= 0 || h <= 0 {
        return Err("target window has zero client area".into());
    }
    Ok((w as u32, h as u32))
}

unsafe extern "system" fn enum_windows_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let out = &mut *(lparam as *mut Vec<DesktopWindowInfo>);
    if is_forbidden_system_hwnd(hwnd) || IsWindowVisible(hwnd) == 0 || IsIconic(hwnd) != 0 {
        return 1;
    }
    let title = read_window_title(hwnd);
    if title.is_empty() {
        return 1;
    }
    let Ok((width, height)) = read_client_size(hwnd) else {
        return 1;
    };
    let mut pid: u32 = 0;
    let _ = GetWindowThreadProcessId(hwnd, &mut pid);
    out.push(DesktopWindowInfo {
        window_id: format_hwnd(hwnd),
        title,
        width,
        height,
        pid,
    });
    1
}

fn verify_live_single_window(window_id: &str) -> Result<HWND, String> {
    let hwnd = parse_hwnd(window_id)?;
    if is_forbidden_system_hwnd(hwnd) {
        return Err("desktop or shell window capture is strictly forbidden".into());
    }
    // SAFETY: validating HWND liveness and visibility.
    unsafe {
        if IsWindow(hwnd) == 0 {
            return Err(format!("target window '{window_id}' no longer exists"));
        }
        if IsWindowVisible(hwnd) == 0 || IsIconic(hwnd) != 0 {
            return Err(format!(
                "target window '{window_id}' is hidden or minimized"
            ));
        }
    }
    Ok(hwnd)
}

fn is_point_targeting_hwnd(hwnd: HWND, pt: POINT) -> bool {
    // SAFETY: checking top-level root ancestor of the window directly under screen point.
    unsafe {
        let hit = WindowFromPoint(pt);
        if hit.is_null() {
            return false;
        }
        hit == hwnd || GetAncestor(hit, GA_ROOT) == hwnd
    }
}

impl WindowBackend for NativeHostWindowBackend {
    fn enumerate_windows(&self) -> Result<Vec<DesktopWindowInfo>, String> {
        let mut list: Vec<DesktopWindowInfo> = Vec::new();
        // SAFETY: `list` outlives the synchronous `EnumWindows` callback invocation.
        let ok = unsafe { EnumWindows(Some(enum_windows_cb), &mut list as *mut _ as LPARAM) };
        if ok == 0 && list.is_empty() {
            return Err("EnumWindows failed on host desktop".into());
        }
        list.sort_by(|a, b| a.title.cmp(&b.title).then_with(|| a.window_id.cmp(&b.window_id)));
        Ok(list)
    }

    fn inspect_window(&self, window_id: &str) -> Result<DesktopWindowInfo, String> {
        let hwnd = verify_live_single_window(window_id)?;
        let (width, height) = read_client_size(hwnd)?;
        let title = read_window_title(hwnd);
        let mut pid: u32 = 0;
        // SAFETY: reading owner PID of verified live HWND.
        unsafe {
            let _ = GetWindowThreadProcessId(hwnd, &mut pid);
        }
        Ok(DesktopWindowInfo {
            window_id: format_hwnd(hwnd),
            title: if title.is_empty() {
                format!("Window {}", format_hwnd(hwnd))
            } else {
                title
            },
            width,
            height,
            pid,
        })
    }

    fn capture_single_window(
        &self,
        grant: &LocalWindowGrant,
        max_frame_bytes: usize,
    ) -> Result<CapturedWindowFrame, String> {
        let hwnd = verify_live_single_window(&grant.window_id)?;
        let (width, height) = read_client_size(hwnd)?;

        // SAFETY: strictly capturing ONLY the target HWND's client surface via PrintWindow.
        // Never calls GetDC(NULL) / BitBlt on the full desktop screen.
        let bgra = unsafe {
            let wnd_dc = GetDC(hwnd);
            if wnd_dc.is_null() {
                return Err("GetDC(hwnd) failed".into());
            }
            let mem_dc = CreateCompatibleDC(wnd_dc);
            if mem_dc.is_null() {
                ReleaseDC(hwnd, wnd_dc);
                return Err("CreateCompatibleDC failed".into());
            }
            let bmp = CreateCompatibleBitmap(wnd_dc, width as i32, height as i32);
            if bmp.is_null() {
                DeleteDC(mem_dc);
                ReleaseDC(hwnd, wnd_dc);
                return Err("CreateCompatibleBitmap failed".into());
            }
            let old_obj = SelectObject(mem_dc, bmp);

            let mut printed = PrintWindow(hwnd, mem_dc, PW_CLIENTONLY | PW_RENDERFULLCONTENT);
            if printed == 0 {
                printed = PrintWindow(hwnd, mem_dc, PW_CLIENTONLY);
            }

            let mut bmi: BITMAPINFO = std::mem::zeroed();
            bmi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
            bmi.bmiHeader.biWidth = width as i32;
            bmi.bmiHeader.biHeight = -(height as i32); // Top-down scanlines
            bmi.bmiHeader.biPlanes = 1;
            bmi.bmiHeader.biBitCount = 32;
            bmi.bmiHeader.biCompression = BI_RGB;

            let mut pixels = vec![0u8; (width as usize) * (height as usize) * 4];
            let lines = if printed != 0 {
                GetDIBits(
                    mem_dc,
                    bmp,
                    0,
                    height,
                    pixels.as_mut_ptr() as *mut c_void,
                    &mut bmi,
                    DIB_RGB_COLORS,
                )
            } else {
                0
            };

            SelectObject(mem_dc, old_obj);
            DeleteObject(bmp);
            DeleteDC(mem_dc);
            ReleaseDC(hwnd, wnd_dc);

            if printed == 0 || lines == 0 {
                return Err(
                    "PrintWindow failed to render granted window (window may be protected or closed)"
                        .into(),
                );
            }
            pixels
        };

        let mut rgb = Vec::with_capacity((width as usize) * (height as usize) * 3);
        for px in bgra.chunks_exact(4) {
            rgb.push(px[2]); // R
            rgb.push(px[1]); // G
            rgb.push(px[0]); // B
        }
        let img = RgbImage::new(width, height, rgb)?;
        let (enc_w, enc_h, png_bytes) =
            encode_png_within_budget(&img, DEFAULT_PREVIEW_MAX_EDGE, max_frame_bytes)?;

        Ok(CapturedWindowFrame {
            mime_type: "image/png".into(),
            width: enc_w,
            height: enc_h,
            bytes: png_bytes,
        })
    }

    fn deliver_clipboard(&self, grant: &LocalWindowGrant, text: &str) -> Result<(), String> {
        let hwnd = parse_hwnd(&grant.window_id)?;
        // SAFETY: verify target window still exists before touching clipboard; NEVER sends Ctrl+V.
        if is_forbidden_system_hwnd(hwnd) || unsafe { IsWindow(hwnd) } == 0 {
            return Err("granted window is no longer active".into());
        }

        let wide = to_wide_null(text);
        let byte_len = wide.len() * std::mem::size_of::<u16>();

        unsafe {
            if OpenClipboard(null_mut()) == 0 {
                return Err("OpenClipboard failed (clipboard busy)".into());
            }
            if EmptyClipboard() == 0 {
                CloseClipboard();
                return Err("EmptyClipboard failed".into());
            }
            let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
            if hmem.is_null() {
                CloseClipboard();
                return Err("GlobalAlloc failed for clipboard text".into());
            }
            let ptr = GlobalLock(hmem);
            if ptr.is_null() {
                GlobalFree(hmem);
                CloseClipboard();
                return Err("GlobalLock failed for clipboard text".into());
            }
            std::ptr::copy_nonoverlapping(wide.as_ptr() as *const u8, ptr as *mut u8, byte_len);
            GlobalUnlock(hmem);

            if SetClipboardData(CF_UNICODETEXT as u32, hmem).is_null() {
                GlobalFree(hmem);
                CloseClipboard();
                return Err("SetClipboardData(CF_UNICODETEXT) failed".into());
            }
            CloseClipboard();
        }
        Ok(())
    }

    fn deliver_window_click_relative(
        &self,
        grant: &LocalWindowGrant,
        rel_x: f64,
        rel_y: f64,
        button: WindowClickButton,
    ) -> Result<(), String> {
        let hwnd = verify_live_single_window(&grant.window_id)?;
        let (real_w, real_h) = read_client_size(hwnd)?;

        let max_x = real_w.saturating_sub(1);
        let max_y = real_h.saturating_sub(1);
        let local_x = ((rel_x * (max_x as f64)).round() as u32).min(max_x) as i32;
        let local_y = ((rel_y * (max_y as f64)).round() as u32).min(max_y) as i32;

        let mut screen_pt = POINT {
            x: local_x,
            y: local_y,
        };
        // SAFETY: mapping verified client coordinate to screen space.
        if unsafe { ClientToScreen(hwnd, &mut screen_pt) } == 0 {
            return Err("ClientToScreen failed".into());
        }

        // Strict occlusion / anti-misclick guard:
        // Verify the screen coordinate actually lands on the granted HWND (bring to front once if
        // occluded, then re-verify; refuse click if still covered by another window).
        if !is_point_targeting_hwnd(hwnd, screen_pt) {
            // SAFETY: attempting to foreground granted window before re-verifying hit target.
            unsafe {
                let _ = SetForegroundWindow(hwnd);
            }
            std::thread::sleep(Duration::from_millis(35));
            if !is_point_targeting_hwnd(hwnd, screen_pt) {
                return Err(
                    "target window is occluded at the requested point; click refused for safety"
                        .into(),
                );
            }
        }

        // SAFETY: reading virtual desktop bounds for multi-monitor DPI-accurate SendInput.
        let (vx, vy, vw, vh) = unsafe {
            (
                GetSystemMetrics(SM_XVIRTUALSCREEN),
                GetSystemMetrics(SM_YVIRTUALSCREEN),
                GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1),
                GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1),
            )
        };
        let norm_x = ((((screen_pt.x - vx) as f64) * 65535.0) / ((vw - 1).max(1) as f64))
            .round()
            .clamp(0.0, 65535.0) as i32;
        let norm_y = ((((screen_pt.y - vy) as f64) * 65535.0) / ((vh - 1).max(1) as f64))
            .round()
            .clamp(0.0, 65535.0) as i32;

        let (down_flag, up_flag) = match button {
            WindowClickButton::Left => (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP),
            WindowClickButton::Right => (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP),
            WindowClickButton::Middle => (MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP),
        };

        let make_mouse_input = |flags: u32| INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: norm_x,
                    dy: norm_y,
                    mouseData: 0,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };

        let inputs = [
            make_mouse_input(MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK),
            make_mouse_input(down_flag | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK),
            make_mouse_input(up_flag | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK),
        ];

        // SAFETY: sending 3 bounded mouse events to the verified foreground target HWND.
        let sent = unsafe {
            SendInput(
                inputs.len() as u32,
                inputs.as_ptr(),
                std::mem::size_of::<INPUT>() as i32,
            )
        };
        if sent != inputs.len() as u32 {
            return Err("SendInput did not deliver all mouse click events".into());
        }
        Ok(())
    }
}
