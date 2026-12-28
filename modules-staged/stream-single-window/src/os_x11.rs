#![allow(unsafe_code)]

//! Native Linux X11 single-window capture, clipboard, and occlusion-verified click backend
//! (`docs/04 §4.3`, `docs/05 §2`), loaded dynamically via `dlopen("libX11.so.6")` + `libXtst.so.6`
//! so headless Linux servers require zero compile-time or runtime X11 packages.
//!
//! Security guarantees:
//! - Wayland-only sessions (no `DISPLAY`) fail closed cleanly without full-screen fallback.
//! - Rejects `XDefaultRootWindow` and desktop/dock windows unconditionally.
//! - Uses a dedicated event-driven X11 `CLIPBOARD` selection owner thread (zero auto `Ctrl+V`;
//!   clears selection ownership and memory buffer immediately upon grant revocation).
//! - Click maps `[0.0, 1.0]` against live `XGetWindowAttributes`, checks top-level occlusion via
//!   `XTranslateCoordinates` + `XQueryTree`, and delivers via `XTest` only when target matches.

use crate::png_encode::{encode_png_within_budget, RgbImage, DEFAULT_PREVIEW_MAX_EDGE};
use crate::{CapturedWindowFrame, LocalWindowGrant, WindowBackend};
use mlca_protocol::{DesktopWindowInfo, WindowClickButton};
use std::ffi::{c_char, c_int, c_long, c_uchar, c_uint, c_ulong, c_void, CStr, CString};
use std::io::{self, Write};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

type Display = c_void;
type Window = c_ulong;
type Atom = c_ulong;
type Time = c_ulong;
type Bool = c_int;
type Status = c_int;

const ALL_PLANES: c_ulong = !0;
const Z_PIXMAP: c_int = 2;
const IS_VIEWABLE: c_int = 2;
const ANY_PROPERTY_TYPE: Atom = 0;
const PROP_MODE_REPLACE: c_int = 0;
const CURRENT_TIME: Time = 0;
const SELECTION_CLEAR: c_int = 29;
const SELECTION_REQUEST: c_int = 30;
const SELECTION_NOTIFY: c_int = 31;
const XA_ATOM: Atom = 4;
const XA_CARDINAL: Atom = 6;
const XA_STRING: Atom = 31;
const XA_WINDOW: Atom = 33;

#[repr(C)]
struct XWindowAttributes {
    x: c_int,
    y: c_int,
    width: c_int,
    height: c_int,
    border_width: c_int,
    depth: c_int,
    visual: *mut c_void,
    root: Window,
    class: c_int,
    bit_gravity: c_int,
    win_gravity: c_int,
    backing_store: c_int,
    backing_planes: c_ulong,
    backing_pixel: c_ulong,
    save_under: Bool,
    colormap: c_ulong,
    map_installed: Bool,
    map_state: c_int,
    all_event_masks: c_long,
    your_event_mask: c_long,
    do_not_propagate_mask: c_long,
    override_redirect: Bool,
    screen: *mut c_void,
}

#[repr(C)]
struct XImage {
    width: c_int,
    height: c_int,
    xoffset: c_int,
    format: c_int,
    data: *mut c_char,
    byte_order: c_int,
    bitmap_unit: c_int,
    bitmap_bit_order: c_int,
    bitmap_pad: c_int,
    depth: c_int,
    bytes_per_line: c_int,
    bits_per_pixel: c_int,
    red_mask: c_ulong,
    green_mask: c_ulong,
    blue_mask: c_ulong,
    obdata: *mut c_void,
    create_image: *const c_void,
    destroy_image: Option<unsafe extern "C" fn(*mut XImage) -> c_int>,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct XSelectionRequestEvent {
    r#type: c_int,
    serial: c_ulong,
    send_event: Bool,
    display: *mut Display,
    owner: Window,
    requestor: Window,
    selection: Atom,
    target: Atom,
    property: Atom,
    time: Time,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct XSelectionEvent {
    r#type: c_int,
    serial: c_ulong,
    send_event: Bool,
    display: *mut Display,
    requestor: Window,
    selection: Atom,
    target: Atom,
    property: Atom,
    time: Time,
}

#[repr(C)]
#[derive(Clone, Copy)]
union XEvent {
    r#type: c_int,
    xselectionrequest: XSelectionRequestEvent,
    xselection: XSelectionEvent,
    pad: [c_long; 24],
}

type XErrorHandlerFn = unsafe extern "C" fn(*mut Display, *mut c_void) -> c_int;

struct X11Api {
    _x11_handle: *mut c_void,
    _xtst_handle: *mut c_void,
    x_open_display: unsafe extern "C" fn(*const c_char) -> *mut Display,
    x_close_display: unsafe extern "C" fn(*mut Display) -> c_int,
    x_default_screen: unsafe extern "C" fn(*mut Display) -> c_int,
    x_default_root_window: unsafe extern "C" fn(*mut Display) -> Window,
    x_intern_atom: unsafe extern "C" fn(*mut Display, *const c_char, Bool) -> Atom,
    x_get_window_property: unsafe extern "C" fn(
        *mut Display,
        Window,
        Atom,
        c_long,
        c_long,
        Bool,
        Atom,
        *mut Atom,
        *mut c_int,
        *mut c_ulong,
        *mut c_ulong,
        *mut *mut c_uchar,
    ) -> c_int,
    x_change_property: unsafe extern "C" fn(
        *mut Display,
        Window,
        Atom,
        Atom,
        c_int,
        c_int,
        *const c_uchar,
        c_int,
    ) -> c_int,
    x_free: unsafe extern "C" fn(*mut c_void) -> c_int,
    x_get_window_attributes: unsafe extern "C" fn(*mut Display, Window, *mut XWindowAttributes) -> Status,
    x_get_image: unsafe extern "C" fn(
        *mut Display,
        Window,
        c_int,
        c_int,
        c_uint,
        c_uint,
        c_ulong,
        c_int,
    ) -> *mut XImage,
    x_destroy_image: Option<unsafe extern "C" fn(*mut XImage) -> c_int>,
    x_translate_coordinates: unsafe extern "C" fn(
        *mut Display,
        Window,
        Window,
        c_int,
        c_int,
        *mut c_int,
        *mut c_int,
        *mut Window,
    ) -> Bool,
    x_query_tree: unsafe extern "C" fn(
        *mut Display,
        Window,
        *mut Window,
        *mut Window,
        *mut *mut Window,
        *mut c_uint,
    ) -> Status,
    x_raise_window: unsafe extern "C" fn(*mut Display, Window) -> c_int,
    x_sync: unsafe extern "C" fn(*mut Display, Bool) -> c_int,
    x_flush: unsafe extern "C" fn(*mut Display) -> c_int,
    x_set_error_handler: unsafe extern "C" fn(Option<XErrorHandlerFn>) -> Option<XErrorHandlerFn>,
    x_create_simple_window: unsafe extern "C" fn(
        *mut Display,
        Window,
        c_int,
        c_int,
        c_uint,
        c_uint,
        c_uint,
        c_ulong,
        c_ulong,
    ) -> Window,
    x_destroy_window: unsafe extern "C" fn(*mut Display, Window) -> c_int,
    x_set_selection_owner: unsafe extern "C" fn(*mut Display, Atom, Window, Time) -> c_int,
    x_get_selection_owner: unsafe extern "C" fn(*mut Display, Atom) -> Window,
    x_pending: unsafe extern "C" fn(*mut Display) -> c_int,
    x_next_event: unsafe extern "C" fn(*mut Display, *mut XEvent) -> c_int,
    x_send_event: unsafe extern "C" fn(*mut Display, Window, Bool, c_long, *mut XEvent) -> Status,
    xtest_fake_motion: Option<unsafe extern "C" fn(*mut Display, c_int, c_int, c_int, c_ulong) -> c_int>,
    xtest_fake_button: Option<unsafe extern "C" fn(*mut Display, c_uint, Bool, c_ulong) -> c_int>,
}

// SAFETY: `X11Api` holds immutable resolved function pointers from dynamically loaded shared objects.
unsafe impl Send for X11Api {}
unsafe impl Sync for X11Api {}

static X11_API: OnceLock<Result<X11Api, String>> = OnceLock::new();
static X11_OP_LOCK: Mutex<()> = Mutex::new(());
static X11_LAST_ERROR: AtomicBool = AtomicBool::new(false);

unsafe extern "C" fn mlca_x_error_handler(_dpy: *mut Display, _err: *mut c_void) -> c_int {
    X11_LAST_ERROR.store(true, Ordering::SeqCst);
    0
}

unsafe fn load_sym<T>(handle: *mut c_void, name: &[u8]) -> Result<T, String> {
    let ptr = libc::dlsym(handle, name.as_ptr() as *const c_char);
    if ptr.is_null() {
        let label = CStr::from_bytes_with_nul(name)
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "unknown".into());
        return Err(format!("missing symbol '{label}' in X11 shared library"));
    }
    Ok(std::mem::transmute_copy(&ptr))
}

fn get_x11_api() -> Result<&'static X11Api, String> {
    if std::env::var_os("DISPLAY").is_none() {
        if std::env::var_os("WAYLAND_DISPLAY").is_some() {
            return Err(
                "Wayland-only desktop session detected without X11/XWayland DISPLAY; single-window capture fails closed (never falls back to full-screen)".into(),
            );
        }
        return Err("no X11 DISPLAY environment variable set on this host".into());
    }

    let res = X11_API.get_or_init(|| unsafe {
        let lib_name = b"libX11.so.6\0";
        let x11 = libc::dlopen(
            lib_name.as_ptr() as *const c_char,
            libc::RTLD_LAZY | libc::RTLD_LOCAL,
        );
        if x11.is_null() {
            return Err("libX11.so.6 is not installed on this Linux host".into());
        }

        let xtst_name = b"libXtst.so.6\0";
        let xtst = libc::dlopen(
            xtst_name.as_ptr() as *const c_char,
            libc::RTLD_LAZY | libc::RTLD_LOCAL,
        );
        let xtest_fake_motion = if !xtst.is_null() {
            load_sym(xtst, b"XTestFakeMotionEvent\0").ok()
        } else {
            None
        };
        let xtest_fake_button = if !xtst.is_null() {
            load_sym(xtst, b"XTestFakeButtonEvent\0").ok()
        } else {
            None
        };

        Ok(X11Api {
            _x11_handle: x11,
            _xtst_handle: xtst,
            x_open_display: load_sym(x11, b"XOpenDisplay\0")?,
            x_close_display: load_sym(x11, b"XCloseDisplay\0")?,
            x_default_screen: load_sym(x11, b"XDefaultScreen\0")?,
            x_default_root_window: load_sym(x11, b"XDefaultRootWindow\0")?,
            x_intern_atom: load_sym(x11, b"XInternAtom\0")?,
            x_get_window_property: load_sym(x11, b"XGetWindowProperty\0")?,
            x_change_property: load_sym(x11, b"XChangeProperty\0")?,
            x_free: load_sym(x11, b"XFree\0")?,
            x_get_window_attributes: load_sym(x11, b"XGetWindowAttributes\0")?,
            x_get_image: load_sym(x11, b"XGetImage\0")?,
            x_destroy_image: load_sym(x11, b"XDestroyImage\0").ok(),
            x_translate_coordinates: load_sym(x11, b"XTranslateCoordinates\0")?,
            x_query_tree: load_sym(x11, b"XQueryTree\0")?,
            x_raise_window: load_sym(x11, b"XRaiseWindow\0")?,
            x_sync: load_sym(x11, b"XSync\0")?,
            x_flush: load_sym(x11, b"XFlush\0")?,
            x_set_error_handler: load_sym(x11, b"XSetErrorHandler\0")?,
            x_create_simple_window: load_sym(x11, b"XCreateSimpleWindow\0")?,
            x_destroy_window: load_sym(x11, b"XDestroyWindow\0")?,
            x_set_selection_owner: load_sym(x11, b"XSetSelectionOwner\0")?,
            x_get_selection_owner: load_sym(x11, b"XGetSelectionOwner\0")?,
            x_pending: load_sym(x11, b"XPending\0")?,
            x_next_event: load_sym(x11, b"XNextEvent\0")?,
            x_send_event: load_sym(x11, b"XSendEvent\0")?,
            xtest_fake_motion,
            xtest_fake_button,
        })
    });
    res.as_ref().map_err(Clone::clone)
}

struct DisplayGuard {
    api: &'static X11Api,
    dpy: *mut Display,
}

impl DisplayGuard {
    fn open(api: &'static X11Api) -> Result<Self, String> {
        unsafe {
            (api.x_set_error_handler)(Some(mlca_x_error_handler));
            X11_LAST_ERROR.store(false, Ordering::SeqCst);
            let dpy = (api.x_open_display)(null());
            if dpy.is_null() {
                return Err("failed to open X11 display (check DISPLAY/XAUTHORITY)".into());
            }
            Ok(Self { api, dpy })
        }
    }

    fn root(&self) -> Window {
        unsafe { (self.api.x_default_root_window)(self.dpy) }
    }

    fn atom(&self, name: &str) -> Atom {
        let cs = CString::new(name).unwrap_or_default();
        unsafe { (self.api.x_intern_atom)(self.dpy, cs.as_ptr(), 0) }
    }
}

impl Drop for DisplayGuard {
    fn drop(&mut self) {
        if !self.dpy.is_null() {
            unsafe {
                (self.api.x_close_display)(self.dpy);
            }
        }
    }
}

fn format_x11_window(win: Window) -> String {
    format!("x11-0x{win:x}")
}

fn parse_x11_window(raw: &str) -> Result<Window, String> {
    let stripped = raw
        .strip_prefix("x11-0x")
        .or_else(|| raw.strip_prefix("x11-0X"))
        .or_else(|| raw.strip_prefix("0x"))
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    let val = u64::from_str_radix(stripped, 16)
        .map_err(|_| format!("invalid X11 window ID '{raw}' (expected 'x11-0x<hex>')"))?;
    if val == 0 {
        return Err("X11 window ID 0 is forbidden".into());
    }
    Ok(val as Window)
}

fn read_property_bytes(
    dg: &DisplayGuard,
    win: Window,
    prop: Atom,
    req_type: Atom,
    long_len: c_long,
) -> Option<(Atom, c_int, Vec<u8>)> {
    let mut actual_type: Atom = 0;
    let mut actual_format: c_int = 0;
    let mut nitems: c_ulong = 0;
    let mut bytes_after: c_ulong = 0;
    let mut data: *mut c_uchar = null_mut();
    unsafe {
        let rc = (dg.api.x_get_window_property)(
            dg.dpy,
            win,
            prop,
            0,
            long_len,
            0,
            req_type,
            &mut actual_type,
            &mut actual_format,
            &mut nitems,
            &mut bytes_after,
            &mut data,
        );
        if rc != 0 || data.is_null() || actual_type == 0 || nitems == 0 {
            if !data.is_null() {
                (dg.api.x_free)(data as *mut c_void);
            }
            return None;
        }
        let unit_bytes = match actual_format {
            8 => 1usize,
            16 => 2usize,
            // Xlib returns format 32 arrays as `c_long` elements on 64-bit platforms!
            32 => std::mem::size_of::<c_long>(),
            _ => 0usize,
        };
        let total = (nitems as usize).saturating_mul(unit_bytes);
        let slice = std::slice::from_raw_parts(data, total).to_vec();
        (dg.api.x_free)(data as *mut c_void);
        Some((actual_type, actual_format, slice))
    }
}

fn read_ulong_list_prop(dg: &DisplayGuard, win: Window, prop: Atom, req_type: Atom) -> Vec<c_ulong> {
    let Some((_, 32, bytes)) = read_property_bytes(dg, win, prop, req_type, 4096) else {
        return Vec::new();
    };
    let stride = std::mem::size_of::<c_long>();
    bytes
        .chunks_exact(stride)
        .map(|chunk| {
            let mut val: c_ulong = 0;
            unsafe {
                std::ptr::copy_nonoverlapping(
                    chunk.as_ptr(),
                    (&mut val as *mut c_ulong) as *mut u8,
                    stride,
                );
            }
            val
        })
        .collect()
}

fn read_window_title(dg: &DisplayGuard, win: Window) -> String {
    let net_wm_name = dg.atom("_NET_WM_NAME");
    let utf8_string = dg.atom("UTF8_STRING");
    if let Some((_, 8, bytes)) = read_property_bytes(dg, win, net_wm_name, utf8_string, 256) {
        let s = String::from_utf8_lossy(&bytes)
            .trim_end_matches('\0')
            .trim()
            .to_owned();
        if !s.is_empty() {
            return s;
        }
    }
    let wm_name = dg.atom("WM_NAME");
    if let Some((_, 8, bytes)) = read_property_bytes(dg, win, wm_name, ANY_PROPERTY_TYPE, 256) {
        return String::from_utf8_lossy(&bytes)
            .trim_end_matches('\0')
            .trim()
            .to_owned();
    }
    String::new()
}

fn is_desktop_or_dock_window(dg: &DisplayGuard, win: Window) -> bool {
    let wm_type = dg.atom("_NET_WM_WINDOW_TYPE");
    let desktop = dg.atom("_NET_WM_WINDOW_TYPE_DESKTOP");
    let dock = dg.atom("_NET_WM_WINDOW_TYPE_DOCK");
    let atoms = read_ulong_list_prop(dg, win, wm_type, XA_ATOM);
    atoms.iter().any(|&a| a == desktop || a == dock)
}

fn read_window_pid(dg: &DisplayGuard, win: Window) -> u32 {
    let net_wm_pid = dg.atom("_NET_WM_PID");
    read_ulong_list_prop(dg, win, net_wm_pid, XA_CARDINAL)
        .first()
        .copied()
        .unwrap_or(0) as u32
}

fn get_live_window_attrs(dg: &DisplayGuard, win: Window) -> Result<XWindowAttributes, String> {
    if win == dg.root() {
        return Err("X11 root desktop window capture is strictly forbidden".into());
    }
    if is_desktop_or_dock_window(dg, win) {
        return Err("desktop or dock window capture is strictly forbidden".into());
    }
    let mut attrs: XWindowAttributes = unsafe { std::mem::zeroed() };
    X11_LAST_ERROR.store(false, Ordering::SeqCst);
    let ok = unsafe { (dg.api.x_get_window_attributes)(dg.dpy, win, &mut attrs) };
    unsafe {
        (dg.api.x_sync)(dg.dpy, 0);
    }
    if ok == 0 || X11_LAST_ERROR.load(Ordering::SeqCst) {
        return Err(format!("X11 window 0x{win:x} no longer exists"));
    }
    if attrs.map_state != IS_VIEWABLE || attrs.width <= 0 || attrs.height <= 0 {
        return Err(format!(
            "X11 window 0x{win:x} is not viewable or has zero size"
        ));
    }
    Ok(attrs)
}

fn is_ancestor_or_equal(dg: &DisplayGuard, mut candidate: Window, target: Window) -> bool {
    let root = dg.root();
    for _ in 0..64 {
        if candidate == target {
            return true;
        }
        if candidate == 0 || candidate == root {
            return false;
        }
        let mut q_root: Window = 0;
        let mut parent: Window = 0;
        let mut children: *mut Window = null_mut();
        let mut nchildren: c_uint = 0;
        let ok = unsafe {
            (dg.api.x_query_tree)(
                dg.dpy,
                candidate,
                &mut q_root,
                &mut parent,
                &mut children,
                &mut nchildren,
            )
        };
        if !children.is_null() {
            unsafe {
                (dg.api.x_free)(children as *mut c_void);
            }
        }
        if ok == 0 || parent == 0 || parent == candidate {
            return false;
        }
        candidate = parent;
    }
    false
}

fn mask_shift_and_bits(mask: c_ulong) -> (u32, u32) {
    if mask == 0 {
        return (0, 8);
    }
    let shift = mask.trailing_zeros();
    let shifted = mask >> shift;
    let bits = shifted.count_ones().max(1);
    (shift, bits)
}

fn scale_channel(val: c_ulong, shift: u32, bits: u32) -> u8 {
    let raw = (val >> shift) & ((1u64 << bits) - 1) as c_ulong;
    if bits == 8 {
        raw as u8
    } else {
        let max_v = ((1u64 << bits) - 1).max(1);
        ((raw as u64 * 255) / max_v) as u8
    }
}

struct ClipboardThreadState {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Drop for ClipboardThreadState {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Native Linux X11 backend (`libX11.so.6` + `libXtst.so.6` via `dlopen`).
#[derive(Default)]
pub struct NativeHostWindowBackend {
    clipboard_owner: Mutex<Option<ClipboardThreadState>>,
}

pub fn describe_native_backend() -> (bool, String) {
    match get_x11_api() {
        Ok(api) => {
            let xtst_status = if api.xtest_fake_button.is_some() && api.xtest_fake_motion.is_some()
            {
                "X11 + XTest ready"
            } else {
                "X11 ready (libXtst.so.6 missing; click injection unavailable)"
            };
            (true, format!("Linux X11 single-window backend ({xtst_status})"))
        }
        Err(reason) => (false, reason),
    }
}

/// Interactive host-local TTY confirmation for Linux (`docs/04 §4.3`).
pub fn confirm_local_physical_consent(summary: &str) -> Result<bool, String> {
    println!();
    println!("=== MLCA Host-Local Single-Window Consent Confirmation ===");
    println!("{summary}");
    print!("Type 'yes' to confirm this local single-window grant: ");
    io::stdout().flush().map_err(|e| e.to_string())?;
    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("failed to read TTY consent input: {e}"))?;
    Ok(line.trim().eq_ignore_ascii_case("yes"))
}

impl NativeHostWindowBackend {
    fn clear_clipboard_owner(&self) {
        let mut guard = self.clipboard_owner.lock().unwrap();
        *guard = None;
    }
}

impl WindowBackend for NativeHostWindowBackend {
    fn enumerate_windows(&self) -> Result<Vec<DesktopWindowInfo>, String> {
        let api = get_x11_api()?;
        let _lock = X11_OP_LOCK.lock().unwrap();
        let dg = DisplayGuard::open(api)?;
        let root = dg.root();

        let client_list_atom = dg.atom("_NET_CLIENT_LIST");
        let wins = read_ulong_list_prop(&dg, root, client_list_atom, XA_WINDOW);
        let mut out = Vec::new();
        for win in wins {
            if win == 0 || win == root || is_desktop_or_dock_window(&dg, win) {
                continue;
            }
            let Ok(attrs) = get_live_window_attrs(&dg, win) else {
                continue;
            };
            let title = read_window_title(&dg, win);
            if title.is_empty() {
                continue;
            }
            let pid = read_window_pid(&dg, win);
            out.push(DesktopWindowInfo {
                window_id: format_x11_window(win),
                title,
                width: attrs.width as u32,
                height: attrs.height as u32,
                pid,
            });
        }
        out.sort_by(|a, b| a.title.cmp(&b.title).then_with(|| a.window_id.cmp(&b.window_id)));
        Ok(out)
    }

    fn inspect_window(&self, window_id: &str) -> Result<DesktopWindowInfo, String> {
        let api = get_x11_api()?;
        let win = parse_x11_window(window_id)?;
        let _lock = X11_OP_LOCK.lock().unwrap();
        let dg = DisplayGuard::open(api)?;
        let attrs = get_live_window_attrs(&dg, win)?;
        let title = read_window_title(&dg, win);
        let pid = read_window_pid(&dg, win);
        Ok(DesktopWindowInfo {
            window_id: format_x11_window(win),
            title: if title.is_empty() {
                format!("Window {}", format_x11_window(win))
            } else {
                title
            },
            width: attrs.width as u32,
            height: attrs.height as u32,
            pid,
        })
    }

    fn capture_single_window(
        &self,
        grant: &LocalWindowGrant,
        max_frame_bytes: usize,
    ) -> Result<CapturedWindowFrame, String> {
        let api = get_x11_api()?;
        let win = parse_x11_window(&grant.window_id)?;
        let _lock = X11_OP_LOCK.lock().unwrap();
        let dg = DisplayGuard::open(api)?;
        let attrs = get_live_window_attrs(&dg, win)?;
        let width = attrs.width as u32;
        let height = attrs.height as u32;

        X11_LAST_ERROR.store(false, Ordering::SeqCst);
        let ximg = unsafe {
            (api.x_get_image)(
                dg.dpy,
                win,
                0,
                0,
                width,
                height,
                ALL_PLANES,
                Z_PIXMAP,
            )
        };
        if ximg.is_null() || X11_LAST_ERROR.load(Ordering::SeqCst) {
            if !ximg.is_null() {
                destroy_ximage(api, ximg);
            }
            return Err("XGetImage failed for granted window (window may be unmapped or off-screen)".into());
        }

        let rgb = unsafe {
            let im = &*ximg;
            let bpp = (im.bits_per_pixel / 8).max(1) as usize;
            let stride = im.bytes_per_line.max(0) as usize;
            let (r_sh, r_bits) = mask_shift_and_bits(im.red_mask);
            let (g_sh, g_bits) = mask_shift_and_bits(im.green_mask);
            let (b_sh, b_bits) = mask_shift_and_bits(im.blue_mask);
            let is_msb = im.byte_order != 0;

            let mut out = Vec::with_capacity((width as usize) * (height as usize) * 3);
            let base = im.data as *const u8;
            for y in 0..(height as usize) {
                let row_ptr = base.add(y * stride);
                for x in 0..(width as usize) {
                    let px_ptr = row_ptr.add(x * bpp);
                    let mut pixel: c_ulong = 0;
                    if is_msb {
                        for i in 0..bpp.min(8) {
                            pixel = (pixel << 8) | (*px_ptr.add(i) as c_ulong);
                        }
                    } else {
                        for i in 0..bpp.min(8) {
                            pixel |= (*px_ptr.add(i) as c_ulong) << (8 * i);
                        }
                    }
                    out.push(scale_channel(pixel, r_sh, r_bits));
                    out.push(scale_channel(pixel, g_sh, g_bits));
                    out.push(scale_channel(pixel, b_sh, b_bits));
                }
            }
            out
        };
        destroy_ximage(api, ximg);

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
        let api = get_x11_api()?;
        let win = parse_x11_window(&grant.window_id)?;
        {
            let _lock = X11_OP_LOCK.lock().unwrap();
            let dg = DisplayGuard::open(api)?;
            let _ = get_live_window_attrs(&dg, win)?;
        }

        // Replace previous X11 clipboard owner cleanly and launch an event-driven selection owner
        // thread serving UTF8_STRING/STRING until superseded or revoked. Never synthesizes Ctrl+V.
        self.clear_clipboard_owner();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let payload = text.as_bytes().to_vec();
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);

        let handle = std::thread::spawn(move || {
            let dg = match DisplayGuard::open(api) {
                Ok(d) => d,
                Err(e) => {
                    let _ = ready_tx.send(Err(e));
                    return;
                }
            };
            let root = dg.root();
            let owner_win =
                unsafe { (api.x_create_simple_window)(dg.dpy, root, -10, -10, 1, 1, 0, 0, 0) };
            let clipboard = dg.atom("CLIPBOARD");
            let targets = dg.atom("TARGETS");
            let utf8 = dg.atom("UTF8_STRING");

            unsafe {
                (api.x_set_selection_owner)(dg.dpy, clipboard, owner_win, CURRENT_TIME);
                (api.x_flush)(dg.dpy);
                if (api.x_get_selection_owner)(dg.dpy, clipboard) != owner_win {
                    (api.x_destroy_window)(dg.dpy, owner_win);
                    let _ = ready_tx.send(Err("failed to acquire X11 CLIPBOARD selection".into()));
                    return;
                }
            }
            let _ = ready_tx.send(Ok(()));

            let mut ev: XEvent = unsafe { std::mem::zeroed() };
            while !stop_bg.load(Ordering::SeqCst) {
                let pending = unsafe { (api.x_pending)(dg.dpy) };
                if pending <= 0 {
                    std::thread::sleep(Duration::from_millis(20));
                    continue;
                }
                unsafe {
                    (api.x_next_event)(dg.dpy, &mut ev);
                    match ev.r#type {
                        SELECTION_CLEAR => break,
                        SELECTION_REQUEST => {
                            let req = ev.xselectionrequest;
                            let mut reply: XEvent = std::mem::zeroed();
                            reply.xselection = XSelectionEvent {
                                r#type: SELECTION_NOTIFY,
                                serial: 0,
                                send_event: 1,
                                display: req.display,
                                requestor: req.requestor,
                                selection: req.selection,
                                target: req.target,
                                property: req.property,
                                time: req.time,
                            };
                            let target_prop = if req.property == 0 {
                                req.target
                            } else {
                                req.property
                            };
                            if req.target == targets {
                                let supported: [Atom; 3] = [targets, utf8, XA_STRING];
                                (api.x_change_property)(
                                    dg.dpy,
                                    req.requestor,
                                    target_prop,
                                    XA_ATOM,
                                    32,
                                    PROP_MODE_REPLACE,
                                    supported.as_ptr() as *const c_uchar,
                                    supported.len() as c_int,
                                );
                            } else if req.target == utf8 || req.target == XA_STRING {
                                (api.x_change_property)(
                                    dg.dpy,
                                    req.requestor,
                                    target_prop,
                                    req.target,
                                    8,
                                    PROP_MODE_REPLACE,
                                    payload.as_ptr(),
                                    payload.len() as c_int,
                                );
                            } else {
                                reply.xselection.property = 0;
                            }
                            (api.x_send_event)(dg.dpy, req.requestor, 0, 0, &mut reply);
                            (api.x_flush)(dg.dpy);
                        }
                        _ => {}
                    }
                }
            }

            unsafe {
                (api.x_set_selection_owner)(dg.dpy, clipboard, 0, CURRENT_TIME);
                (api.x_destroy_window)(dg.dpy, owner_win);
                (api.x_flush)(dg.dpy);
            }
        });

        match ready_rx.recv_timeout(Duration::from_secs(2)) {
            Ok(Ok(())) => {
                *self.clipboard_owner.lock().unwrap() = Some(ClipboardThreadState {
                    stop,
                    handle: Some(handle),
                });
                Ok(())
            }
            Ok(Err(e)) => {
                let _ = handle.join();
                Err(e)
            }
            Err(_) => {
                stop.store(true, Ordering::SeqCst);
                let _ = handle.join();
                Err("timed out acquiring X11 CLIPBOARD selection".into())
            }
        }
    }

    fn deliver_window_click_relative(
        &self,
        grant: &LocalWindowGrant,
        rel_x: f64,
        rel_y: f64,
        button: WindowClickButton,
    ) -> Result<(), String> {
        let api = get_x11_api()?;
        let (Some(fake_motion), Some(fake_button)) = (api.xtest_fake_motion, api.xtest_fake_button)
        else {
            return Err("libXtst.so.6 (XTest extension) unavailable for verified window click".into());
        };
        let win = parse_x11_window(&grant.window_id)?;
        let _lock = X11_OP_LOCK.lock().unwrap();
        let dg = DisplayGuard::open(api)?;
        let attrs = get_live_window_attrs(&dg, win)?;

        let max_x = (attrs.width as u32).saturating_sub(1);
        let max_y = (attrs.height as u32).saturating_sub(1);
        let local_x = ((rel_x * (max_x as f64)).round() as u32).min(max_x) as c_int;
        let local_y = ((rel_y * (max_y as f64)).round() as u32).min(max_y) as c_int;

        let root = dg.root();
        let mut root_x: c_int = 0;
        let mut root_y: c_int = 0;
        let mut child: Window = 0;
        let ok = unsafe {
            (api.x_translate_coordinates)(
                dg.dpy,
                win,
                root,
                local_x,
                local_y,
                &mut root_x,
                &mut root_y,
                &mut child,
            )
        };
        if ok == 0 {
            return Err("XTranslateCoordinates failed for target window".into());
        }

        // Strict occlusion / hit-target check: translate from root at (root_x, root_y) and check
        // whether the top child at that point is our granted window or its ancestor/descendant.
        let check_hit = |dg: &DisplayGuard| -> bool {
            let mut dx: c_int = 0;
            let mut dy: c_int = 0;
            let mut top_child: Window = 0;
            let ok = unsafe {
                (dg.api.x_translate_coordinates)(
                    dg.dpy,
                    root,
                    root,
                    root_x,
                    root_y,
                    &mut dx,
                    &mut dy,
                    &mut top_child,
                )
            };
            ok != 0
                && top_child != 0
                && (top_child == win
                    || is_ancestor_or_equal(dg, win, top_child)
                    || is_ancestor_or_equal(dg, top_child, win))
        };

        if !check_hit(&dg) {
            unsafe {
                (api.x_raise_window)(dg.dpy, win);
                (api.x_sync)(dg.dpy, 0);
            }
            std::thread::sleep(Duration::from_millis(35));
            if !check_hit(&dg) {
                return Err(
                    "target X11 window is occluded at the requested point; click refused for safety"
                        .into(),
                );
            }
        }

        let x_button: c_uint = match button {
            WindowClickButton::Left => 1,
            WindowClickButton::Middle => 2,
            WindowClickButton::Right => 3,
        };
        unsafe {
            let screen = (api.x_default_screen)(dg.dpy);
            fake_motion(dg.dpy, screen, root_x, root_y, CURRENT_TIME);
            fake_button(dg.dpy, x_button, 1, CURRENT_TIME);
            fake_button(dg.dpy, x_button, 0, CURRENT_TIME);
            (api.x_flush)(dg.dpy);
        }
        Ok(())
    }

    fn on_grant_revoked(&self, _workspace_id: &str) {
        self.clear_clipboard_owner();
    }
}

fn destroy_ximage(api: &X11Api, ximg: *mut XImage) {
    unsafe {
        if let Some(f) = api.x_destroy_image {
            let _ = f(ximg);
        } else if let Some(f) = (*ximg).destroy_image {
            let _ = f(ximg);
        }
    }
}
