#![deny(warnings)]
#![deny(unsafe_code)]

//! Stage 3 Gate-2B Built-In Module: Single-Window Preview & Staged Local Authorization (`docs/04 §4.3`).
//!
//! Security & Physical-Consent Guarantees:
//! 1. **Zero Silent Remote Start**: Remote WebSocket clients have ZERO API to select a desktop
//!    window or create a capture grant. Grants can ONLY be issued/updated/revoked via host-local
//!    Admin IPC (`mlca window list / grant / status / revoke`).
//! 2. **Single-Window Only (No Full-Screen Capture)**: Pseudo-IDs representing the root desktop,
//!    monitors, or full screen (`"0"`, `"root"`, `"desktop"`, `"fullscreen"`, `"screen"`, `"all"`)
//!    are unconditionally rejected, and native Win32/X11 backends reject desktop/root handles.
//! 3. **Three Independent Host-Local Switches (`docs/04 §4.3`)**:
//!    - Step 1 (Default): Read-only single-window PNG preview (`0x20 PLUGIN_READONLY` frame), 0 input.
//!    - Step 2 (`allow_clipboard = true` locally + device `write` perm): Bounded host clipboard text
//!      ONLY (never auto-sends `Ctrl+V`).
//!    - Step 3 (`allow_click = true` locally + device `write` perm): Strictly normalized `[0.0, 1.0]`
//!      window-relative coordinates mapped against live real client dimensions with occlusion verification.

pub mod png_encode;

#[cfg(target_os = "macos")]
mod os_macos;
#[cfg(windows)]
mod os_win32;
#[cfg(all(unix, not(target_os = "macos")))]
mod os_x11;

use crate::png_encode::{encode_png_within_budget, RgbImage, DEFAULT_PREVIEW_MAX_EDGE};
use mlca_protocol::{
    DesktopWindowInfo, PluginReadonlyFlags, WindowCaptureResult, WindowClickButton,
    WindowGrantSummary, WireFrame, DEFAULT_WINDOW_MAX_FRAME_BYTES,
    MAX_PLUGIN_READONLY_PAYLOAD_BYTES,
};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use thiserror::Error;

pub const MAX_CLIPBOARD_TEXT_BYTES: usize = 64 * 1024;

const FORBIDDEN_FULLSCREEN_WINDOW_IDS: &[&str] = &[
    "0",
    "0x0",
    "0x00000000",
    "hwnd-0x0",
    "x11-0x0",
    "root",
    "desktop",
    "fullscreen",
    "full-screen",
    "full_screen",
    "screen",
    "monitor",
    "display",
    "all",
    "*",
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WindowStreamError {
    #[error("invalid single-window identifier '{0}': full-screen or root desktop capture is strictly forbidden")]
    ForbiddenOrInvalidWindowId(String),
    #[error("invalid window dimensions ({width}x{height})")]
    InvalidWindowDimensions { width: u32, height: u32 },
    #[error("no host-local single-window preview grant is active for workspace '{0}'")]
    NoActiveLocalGrant(String),
    #[error("controlled clipboard delivery is NOT enabled on the host-local window grant (`docs/04 §4.3` Step 2)")]
    ClipboardNotGranted,
    #[error("invalid clipboard payload: {0}")]
    InvalidClipboardPayload(String),
    #[error("window-relative click is NOT enabled on the host-local window grant (`docs/04 §4.3` Step 3)")]
    ClickNotGranted,
    #[error("click coordinates ({rel_x}, {rel_y}) out of single-window relative bounds [0.0, 1.0]")]
    OutOfWindowBounds { rel_x: String, rel_y: String },
    #[error("window capture backend error: {0}")]
    Backend(String),
}

/// Host-locally granted single-window capability record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalWindowGrant {
    pub workspace_id: String,
    pub window_id: String,
    pub window_title: String,
    pub width: u32,
    pub height: u32,
    /// Independent Step-2 host switch (`false` by default).
    pub allow_clipboard: bool,
    /// Independent Step-3 host switch (`false` by default).
    pub allow_click: bool,
}

impl LocalWindowGrant {
    pub fn to_summary(&self) -> WindowGrantSummary {
        WindowGrantSummary {
            workspace_id: self.workspace_id.clone(),
            window_id: self.window_id.clone(),
            window_title: self.window_title.clone(),
            width: self.width,
            height: self.height,
            allow_clipboard: self.allow_clipboard,
            allow_click: self.allow_click,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedWindowFrame {
    pub mime_type: String,
    pub width: u32,
    pub height: u32,
    pub bytes: Vec<u8>,
}

/// Pluggable host single-window enumeration, capture & verified input sink trait.
pub trait WindowBackend: Send + Sync {
    /// Lists eligible non-fullscreen, visible desktop windows on the host.
    fn enumerate_windows(&self) -> Result<Vec<DesktopWindowInfo>, String>;

    /// Queries live title and client dimensions for a single non-fullscreen window ID.
    fn inspect_window(&self, window_id: &str) -> Result<DesktopWindowInfo, String>;

    /// Captures a bounded `image/png` frame of strictly the granted single window.
    fn capture_single_window(
        &self,
        grant: &LocalWindowGrant,
        max_frame_bytes: usize,
    ) -> Result<CapturedWindowFrame, String>;

    /// Writes bounded UTF-8 text to the host clipboard ONLY (never synthesizes `Ctrl+V`).
    fn deliver_clipboard(&self, grant: &LocalWindowGrant, text: &str) -> Result<(), String>;

    /// Delivers a verified single-window click using normalized `[0.0, 1.0]` coordinates
    /// mapped against the window's live real client dimensions.
    fn deliver_window_click_relative(
        &self,
        grant: &LocalWindowGrant,
        rel_x: f64,
        rel_y: f64,
        button: WindowClickButton,
    ) -> Result<(), String>;

    /// Optional lifecycle hook invoked when a workspace's window grant is revoked locally.
    fn on_grant_revoked(&self, _workspace_id: &str) {}
}

/// Returns the real OS native single-window backend for the current host platform:
/// - Windows: Win32 (`EnumWindows` + `PrintWindow` + Win32 Clipboard + occlusion-checked `SendInput`)
/// - Linux: X11 (`dlopen` `libX11.so.6` + `libXtst.so.6`, Wayland-only fail-closed)
/// - macOS: CoreGraphics interface reservation (fail-closed)
pub fn default_native_window_backend() -> Arc<dyn WindowBackend> {
    #[cfg(windows)]
    {
        Arc::new(os_win32::NativeHostWindowBackend)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Arc::new(os_x11::NativeHostWindowBackend::default())
    }
    #[cfg(target_os = "macos")]
    {
        Arc::new(os_macos::NativeHostWindowBackend)
    }
}

/// Reports native single-window backend readiness for `mlca doctor`.
pub fn describe_native_window_backend() -> (bool, String) {
    #[cfg(windows)]
    {
        os_win32::describe_native_backend()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        os_x11::describe_native_backend()
    }
    #[cfg(target_os = "macos")]
    {
        os_macos::describe_native_backend()
    }
}

/// Performs host-local physical consent confirmation (`MessageBoxW` on Windows, TTY prompt on Linux).
pub fn confirm_local_physical_consent(summary: &str) -> Result<bool, String> {
    #[cfg(windows)]
    {
        os_win32::confirm_local_physical_consent(summary)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        os_x11::confirm_local_physical_consent(summary)
    }
    #[cfg(target_os = "macos")]
    {
        os_macos::confirm_local_physical_consent(summary)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedWindowClick {
    pub window_id: String,
    pub local_x: u32,
    pub local_y: u32,
    pub button: WindowClickButton,
}

/// Deterministic in-memory test backend producing real compressed `image/png` frames and recording
/// verified clipboard/click actions for automated acceptance suites without requiring a live GUI desktop.
pub struct MockTestWindowBackend {
    windows: Mutex<Vec<DesktopWindowInfo>>,
    clipboards: Mutex<Vec<(String, String)>>,
    clicks: Mutex<Vec<RecordedWindowClick>>,
}

impl Default for MockTestWindowBackend {
    fn default() -> Self {
        Self {
            windows: Mutex::new(vec![
                DesktopWindowInfo {
                    window_id: "hwnd-0x99a1".into(),
                    title: "DSH Workbench".into(),
                    width: 1200,
                    height: 800,
                    pid: 4242,
                },
                DesktopWindowInfo {
                    window_id: "hwnd-0x14a20".into(),
                    title: "DSH Desktop App".into(),
                    width: 2560,
                    height: 1440,
                    pid: 5150,
                },
            ]),
            clipboards: Mutex::new(Vec::new()),
            clicks: Mutex::new(Vec::new()),
        }
    }
}

/// Backwards-compatible type alias for test suites referencing `SafeHostWindowBackend`.
pub type SafeHostWindowBackend = MockTestWindowBackend;

impl MockTestWindowBackend {
    pub fn with_windows(windows: Vec<DesktopWindowInfo>) -> Self {
        Self {
            windows: Mutex::new(windows),
            clipboards: Mutex::new(Vec::new()),
            clicks: Mutex::new(Vec::new()),
        }
    }

    pub fn recorded_clipboards(&self) -> Vec<(String, String)> {
        self.clipboards.lock().unwrap().clone()
    }

    pub fn recorded_clicks(&self) -> Vec<RecordedWindowClick> {
        self.clicks.lock().unwrap().clone()
    }
}

impl WindowBackend for MockTestWindowBackend {
    fn enumerate_windows(&self) -> Result<Vec<DesktopWindowInfo>, String> {
        Ok(self.windows.lock().unwrap().clone())
    }

    fn inspect_window(&self, window_id: &str) -> Result<DesktopWindowInfo, String> {
        let guard = self.windows.lock().unwrap();
        guard
            .iter()
            .find(|w| w.window_id == window_id)
            .cloned()
            .ok_or_else(|| format!("window '{window_id}' not found in test backend"))
    }

    fn capture_single_window(
        &self,
        grant: &LocalWindowGrant,
        max_frame_bytes: usize,
    ) -> Result<CapturedWindowFrame, String> {
        let (src_w, src_h) = self
            .windows
            .lock()
            .unwrap()
            .iter()
            .find(|w| w.window_id == grant.window_id)
            .map(|w| (w.width, w.height))
            .unwrap_or((grant.width, grant.height));

        // Synthesize a clean dark UI window surface and encode through the real PNG pipeline
        // (including proportional downscaling for >1280px HiDPI / 4K windows).
        let w = src_w.clamp(16, 4096);
        let h = src_h.clamp(16, 4096);
        let mut rgb = vec![0u8; (w as usize) * (h as usize) * 3];
        for y in 0..(h as usize) {
            let is_header = y < 32;
            for x in 0..(w as usize) {
                let idx = (y * (w as usize) + x) * 3;
                if is_header {
                    rgb[idx] = 22;
                    rgb[idx + 1] = 27;
                    rgb[idx + 2] = 34;
                } else {
                    rgb[idx] = 13;
                    rgb[idx + 1] = 17;
                    rgb[idx + 2] = 23;
                }
            }
        }
        let img = RgbImage::new(w, h, rgb)?;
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
        self.clipboards
            .lock()
            .unwrap()
            .push((grant.window_id.clone(), text.to_owned()));
        Ok(())
    }

    fn deliver_window_click_relative(
        &self,
        grant: &LocalWindowGrant,
        rel_x: f64,
        rel_y: f64,
        button: WindowClickButton,
    ) -> Result<(), String> {
        // Resolve live real window dimensions (e.g. 2560x1440 HiDPI) rather than downscaled preview size.
        let (real_w, real_h) = self
            .windows
            .lock()
            .unwrap()
            .iter()
            .find(|w| w.window_id == grant.window_id)
            .map(|w| (w.width, w.height))
            .unwrap_or((grant.width, grant.height));
        let max_x = real_w.saturating_sub(1);
        let max_y = real_h.saturating_sub(1);
        let local_x = ((rel_x * (max_x as f64)).round() as u32).min(max_x);
        let local_y = ((rel_y * (max_y as f64)).round() as u32).min(max_y);
        self.clicks.lock().unwrap().push(RecordedWindowClick {
            window_id: grant.window_id.clone(),
            local_x,
            local_y,
            button,
        });
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowPreviewChunk {
    pub rpc_result: WindowCaptureResult,
    pub binary_frame: WireFrame,
}

/// Enforces the 3-step host-local single-window authorization ladder (`docs/04 §4.3`).
pub struct SingleWindowController {
    max_frame_bytes: usize,
    grants_by_workspace: RwLock<HashMap<String, LocalWindowGrant>>,
    backend: Arc<dyn WindowBackend>,
    next_stream_id: AtomicU32,
}

impl Default for SingleWindowController {
    fn default() -> Self {
        Self::new(
            DEFAULT_WINDOW_MAX_FRAME_BYTES,
            default_native_window_backend(),
        )
    }
}

impl SingleWindowController {
    pub fn new(max_frame_bytes: usize, backend: Arc<dyn WindowBackend>) -> Self {
        Self {
            max_frame_bytes: max_frame_bytes.clamp(4096, MAX_PLUGIN_READONLY_PAYLOAD_BYTES),
            grants_by_workspace: RwLock::new(HashMap::new()),
            backend,
            next_stream_id: AtomicU32::new(1),
        }
    }

    // ========================================================================
    // HOST-LOCAL ONLY ADMIN ENTRYPOINTS (Invoked strictly via local Admin IPC)
    // ========================================================================

    pub fn list_host_windows(&self) -> Result<Vec<DesktopWindowInfo>, WindowStreamError> {
        let raw = self
            .backend
            .enumerate_windows()
            .map_err(WindowStreamError::Backend)?;
        Ok(raw
            .into_iter()
            .filter(|w| validate_single_window_id(&w.window_id).is_ok() && w.width > 0 && w.height > 0)
            .collect())
    }

    pub fn grant_local_window(
        &self,
        workspace_id: String,
        window_id: String,
        window_title: String,
        width: u32,
        height: u32,
        allow_clipboard: bool,
        allow_click: bool,
    ) -> Result<WindowGrantSummary, WindowStreamError> {
        validate_single_window_id(&window_id)?;
        if width == 0 || height == 0 || width > 16384 || height > 16384 {
            return Err(WindowStreamError::InvalidWindowDimensions { width, height });
        }
        let clean_title = window_title.trim();
        let title = if clean_title.is_empty() {
            format!("Window {window_id}")
        } else {
            clean_title.to_owned()
        };
        let grant = LocalWindowGrant {
            workspace_id: workspace_id.clone(),
            window_id,
            window_title: title,
            width,
            height,
            allow_clipboard,
            allow_click,
        };
        let summary = grant.to_summary();
        self.grants_by_workspace
            .write()
            .unwrap()
            .insert(workspace_id, grant);
        Ok(summary)
    }

    /// Grants a local single window, auto-querying live title/dimensions from the OS backend
    /// whenever omitted by the local CLI caller (`mlca window grant --window-id ...`).
    #[allow(clippy::too_many_arguments)]
    pub fn grant_local_window_auto(
        &self,
        workspace_id: String,
        window_id: String,
        window_title: Option<String>,
        width: Option<u32>,
        height: Option<u32>,
        allow_clipboard: bool,
        allow_click: bool,
    ) -> Result<WindowGrantSummary, WindowStreamError> {
        validate_single_window_id(&window_id)?;
        let inspected = if window_title.is_none() || width.is_none() || height.is_none() {
            Some(
                self.backend
                    .inspect_window(&window_id)
                    .map_err(WindowStreamError::Backend)?,
            )
        } else {
            None
        };
        let final_title = window_title
            .filter(|t| !t.trim().is_empty())
            .or_else(|| inspected.as_ref().map(|i| i.title.clone()))
            .unwrap_or_else(|| format!("Window {window_id}"));
        let final_w = width
            .or_else(|| inspected.as_ref().map(|i| i.width))
            .unwrap_or(0);
        let final_h = height
            .or_else(|| inspected.as_ref().map(|i| i.height))
            .unwrap_or(0);
        self.grant_local_window(
            workspace_id,
            window_id,
            final_title,
            final_w,
            final_h,
            allow_clipboard,
            allow_click,
        )
    }

    pub fn revoke_local_window(&self, workspace_id: &str) -> bool {
        let removed = self
            .grants_by_workspace
            .write()
            .unwrap()
            .remove(workspace_id)
            .is_some();
        if removed {
            self.backend.on_grant_revoked(workspace_id);
        }
        removed
    }

    pub fn list_local_grants(&self) -> Vec<WindowGrantSummary> {
        let mut list: Vec<WindowGrantSummary> = self
            .grants_by_workspace
            .read()
            .unwrap()
            .values()
            .map(LocalWindowGrant::to_summary)
            .collect();
        list.sort_by(|a, b| a.workspace_id.cmp(&b.workspace_id));
        list
    }

    // ========================================================================
    // REMOTE CLIENT ENTRYPOINTS (Strictly bounded by active host-local grant)
    // ========================================================================

    pub fn remote_status(&self, workspace_id: &str) -> Option<WindowGrantSummary> {
        self.grants_by_workspace
            .read()
            .unwrap()
            .get(workspace_id)
            .map(LocalWindowGrant::to_summary)
    }

    /// Gate-2B Step 1: Pure read-only single-window PNG preview (`0x20 PLUGIN_READONLY`).
    pub fn remote_capture_frame(
        &self,
        workspace_id: &str,
    ) -> Result<WindowPreviewChunk, WindowStreamError> {
        let grant = self
            .grants_by_workspace
            .read()
            .unwrap()
            .get(workspace_id)
            .cloned()
            .ok_or_else(|| WindowStreamError::NoActiveLocalGrant(workspace_id.to_owned()))?;

        let frame = self
            .backend
            .capture_single_window(&grant, self.max_frame_bytes)
            .map_err(WindowStreamError::Backend)?;
        if frame.bytes.len() > self.max_frame_bytes {
            return Err(WindowStreamError::Backend(format!(
                "captured frame ({} bytes) exceeds max_frame_bytes ({})",
                frame.bytes.len(),
                self.max_frame_bytes
            )));
        }

        let stream_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let byte_len = frame.bytes.len();
        let rpc_result = WindowCaptureResult {
            stream_id,
            window_id: grant.window_id,
            width: frame.width,
            height: frame.height,
            mime_type: frame.mime_type,
            byte_len,
        };
        let binary_frame = WireFrame::PluginReadonly {
            stream_id,
            byte_offset: 0,
            flags: PluginReadonlyFlags::new(true),
            payload: frame.bytes,
        };
        Ok(WindowPreviewChunk {
            rpc_result,
            binary_frame,
        })
    }

    /// Gate-2B Step 2: Controlled clipboard delivery — requires explicit host-local `allow_clipboard`.
    pub fn remote_deliver_clipboard(
        &self,
        workspace_id: &str,
        text: &str,
    ) -> Result<(), WindowStreamError> {
        let grant = self
            .grants_by_workspace
            .read()
            .unwrap()
            .get(workspace_id)
            .cloned()
            .ok_or_else(|| WindowStreamError::NoActiveLocalGrant(workspace_id.to_owned()))?;

        if !grant.allow_clipboard {
            return Err(WindowStreamError::ClipboardNotGranted);
        }
        if text.is_empty() || text.len() > MAX_CLIPBOARD_TEXT_BYTES || text.contains('\0') {
            return Err(WindowStreamError::InvalidClipboardPayload(
                "clipboard text must be non-empty NUL-free UTF-8 <= 64 KiB".into(),
            ));
        }

        self.backend
            .deliver_clipboard(&grant, text)
            .map_err(WindowStreamError::Backend)
    }

    /// Gate-2B Step 3: Window-relative click — requires explicit host-local `allow_click` and
    /// normalized `[0.0, 1.0]` coordinates strictly bounded inside the target window!
    pub fn remote_deliver_click(
        &self,
        workspace_id: &str,
        rel_x: f64,
        rel_y: f64,
        button: WindowClickButton,
    ) -> Result<(), WindowStreamError> {
        let grant = self
            .grants_by_workspace
            .read()
            .unwrap()
            .get(workspace_id)
            .cloned()
            .ok_or_else(|| WindowStreamError::NoActiveLocalGrant(workspace_id.to_owned()))?;

        if !grant.allow_click {
            return Err(WindowStreamError::ClickNotGranted);
        }
        if !rel_x.is_finite()
            || !rel_y.is_finite()
            || !(0.0..=1.0).contains(&rel_x)
            || !(0.0..=1.0).contains(&rel_y)
        {
            return Err(WindowStreamError::OutOfWindowBounds {
                rel_x: format!("{rel_x}"),
                rel_y: format!("{rel_y}"),
            });
        }

        self.backend
            .deliver_window_click_relative(&grant, rel_x, rel_y, button)
            .map_err(WindowStreamError::Backend)
    }
}

pub fn validate_single_window_id(raw: &str) -> Result<(), WindowStreamError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed != raw
        || raw.len() > 64
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(WindowStreamError::ForbiddenOrInvalidWindowId(
            raw.to_owned(),
        ));
    }
    let lower = raw.to_ascii_lowercase();
    if FORBIDDEN_FULLSCREEN_WINDOW_IDS.contains(&lower.as_str()) {
        return Err(WindowStreamError::ForbiddenOrInvalidWindowId(
            raw.to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_three_step_local_grant_ladder_png_downscale_and_hidpi_click_mapping() {
        let backend = Arc::new(MockTestWindowBackend::default());
        let ctrl = SingleWindowController::new(1024 * 1024, backend.clone());

        // 0. Before local grant: remote capture/clipboard/click all fail with NoActiveLocalGrant.
        assert_eq!(
            ctrl.remote_capture_frame("ws-app"),
            Err(WindowStreamError::NoActiveLocalGrant("ws-app".into()))
        );

        // Window enumeration returns eligible non-fullscreen windows.
        let wins = ctrl.list_host_windows().unwrap();
        assert_eq!(wins.len(), 2);

        // Full-screen / root desktop pseudo-IDs are strictly rejected!
        for forbidden in [
            "0",
            "0x0",
            "hwnd-0x0",
            "x11-0x0",
            "root",
            "desktop",
            "FullScreen",
            "monitor",
            "all",
            "",
        ] {
            assert!(matches!(
                ctrl.grant_local_window(
                    "ws-app".into(),
                    forbidden.into(),
                    "Bad".into(),
                    1280,
                    800,
                    false,
                    false
                ),
                Err(WindowStreamError::ForbiddenOrInvalidWindowId(_))
            ));
        }

        // Step 1 (Default): Auto-inspect HiDPI 2560x1440 window (`allow_clipboard=false, allow_click=false`).
        let g1 = ctrl
            .grant_local_window_auto("ws-app".into(), "hwnd-0x14a20".into(), None, None, None, false, false)
            .unwrap();
        assert_eq!(g1.window_title, "DSH Desktop App");
        assert_eq!(g1.width, 2560);
        assert_eq!(g1.height, 1440);

        let snap = ctrl.remote_capture_frame("ws-app").unwrap();
        assert_eq!(snap.rpc_result.window_id, "hwnd-0x14a20");
        assert_eq!(snap.rpc_result.mime_type, "image/png");
        // Downscaled proportionally from 2560x1440 -> 1280x720 PNG preview!
        assert_eq!(snap.rpc_result.width, 1280);
        assert_eq!(snap.rpc_result.height, 720);
        assert!(matches!(
            &snap.binary_frame,
            WireFrame::PluginReadonly { payload, .. } if payload.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10])
        ));
        assert_eq!(
            ctrl.remote_deliver_clipboard("ws-app", "hello"),
            Err(WindowStreamError::ClipboardNotGranted)
        );
        assert_eq!(
            ctrl.remote_deliver_click("ws-app", 0.5, 0.5, WindowClickButton::Left),
            Err(WindowStreamError::ClickNotGranted)
        );

        // Step 2: Enable `allow_clipboard = true` ONLY -> clipboard works, click STILL blocked!
        ctrl.grant_local_window_auto("ws-app".into(), "hwnd-0x14a20".into(), None, None, None, true, false)
            .unwrap();
        ctrl.remote_deliver_clipboard("ws-app", "paste snippet")
            .unwrap();
        assert_eq!(
            ctrl.remote_deliver_click("ws-app", 0.5, 0.5, WindowClickButton::Left),
            Err(WindowStreamError::ClickNotGranted)
        );

        // Step 3: Enable `allow_click = true` -> relative [0.0, 1.0] click maps to REAL 2560x1440 client coords!
        ctrl.grant_local_window_auto("ws-app".into(), "hwnd-0x14a20".into(), None, None, None, true, true)
            .unwrap();
        assert!(matches!(
            ctrl.remote_deliver_click("ws-app", 1.05, 0.5, WindowClickButton::Left),
            Err(WindowStreamError::OutOfWindowBounds { .. })
        ));
        assert!(matches!(
            ctrl.remote_deliver_click("ws-app", -0.01, 0.5, WindowClickButton::Left),
            Err(WindowStreamError::OutOfWindowBounds { .. })
        ));
        assert!(matches!(
            ctrl.remote_deliver_click("ws-app", f64::NAN, 0.5, WindowClickButton::Left),
            Err(WindowStreamError::OutOfWindowBounds { .. })
        ));
        ctrl.remote_deliver_click("ws-app", 0.5, 0.5, WindowClickButton::Left)
            .unwrap();

        assert_eq!(backend.recorded_clipboards().len(), 1);
        let clicks = backend.recorded_clicks();
        assert_eq!(clicks.len(), 1);
        assert_eq!(clicks[0].window_id, "hwnd-0x14a20");
        // Mapped to REAL 2560x1440 client pixels (1280, 720), NOT downscaled 1280x720 preview!
        assert_eq!(clicks[0].local_x, 1280);
        assert_eq!(clicks[0].local_y, 720);

        // Local revoke immediately drops access.
        assert!(ctrl.revoke_local_window("ws-app"));
        assert!(ctrl.remote_status("ws-app").is_none());
    }
}
