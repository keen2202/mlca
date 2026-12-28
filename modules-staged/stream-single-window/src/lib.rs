#![deny(warnings)]
#![forbid(unsafe_code)]

//! Stage 3 Gate-2B Built-In Module: Single-Window Preview & Staged Local Authorization (`docs/04 §4.3`).
//!
//! Security & Physical-Consent Guarantees:
//! 1. **Zero Silent Remote Start**: Remote WebSocket clients have ZERO API to select a desktop
//!    window or create a capture grant. Grants can ONLY be issued/updated/revoked via host-local
//!    Admin IPC (`mlca window grant / status / revoke`).
//! 2. **Single-Window Only (No Full-Screen Capture)**: Pseudo-IDs representing the root desktop,
//!    monitors, or full screen (`"0"`, `"root"`, `"desktop"`, `"fullscreen"`, `"screen"`, `"all"`)
//!    are unconditionally rejected.
//! 3. **Three Independent Host-Local Switches (`docs/04 §4.3`)**:
//!    - Step 1 (Default): Read-only single-window preview (`0x20 PLUGIN_READONLY` frame), 0 input.
//!    - Step 2 (`allow_clipboard = true` locally + device `write` perm): Bounded clipboard text.
//!    - Step 3 (`allow_click = true` locally + device `write` perm): Strictly normalized `[0.0, 1.0]`
//!      window-relative coordinates (never screen-global coordinates).

use mlca_protocol::{
    PluginReadonlyFlags, WindowCaptureResult, WindowClickButton, WindowGrantSummary, WireFrame,
    DEFAULT_WINDOW_MAX_FRAME_BYTES, MAX_PLUGIN_READONLY_PAYLOAD_BYTES,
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

/// Pluggable host single-window capture & input sink trait.
pub trait WindowBackend: Send + Sync {
    fn capture_single_window(
        &self,
        grant: &LocalWindowGrant,
    ) -> Result<CapturedWindowFrame, String>;

    fn deliver_clipboard(&self, grant: &LocalWindowGrant, text: &str) -> Result<(), String>;

    fn deliver_window_click(
        &self,
        grant: &LocalWindowGrant,
        window_local_x: u32,
        window_local_y: u32,
        button: WindowClickButton,
    ) -> Result<(), String>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedWindowClick {
    pub window_id: String,
    pub local_x: u32,
    pub local_y: u32,
    pub button: WindowClickButton,
}

/// Safe default host window backend rendering a bounded SVG preview card of the granted window
/// and recording verified clipboard/click actions in memory without scraping arbitrary screens.
#[derive(Default)]
pub struct SafeHostWindowBackend {
    clipboards: Mutex<Vec<(String, String)>>,
    clicks: Mutex<Vec<RecordedWindowClick>>,
}

impl SafeHostWindowBackend {
    pub fn recorded_clipboards(&self) -> Vec<(String, String)> {
        self.clipboards.lock().unwrap().clone()
    }

    pub fn recorded_clicks(&self) -> Vec<RecordedWindowClick> {
        self.clicks.lock().unwrap().clone()
    }
}

impl WindowBackend for SafeHostWindowBackend {
    fn capture_single_window(
        &self,
        grant: &LocalWindowGrant,
    ) -> Result<CapturedWindowFrame, String> {
        let escaped_title = xml_escape(&grant.window_title);
        let escaped_id = xml_escape(&grant.window_id);
        let svg = format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{}\" height=\"{}\" viewBox=\"0 0 {} {}\"><rect width=\"100%\" height=\"100%\" fill=\"#0d1117\"/><text x=\"24\" y=\"42\" fill=\"#e6edf3\" font-family=\"monospace\" font-size=\"16\">MLCA Single-Window Preview: {} ({})</text></svg>",
            grant.width, grant.height, grant.width, grant.height, escaped_title, escaped_id
        );
        Ok(CapturedWindowFrame {
            mime_type: "image/svg+xml".into(),
            width: grant.width,
            height: grant.height,
            bytes: svg.into_bytes(),
        })
    }

    fn deliver_clipboard(&self, grant: &LocalWindowGrant, text: &str) -> Result<(), String> {
        self.clipboards
            .lock()
            .unwrap()
            .push((grant.window_id.clone(), text.to_owned()));
        Ok(())
    }

    fn deliver_window_click(
        &self,
        grant: &LocalWindowGrant,
        window_local_x: u32,
        window_local_y: u32,
        button: WindowClickButton,
    ) -> Result<(), String> {
        self.clicks.lock().unwrap().push(RecordedWindowClick {
            window_id: grant.window_id.clone(),
            local_x: window_local_x,
            local_y: window_local_y,
            button,
        });
        Ok(())
    }
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if !c.is_control() => out.push(c),
            _ => {}
        }
    }
    out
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
            Arc::new(SafeHostWindowBackend::default()),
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

    pub fn revoke_local_window(&self, workspace_id: &str) -> bool {
        self.grants_by_workspace
            .write()
            .unwrap()
            .remove(workspace_id)
            .is_some()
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

    /// Gate-2B Step 1: Pure read-only single-window frame preview (`0x20 PLUGIN_READONLY`).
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
            .capture_single_window(&grant)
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

        let max_x = grant.width.saturating_sub(1);
        let max_y = grant.height.saturating_sub(1);
        let local_x = ((rel_x * (max_x as f64)).round() as u32).min(max_x);
        let local_y = ((rel_y * (max_y as f64)).round() as u32).min(max_y);

        self.backend
            .deliver_window_click(&grant, local_x, local_y, button)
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
    fn enforces_three_step_local_grant_ladder_and_blocks_fullscreen_ids() {
        let backend = Arc::new(SafeHostWindowBackend::default());
        let ctrl = SingleWindowController::new(1024 * 1024, backend.clone());

        // 0. Before local grant: remote capture/clipboard/click all fail with NoActiveLocalGrant.
        assert_eq!(
            ctrl.remote_capture_frame("ws-app"),
            Err(WindowStreamError::NoActiveLocalGrant("ws-app".into()))
        );

        // Full-screen / root desktop pseudo-IDs are strictly rejected!
        for forbidden in ["0", "root", "desktop", "FullScreen", "monitor", "all", ""] {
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

        // Step 1 (Default): Read-only preview ONLY (`allow_clipboard=false, allow_click=false`).
        ctrl.grant_local_window(
            "ws-app".into(),
            "hwnd-0x14a20".into(),
            "DSH Desktop App".into(),
            1000,
            600,
            false,
            false,
        )
        .unwrap();
        let snap = ctrl.remote_capture_frame("ws-app").unwrap();
        assert_eq!(snap.rpc_result.window_id, "hwnd-0x14a20");
        assert!(matches!(snap.binary_frame, WireFrame::PluginReadonly { .. }));
        assert_eq!(
            ctrl.remote_deliver_clipboard("ws-app", "hello"),
            Err(WindowStreamError::ClipboardNotGranted)
        );
        assert_eq!(
            ctrl.remote_deliver_click("ws-app", 0.5, 0.5, WindowClickButton::Left),
            Err(WindowStreamError::ClickNotGranted)
        );

        // Step 2: Enable `allow_clipboard = true` ONLY -> clipboard works, click STILL blocked!
        ctrl.grant_local_window(
            "ws-app".into(),
            "hwnd-0x14a20".into(),
            "DSH Desktop App".into(),
            1000,
            600,
            true,
            false,
        )
        .unwrap();
        ctrl.remote_deliver_clipboard("ws-app", "paste snippet")
            .unwrap();
        assert_eq!(
            ctrl.remote_deliver_click("ws-app", 0.5, 0.5, WindowClickButton::Left),
            Err(WindowStreamError::ClickNotGranted)
        );

        // Step 3: Enable `allow_click = true` -> relative [0.0, 1.0] click works; out-of-window rejected!
        ctrl.grant_local_window(
            "ws-app".into(),
            "hwnd-0x14a20".into(),
            "DSH Desktop App".into(),
            1000,
            600,
            true,
            true,
        )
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
        assert_eq!(clicks[0].local_x, 500);
        assert_eq!(clicks[0].local_y, 300);

        // Local revoke immediately drops access.
        assert!(ctrl.revoke_local_window("ws-app"));
        assert!(ctrl.remote_status("ws-app").is_none());
    }
}
