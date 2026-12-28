#![forbid(unsafe_code)]

//! macOS single-window backend interface reservation (`docs/04 §4.3`).
//! Fails closed cleanly until CoreGraphics / ScreenCaptureKit single-window capture & physical
//! consent verification is implemented and tested on real macOS hardware.

use crate::{CapturedWindowFrame, LocalWindowGrant, WindowBackend};
use mlca_protocol::{DesktopWindowInfo, WindowClickButton};

#[derive(Default)]
pub struct NativeHostWindowBackend;

pub fn describe_native_backend() -> (bool, String) {
    (
        false,
        "macOS CoreGraphics single-window backend interface reserved (fail-closed pending macOS verification)".into(),
    )
}

pub fn confirm_local_physical_consent(_summary: &str) -> Result<bool, String> {
    Err("macOS single-window physical consent dialog is not yet implemented".into())
}

impl WindowBackend for NativeHostWindowBackend {
    fn enumerate_windows(&self) -> Result<Vec<DesktopWindowInfo>, String> {
        Err("macOS single-window backend is interface-reserved and fails closed".into())
    }

    fn inspect_window(&self, _window_id: &str) -> Result<DesktopWindowInfo, String> {
        Err("macOS single-window backend is interface-reserved and fails closed".into())
    }

    fn capture_single_window(
        &self,
        _grant: &LocalWindowGrant,
        _max_frame_bytes: usize,
    ) -> Result<CapturedWindowFrame, String> {
        Err("macOS single-window backend is interface-reserved and fails closed".into())
    }

    fn deliver_clipboard(&self, _grant: &LocalWindowGrant, _text: &str) -> Result<(), String> {
        Err("macOS single-window backend is interface-reserved and fails closed".into())
    }

    fn deliver_window_click_relative(
        &self,
        _grant: &LocalWindowGrant,
        _rel_x: f64,
        _rel_y: f64,
        _button: WindowClickButton,
    ) -> Result<(), String> {
        Err("macOS single-window backend is interface-reserved and fails closed".into())
    }
}
