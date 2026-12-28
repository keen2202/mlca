//! C-ABI FFI Boundary for Future Mobile Native Shells (iOS SwiftUI / Android Kotlin).
//!
//! Security boundary:
//! - Private key material NEVER crosses this FFI boundary; mobile shells generate & hold
//!   keys inside iOS Secure Enclave / Android StrongBox and call these C-ABI functions solely
//!   for canonical PoP transcript construction and `NativeRenderGate` state enforcement.
//! - Every returned `*mut c_char` MUST be freed with `mlca_native_string_free`.

use mlca_protocol::{
    build_native_login_transcript, build_native_pair_transcript, build_native_renew_transcript,
    AttentionHint, NativePublicKeyWire, SessionState, SessionSummary, WriteLeaseInfo,
};
use std::ffi::{c_char, CStr, CString};
use std::ptr::null_mut;

use crate::session_client::NativeRenderGate;

pub const MLCA_NATIVE_FFI_ABI_VERSION: u32 = 1;

/// Opaque handle wrapping `NativeRenderGate` for mobile/desktop foreign callers.
pub struct MlcaRenderGateHandle {
    inner: NativeRenderGate,
}

#[no_mangle]
pub extern "C" fn mlca_native_abi_version() -> u32 {
    MLCA_NATIVE_FFI_ABI_VERSION
}

/// Frees a NUL-terminated UTF-8 string allocated by `mlca_native_*` FFI functions.
///
/// # Safety
/// `ptr` must either be NULL or a pointer previously returned by an `mlca_native_*` function.
#[no_mangle]
pub unsafe extern "C" fn mlca_native_string_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        drop(CString::from_raw(ptr));
    }
}

/// Builds the exact domain-separated UTF-8 transcript for native pairing (`mlca-native-v1\npair\n...`).
/// Returns NULL on invalid input or invalid public key JSON.
///
/// # Safety
/// All non-null pointers must reference valid NUL-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn mlca_native_build_pair_transcript(
    server_authority: *const c_char,
    stable_node_id: *const c_char,
    challenge_id: *const c_char,
    challenge_b64: *const c_char,
    public_key_json: *const c_char,
) -> *mut c_char {
    let (Some(auth), Some(node), Some(ch_id), Some(ch), Some(pk_str)) = (
        cstr_to_str(server_authority),
        cstr_to_str(stable_node_id),
        cstr_to_str(challenge_id),
        cstr_to_str(challenge_b64),
        cstr_to_str(public_key_json),
    ) else {
        return null_mut();
    };
    let Ok(pk) = serde_json::from_str::<NativePublicKeyWire>(pk_str) else {
        return null_mut();
    };
    let Ok(tx_bytes) = build_native_pair_transcript(auth, node, ch_id, ch, &pk) else {
        return null_mut();
    };
    bytes_to_cstring_ptr(tx_bytes)
}

/// Builds the exact domain-separated UTF-8 transcript for native login (`mlca-native-v1\nlogin\n...`).
///
/// # Safety
/// All non-null pointers must reference valid NUL-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn mlca_native_build_login_transcript(
    server_authority: *const c_char,
    stable_node_id: *const c_char,
    device_id: *const c_char,
    challenge_id: *const c_char,
    challenge_b64: *const c_char,
    sign_count: u32,
) -> *mut c_char {
    let (Some(auth), Some(node), Some(dev), Some(ch_id), Some(ch)) = (
        cstr_to_str(server_authority),
        cstr_to_str(stable_node_id),
        cstr_to_str(device_id),
        cstr_to_str(challenge_id),
        cstr_to_str(challenge_b64),
    ) else {
        return null_mut();
    };
    bytes_to_cstring_ptr(build_native_login_transcript(
        auth, node, dev, ch_id, ch, sign_count,
    ))
}

/// Builds the exact domain-separated UTF-8 transcript for native session renewal (`mlca-native-v1\nrenew\n...`).
///
/// # Safety
/// All non-null pointers must reference valid NUL-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn mlca_native_build_renew_transcript(
    server_authority: *const c_char,
    stable_node_id: *const c_char,
    device_id: *const c_char,
    challenge_id: *const c_char,
    challenge_b64: *const c_char,
    sign_count: u32,
) -> *mut c_char {
    let (Some(auth), Some(node), Some(dev), Some(ch_id), Some(ch)) = (
        cstr_to_str(server_authority),
        cstr_to_str(stable_node_id),
        cstr_to_str(device_id),
        cstr_to_str(challenge_id),
        cstr_to_str(challenge_b64),
    ) else {
        return null_mut();
    };
    bytes_to_cstring_ptr(build_native_renew_transcript(
        auth, node, dev, ch_id, ch, sign_count,
    ))
}

#[no_mangle]
pub extern "C" fn mlca_native_render_gate_new() -> *mut MlcaRenderGateHandle {
    Box::into_raw(Box::new(MlcaRenderGateHandle {
        inner: NativeRenderGate::new(),
    }))
}

/// # Safety
/// `handle` must be NULL or a pointer previously created by `mlca_native_render_gate_new`.
#[no_mangle]
pub unsafe extern "C" fn mlca_native_render_gate_free(handle: *mut MlcaRenderGateHandle) {
    if !handle.is_null() {
        drop(Box::from_raw(handle));
    }
}

/// Activates `session_id` (`< 0` deactivates all sessions and clears rendered state).
///
/// # Safety
/// `handle` must be a valid pointer from `mlca_native_render_gate_new`.
#[no_mangle]
pub unsafe extern "C" fn mlca_native_render_gate_activate(
    handle: *mut MlcaRenderGateHandle,
    session_id: i64,
) -> bool {
    let Some(h) = handle.as_mut() else {
        return false;
    };
    let next = u32::try_from(session_id).ok();
    h.inner.activate_session(next)
}

/// Records completed display rendering for `(session_id, wire_seq, pty_offset, screen_gen)`.
///
/// # Safety
/// `handle` must be a valid pointer from `mlca_native_render_gate_new`.
#[no_mangle]
pub unsafe extern "C" fn mlca_native_render_gate_complete_render(
    handle: *mut MlcaRenderGateHandle,
    session_id: u32,
    wire_seq: u64,
    pty_offset: u64,
    screen_gen: u64,
) -> bool {
    let Some(h) = handle.as_mut() else {
        return false;
    };
    let Some(tok) = h.inner.begin_render(session_id, true) else {
        return false;
    };
    h.inner.complete_render(tok, wire_seq, pty_offset, screen_gen)
}

/// Authoritative snapshot render barrier check for foreign mobile UI shells.
///
/// # Safety
/// `handle` must be a valid pointer from `mlca_native_render_gate_new`.
#[no_mangle]
pub unsafe extern "C" fn mlca_native_render_gate_can_input(
    handle: *const MlcaRenderGateHandle,
    ws_connected: bool,
    session_id: u32,
    server_screen_gen: u64,
    you_are_writer: bool,
    writer_ready: bool,
    is_exited: bool,
) -> bool {
    let Some(h) = handle.as_ref() else {
        return false;
    };
    let summary = SessionSummary {
        session_id,
        workspace_id: String::new(),
        tool_id: String::new(),
        title: String::new(),
        cols: 80,
        rows: 24,
        screen_gen: server_screen_gen,
        created_at_unix_ms: 0,
        state: if is_exited {
            SessionState::Exited
        } else {
            SessionState::Active
        },
        exit_code: None,
        attention_hint: AttentionHint::None,
        write_lease: WriteLeaseInfo {
            lease_epoch: 1,
            has_active_writer: you_are_writer,
            you_are_writer,
            writer_ready,
            you_can_acquire: true,
        },
    };
    h.inner.can_input_for_session(ws_connected, Some(&summary))
}

unsafe fn cstr_to_str<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    CStr::from_ptr(ptr).to_str().ok()
}

fn bytes_to_cstring_ptr(bytes: Vec<u8>) -> *mut c_char {
    CString::new(bytes).map(CString::into_raw).unwrap_or(null_mut())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c_abi_transcripts_and_render_gate_roundtrip_safely() {
        assert_eq!(mlca_native_abi_version(), 1);

        let pk = NativePublicKeyWire::from_eddsa(&[7u8; 32]);
        let pk_json = CString::new(serde_json::to_string(&pk).unwrap()).unwrap();
        let auth = CString::new("box.ts.net:8443").unwrap();
        let node = CString::new("node-ios").unwrap();
        let dev = CString::new("dev-1").unwrap();
        let ch_id = CString::new("ch-1").unwrap();
        let ch = CString::new("nonce").unwrap();

        unsafe {
            // NULL inputs fail safely with NULL
            assert!(mlca_native_build_pair_transcript(
                std::ptr::null(),
                node.as_ptr(),
                ch_id.as_ptr(),
                ch.as_ptr(),
                pk_json.as_ptr()
            )
            .is_null());

            let pair_ptr = mlca_native_build_pair_transcript(
                auth.as_ptr(),
                node.as_ptr(),
                ch_id.as_ptr(),
                ch.as_ptr(),
                pk_json.as_ptr(),
            );
            assert!(!pair_ptr.is_null());
            let pair_str = CStr::from_ptr(pair_ptr).to_str().unwrap().to_owned();
            mlca_native_string_free(pair_ptr);
            assert_eq!(
                pair_str.as_bytes(),
                build_native_pair_transcript("box.ts.net:8443", "node-ios", "ch-1", "nonce", &pk)
                    .unwrap()
                    .as_slice()
            );

            let login_ptr = mlca_native_build_login_transcript(
                auth.as_ptr(),
                node.as_ptr(),
                dev.as_ptr(),
                ch_id.as_ptr(),
                ch.as_ptr(),
                3,
            );
            let login_str = CStr::from_ptr(login_ptr).to_str().unwrap().to_owned();
            mlca_native_string_free(login_ptr);
            assert!(login_str.contains("\nlogin\n"));

            let gate = mlca_native_render_gate_new();
            assert!(mlca_native_render_gate_activate(gate, 1));
            assert!(!mlca_native_render_gate_can_input(
                gate, true, 1, 2, true, true, false
            ));
            assert!(mlca_native_render_gate_complete_render(gate, 1, 512, 256, 2));
            assert!(mlca_native_render_gate_can_input(
                gate, true, 1, 2, true, true, false
            ));
            mlca_native_render_gate_free(gate);
        }
    }
}
