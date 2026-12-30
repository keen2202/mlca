//! Full Wire Protocol v1 Native WebSocket Client (`docs/03`), Render Barrier,
//! Unknown-Input Safety Tracker, Proactive Keystore Renewal, and Stage 3 RPC Helpers.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use mlca_protocol::{
    decompress_zstd_bounded, AuthExpiringSoonParams, AuthSessionUpdatedParams, CatalogListResult,
    InputAckStatus, InputMode, JsonRpcId, JsonRpcMessage, JsonRpcRequest, PluginListParams,
    PluginListResult, PluginRunParams, PluginRunResult, SessionAcquireWriteParams,
    SessionAcquireWriteResult, SessionAttachParams, SessionAttachResult, SessionCloseParams,
    SessionClosedParams, SessionCreateParams, SessionCreateResult, SessionDetachParams,
    SessionDetachedParams, SessionListResult, SessionReleaseWriteParams, SessionResizeParams,
    SessionResizeResult, SessionState, SessionSummary, SessionUpdatedParams, TranscriptListParams,
    TranscriptListResult, TranscriptReadParams, TranscriptReadResult, WindowCaptureParams,
    WindowCaptureResult, WindowClickButton, WindowClickParams, WindowClipboardParams,
    WindowStatusParams, WindowStatusResult, WireFrame, WriteLeaseChangedParams,
    MAX_DISPLAY_PAYLOAD_BYTES, MAX_PLUGIN_READONLY_PAYLOAD_BYTES, NATIVE_CLIENT_HEADER_NAME,
    NATIVE_CLIENT_HEADER_VALUE, NATIVE_WS_TICKET_HEADER_NAME, WS_CLOSE_DEVICE_REVOKED,
    WS_CLOSE_PROTOCOL_VIOLATION, WS_CLOSE_SESSION_EXPIRED, WS_SUBPROTOCOL,
};
use rand::RngCore;
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite::handshake::client::Request as WsRequest;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::Message as TungMessage;
use zeroize::Zeroizing;

use crate::auth_client::{NativeAuthClient, NativeAuthClientError};
use crate::hosts::HostProfile;
use crate::keystore::NativeKeystore;
use crate::tls::{NativeTlsConfig, NativeTlsError};

const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Error)]
pub enum NativeClientError {
    #[error("native auth error: {0}")]
    Auth(#[from] NativeAuthClientError),
    #[error("TLS error: {0}")]
    Tls(#[from] NativeTlsError),
    #[error("WebSocket handshake/transport error: {0}")]
    WebSocket(String),
    #[error("WebSocket connection is closed ({0})")]
    Disconnected(String),
    #[error("RPC '{method}' failed (code {code}): {message}")]
    RpcError {
        method: String,
        code: i32,
        message: String,
    },
    #[error("RPC '{0}' timed out")]
    RpcTimeout(String),
    #[error("input blocked locally by snapshot render barrier (SyncPending); wait for latest snapshot render ACK")]
    SyncPendingBarrier,
    #[error("not currently holding write lease for session #{0}")]
    NotWriter(u32),
    #[error("invalid JSON payload: {0}")]
    Json(String),
}

/// Authoritative reason why the native WebSocket disconnected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisconnectReason {
    CleanClose,
    /// `Close(4401)`: device revoked on host. Client MUST NOT auto-reconnect.
    DeviceRevoked,
    /// `Close(4403)`: native bearer session expired or logged out. Client MUST re-authenticate via keystore login.
    SessionExpired,
    /// `Close(4408)` or other protocol error.
    ProtocolViolation(u16),
    /// Network or transport drop.
    TransportClosed(String),
}

impl DisconnectReason {
    pub fn should_reconnect(&self) -> bool {
        matches!(self, Self::TransportClosed(_))
    }

    pub fn requires_relogin(&self) -> bool {
        matches!(self, Self::SessionExpired)
    }
}

/// Warning raised when an input frame receives `0x05(AmbiguousPartial)` or disconnects without ACK.
/// Client MUST NOT auto-resend (`docs/03 §1.3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownInputWarning {
    pub session_id: u32,
    pub unacked_input_ids: Vec<u32>,
    pub total_bytes: usize,
    pub reason: String,
}

/// Controls how `NativeSessionClient` responds to `auth.expiring_soon` push notifications.
#[derive(Clone)]
pub enum AutoRenewPolicy {
    /// Silently renew the active bearer session via the device's `NativeKeystore` PoP ceremony.
    AutoWithKeystore(Arc<dyn NativeKeystore>),
    /// Emit `NativeClientEvent::AuthExpiringSoon` and let the caller decide whether/when to renew.
    ManualOnly,
}

/// Asynchronous events pushed from the background Wire Protocol v1 loop to UI / TTY / callers.
#[derive(Debug, Clone)]
pub enum NativeClientEvent {
    DisplayBytes {
        session_id: u32,
        wire_seq: u64,
        pty_offset: u64,
        screen_gen: u64,
        is_snapshot: bool,
        cols: Option<u16>,
        rows: Option<u16>,
        payload: Vec<u8>,
    },
    InputAck {
        session_id: u32,
        client_input_id: u32,
        status: InputAckStatus,
    },
    UnknownInputRaised(UnknownInputWarning),
    SessionUpdated(SessionSummary),
    SessionDetached {
        session_id: u32,
        reason: String,
    },
    SessionClosed {
        session_id: u32,
        workspace_id: String,
    },
    WriteLeaseChanged(WriteLeaseChangedParams),
    CatalogUpdated(CatalogListResult),
    AuthExpiringSoon {
        expires_in_secs: u64,
    },
    AuthSessionUpdated {
        session_expires_at_ms: u64,
    },
    Disconnected(DisconnectReason),
}

/// Per-session rendered position tracked by `NativeRenderGate` (`docs/03 §1.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenderedSessionPosition {
    pub wire_seq: u64,
    pub pty_offset: u64,
    pub screen_gen: u64,
}

/// Token issued by `NativeRenderGate::begin_render` ensuring stale/inactive renders cannot advance ACK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenderToken {
    session_id: u32,
    view_token: u64,
}

/// Rust counterpart to `web/pwa-client/src/render_gate.ts`:
/// guarantees `0x04 FLOW_ACK` is ONLY sent after the active session's bytes are actually rendered
/// and keeps local input blocked until both server `writerReady` AND `rendered.screen_gen >= server.screen_gen`.
#[derive(Debug, Default)]
pub struct NativeRenderGate {
    active_session_id: Option<u32>,
    view_token: u64,
    rendered: HashMap<u32, RenderedSessionPosition>,
}

impl NativeRenderGate {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn active_session_id(&self) -> Option<u32> {
        self.active_session_id
    }

    pub fn activate_session(&mut self, session_id: Option<u32>) -> bool {
        let changed = self.active_session_id != session_id;
        if changed {
            if let Some(prev) = self.active_session_id {
                self.rendered.remove(&prev);
            }
            if let Some(next) = session_id {
                self.rendered.remove(&next);
            }
            self.view_token = self.view_token.saturating_add(1);
            self.active_session_id = session_id;
        }
        changed
    }

    pub fn clear_all(&mut self) {
        self.rendered.clear();
        self.view_token = self.view_token.saturating_add(1);
    }

    pub fn on_transient_disconnect(&mut self) {
        self.view_token = self.view_token.saturating_add(1);
    }

    pub fn last_rendered_position(&self, session_id: u32) -> (Option<u64>, Option<u64>) {
        match self.rendered.get(&session_id) {
            Some(pos) => (Some(pos.pty_offset), Some(pos.screen_gen)),
            None => (None, None),
        }
    }

    pub fn rendered_position(&self, session_id: u32) -> Option<RenderedSessionPosition> {
        self.rendered.get(&session_id).copied()
    }

    pub fn begin_render(&self, session_id: u32, display_mounted: bool) -> Option<RenderToken> {
        if !display_mounted || self.active_session_id != Some(session_id) {
            return None;
        }
        Some(RenderToken {
            session_id,
            view_token: self.view_token,
        })
    }

    pub fn complete_render(
        &mut self,
        token: RenderToken,
        wire_seq: u64,
        pty_offset: u64,
        screen_gen: u64,
    ) -> bool {
        if self.active_session_id != Some(token.session_id) || self.view_token != token.view_token {
            return false;
        }
        let next = match self.rendered.get(&token.session_id) {
            Some(prev) => RenderedSessionPosition {
                wire_seq: prev.wire_seq.max(wire_seq),
                pty_offset: prev.pty_offset.max(pty_offset),
                screen_gen: prev.screen_gen.max(screen_gen),
            },
            None => RenderedSessionPosition {
                wire_seq,
                pty_offset,
                screen_gen,
            },
        };
        self.rendered.insert(token.session_id, next);
        true
    }

    pub fn can_input_for_session(&self, ws_connected: bool, session: Option<&SessionSummary>) -> bool {
        let Some(sess) = session else {
            return false;
        };
        if !ws_connected || sess.state == SessionState::Exited {
            return false;
        }
        if self.active_session_id != Some(sess.session_id) {
            return false;
        }
        if !sess.write_lease.you_are_writer || !sess.write_lease.writer_ready {
            return false;
        }
        self.rendered
            .get(&sess.session_id)
            .map(|pos| pos.screen_gen >= sess.screen_gen)
            .unwrap_or(false)
    }
}

#[derive(Debug, Default)]
struct PendingInputTracker {
    in_flight: HashMap<(u32, u32), usize>,
    unknown_warning: Option<UnknownInputWarning>,
    auto_resend_attempts: u64,
}

impl PendingInputTracker {
    fn record_sent(&mut self, session_id: u32, input_id: u32, byte_len: usize) {
        self.in_flight.insert((session_id, input_id), byte_len);
    }

    fn on_ack(
        &mut self,
        session_id: u32,
        input_id: u32,
        status: InputAckStatus,
    ) -> Option<UnknownInputWarning> {
        let byte_len = self.in_flight.remove(&(session_id, input_id)).unwrap_or(0);
        if status == InputAckStatus::AmbiguousPartial {
            let warn = UnknownInputWarning {
                session_id,
                unacked_input_ids: vec![input_id],
                total_bytes: byte_len,
                reason: "partial PTY write or preemption (0x06 AmbiguousPartial); inspect latest screen before manual retry".into(),
            };
            self.unknown_warning = Some(warn.clone());
            return Some(warn);
        }
        None
    }

    fn on_disconnect(&mut self) -> Option<UnknownInputWarning> {
        if self.in_flight.is_empty() {
            return None;
        }
        let mut by_session: HashMap<u32, (Vec<u32>, usize)> = HashMap::new();
        for ((sid, iid), len) in self.in_flight.drain() {
            let entry = by_session.entry(sid).or_default();
            entry.0.push(iid);
            entry.1 = entry.1.saturating_add(len);
        }
        let (session_id, (mut ids, total_bytes)) = by_session.into_iter().next()?;
        ids.sort_unstable();
        let warn = UnknownInputWarning {
            session_id,
            unacked_input_ids: ids,
            total_bytes,
            reason: "connection dropped before INPUT_ACK; submission status is UNKNOWN (0 automatic resends)".into(),
        };
        self.unknown_warning = Some(warn.clone());
        Some(warn)
    }

    fn clear_warning(&mut self) {
        self.unknown_warning = None;
    }
}

#[derive(Default)]
struct ReadonlyStreamCollector {
    buffers: HashMap<u32, Vec<u8>>,
    completed: HashMap<u32, Vec<u8>>,
    waiters: HashMap<u32, oneshot::Sender<Vec<u8>>>,
}

impl ReadonlyStreamCollector {
    fn on_chunk(&mut self, stream_id: u32, payload: &[u8], eof: bool) {
        let buf = self.buffers.entry(stream_id).or_default();
        let remaining = MAX_PLUGIN_READONLY_PAYLOAD_BYTES.saturating_sub(buf.len());
        let take = remaining.min(payload.len());
        buf.extend_from_slice(&payload[..take]);
        if eof {
            let finished = self.buffers.remove(&stream_id).unwrap_or_default();
            if let Some(tx) = self.waiters.remove(&stream_id) {
                let _ = tx.send(finished);
            } else {
                self.completed.insert(stream_id, finished);
            }
        }
    }

    fn register_waiter(&mut self, stream_id: u32) -> oneshot::Receiver<Vec<u8>> {
        let (tx, rx) = oneshot::channel();
        if let Some(done) = self.completed.remove(&stream_id) {
            let _ = tx.send(done);
        } else {
            self.waiters.insert(stream_id, tx);
        }
        rx
    }
}

struct SharedClientState {
    sessions: HashMap<u32, SessionSummary>,
    render_gate: NativeRenderGate,
    pending_inputs: PendingInputTracker,
    vt_screen: vt100::Parser,
    disconnect_reason: Option<DisconnectReason>,
}

impl Drop for SharedClientState {
    fn drop(&mut self) {
        // Zero-trace cleanup: wipe in-memory terminal matrix on drop (`docs/02 §5`).
        self.vt_screen = vt100::Parser::new(24, 80, 0);
        self.render_gate.clear_all();
    }
}

/// Live Wire Protocol v1 WebSocket client for a single paired Tailnet host.
pub struct NativeSessionClient {
    profile: HostProfile,
    bearer_token: Zeroizing<String>,
    out_tx: mpsc::UnboundedSender<WireFrame>,
    pending_rpcs: Arc<Mutex<HashMap<u64, oneshot::Sender<Result<serde_json::Value, (i32, String)>>>>>,
    readonly_streams: Arc<Mutex<ReadonlyStreamCollector>>,
    state: Arc<RwLock<SharedClientState>>,
    connected: Arc<AtomicBool>,
    next_rpc_id: AtomicU64,
    next_input_id: AtomicU32,
    reader_task: tokio::task::JoinHandle<()>,
    writer_task: tokio::task::JoinHandle<()>,
}

impl Drop for NativeSessionClient {
    fn drop(&mut self) {
        self.reader_task.abort();
        self.writer_task.abort();
        if let Ok(mut st) = self.state.write() {
            st.vt_screen = vt100::Parser::new(24, 80, 0);
            st.render_gate.clear_all();
        }
    }
}

impl NativeSessionClient {
    /// Mints a 15s single-use native `ws_ticket` and establishes a verified WSS `/v1/native/ws` session.
    pub async fn connect(
        profile: HostProfile,
        bearer_token: Zeroizing<String>,
        tls: NativeTlsConfig,
        auto_renew: AutoRenewPolicy,
    ) -> Result<(Self, mpsc::UnboundedReceiver<NativeClientEvent>), NativeClientError> {
        let auth_client = NativeAuthClient::from_profile(&profile, tls.clone());
        let ticket = auth_client.issue_ws_ticket(&bearer_token).await?;

        let tls_stream = tls
            .connect_tls(&profile.fqdn, profile.port, profile.connect_override)
            .await?;

        let mut ws_key_bytes = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut ws_key_bytes);
        let ws_key = STANDARD.encode(ws_key_bytes);

        let ws_uri = format!("wss://{}:{}/v1/native/ws", profile.fqdn, profile.port);
        // Strictly NO `Origin` and NO `Cookie` headers on `/v1/native/ws`!
        let ws_req = WsRequest::builder()
            .uri(&ws_uri)
            .header("Host", profile.authority())
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", ws_key)
            .header("Sec-WebSocket-Protocol", WS_SUBPROTOCOL)
            .header("Authorization", format!("Bearer {}", &*bearer_token))
            .header(NATIVE_CLIENT_HEADER_NAME, NATIVE_CLIENT_HEADER_VALUE)
            .header(NATIVE_WS_TICKET_HEADER_NAME, &ticket.ws_ticket)
            .body(())
            .map_err(|e| NativeClientError::WebSocket(e.to_string()))?;

        let (ws_stream, resp) = tokio_tungstenite::client_async(ws_req, tls_stream)
            .await
            .map_err(|e| NativeClientError::WebSocket(e.to_string()))?;

        let negotiated_proto = resp
            .headers()
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if negotiated_proto != WS_SUBPROTOCOL {
            return Err(NativeClientError::WebSocket(format!(
                "expected negotiated subprotocol '{WS_SUBPROTOCOL}', got '{negotiated_proto}'"
            )));
        }

        let (mut ws_sink, mut ws_reader) = ws_stream.split();
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<WireFrame>();
        let (close_tx, mut close_rx) = mpsc::unbounded_channel::<(u16, &'static str)>();
        let (event_tx, event_rx) = mpsc::unbounded_channel::<NativeClientEvent>();

        let pending_rpcs: Arc<
            Mutex<HashMap<u64, oneshot::Sender<Result<serde_json::Value, (i32, String)>>>>,
        > = Arc::new(Mutex::new(HashMap::new()));
        let readonly_streams = Arc::new(Mutex::new(ReadonlyStreamCollector::default()));
        let state = Arc::new(RwLock::new(SharedClientState {
            sessions: HashMap::new(),
            render_gate: NativeRenderGate::new(),
            pending_inputs: PendingInputTracker::default(),
            vt_screen: vt100::Parser::new(24, 80, 0),
            disconnect_reason: None,
        }));
        let connected = Arc::new(AtomicBool::new(true));

        let writer_connected = Arc::clone(&connected);
        let writer_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    maybe_close = close_rx.recv() => {
                        if let Some((code, reason)) = maybe_close {
                            let _ = ws_sink
                                .send(TungMessage::Close(Some(CloseFrame {
                                    code: CloseCode::from(code),
                                    reason: reason.into(),
                                })))
                                .await;
                            let _ = ws_sink.close().await;
                        }
                        break;
                    }
                    maybe_frame = out_rx.recv() => {
                        let Some(frame) = maybe_frame else {
                            break;
                        };
                        if ws_sink
                            .send(TungMessage::Binary(frame.encode()))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            writer_connected.store(false, Ordering::SeqCst);
        });

        let r_pending = Arc::clone(&pending_rpcs);
        let r_streams = Arc::clone(&readonly_streams);
        let r_state = Arc::clone(&state);
        let r_connected = Arc::clone(&connected);
        let r_out_tx = out_tx.clone();
        let r_close_tx = close_tx;
        let r_profile = profile.clone();
        let r_bearer = bearer_token.clone();
        let r_tls = tls.clone();

        let reader_task = tokio::spawn(async move {
            let mut close_reason = DisconnectReason::TransportClosed("EOF".into());

            while let Some(msg) = ws_reader.next().await {
                match msg {
                    Ok(TungMessage::Binary(raw)) => {
                        let Ok(frame) = WireFrame::decode(&raw) else {
                            continue;
                        };
                        match frame {
                            WireFrame::Ping { timestamp_ms } => {
                                let _ = r_out_tx.send(WireFrame::Pong { timestamp_ms });
                            }
                            WireFrame::Pong { .. } => {}
                            WireFrame::PtyStdout {
                                session_id,
                                wire_seq,
                                pty_offset,
                                screen_gen,
                                payload,
                            } => {
                                if let Ok(mut st) = r_state.write() {
                                    if st.render_gate.active_session_id() == Some(session_id) {
                                        st.vt_screen.process(&payload);
                                    }
                                }
                                let _ = event_tx.send(NativeClientEvent::DisplayBytes {
                                    session_id,
                                    wire_seq,
                                    pty_offset,
                                    screen_gen,
                                    is_snapshot: false,
                                    cols: None,
                                    rows: None,
                                    payload,
                                });
                            }
                            WireFrame::ScreenSnapshot {
                                session_id,
                                wire_seq,
                                pty_offset,
                                screen_gen,
                                cols,
                                rows,
                                flags,
                                payload,
                            } => {
                                let decoded_payload = if flags.is_zstd_compressed() {
                                    match decompress_zstd_bounded(
                                        &payload,
                                        MAX_DISPLAY_PAYLOAD_BYTES,
                                    ) {
                                        Ok(bytes) => bytes,
                                        Err(_) => {
                                            let _ = r_close_tx.send((
                                                WS_CLOSE_PROTOCOL_VIOLATION,
                                                "invalid_zstd_snapshot",
                                            ));
                                            close_reason = DisconnectReason::ProtocolViolation(
                                                WS_CLOSE_PROTOCOL_VIOLATION,
                                            );
                                            break;
                                        }
                                    }
                                } else {
                                    payload
                                };
                                if let Ok(mut st) = r_state.write() {
                                    if st.render_gate.active_session_id() == Some(session_id) {
                                        st.vt_screen = vt100::Parser::new(rows, cols, 0);
                                        st.vt_screen.process(&decoded_payload);
                                    }
                                }
                                let _ = event_tx.send(NativeClientEvent::DisplayBytes {
                                    session_id,
                                    wire_seq,
                                    pty_offset,
                                    screen_gen,
                                    is_snapshot: true,
                                    cols: Some(cols),
                                    rows: Some(rows),
                                    payload: decoded_payload,
                                });
                            }
                            WireFrame::InputAck {
                                session_id,
                                client_input_id,
                                status,
                            } => {
                                let maybe_warn = r_state
                                    .write()
                                    .ok()
                                    .and_then(|mut st| {
                                        st.pending_inputs.on_ack(session_id, client_input_id, status)
                                    });
                                let _ = event_tx.send(NativeClientEvent::InputAck {
                                    session_id,
                                    client_input_id,
                                    status,
                                });
                                if let Some(warn) = maybe_warn {
                                    let _ = event_tx.send(NativeClientEvent::UnknownInputRaised(warn));
                                }
                            }
                            WireFrame::PluginReadonly {
                                stream_id,
                                flags,
                                payload,
                                ..
                            } => {
                                if let Ok(mut coll) = r_streams.lock() {
                                    coll.on_chunk(stream_id, &payload, flags.is_eof());
                                }
                            }
                            WireFrame::ControlRpc { json } => {
                                if let Ok(rpc_msg) = serde_json::from_str::<JsonRpcMessage>(&json) {
                                    match rpc_msg {
                                        JsonRpcMessage::Response(resp) => {
                                            if let JsonRpcId::Number(id) = resp.id {
                                                let waiter = r_pending
                                                    .lock()
                                                    .ok()
                                                    .and_then(|mut m| m.remove(&id));
                                                if let Some(tx) = waiter {
                                                    if let Some(err) = resp.error {
                                                        let _ = tx.send(Err((err.code, err.message)));
                                                    } else {
                                                        let _ = tx.send(Ok(resp
                                                            .result
                                                            .unwrap_or(serde_json::Value::Null)));
                                                    }
                                                }
                                            }
                                        }
                                        JsonRpcMessage::Notification(notif) => {
                                            handle_rpc_notification(
                                                &notif.method,
                                                notif.params,
                                                &r_state,
                                                &event_tx,
                                                &auto_renew,
                                                &r_profile,
                                                &r_bearer,
                                                &r_tls,
                                            );
                                        }
                                        JsonRpcMessage::Request(_) => {}
                                    }
                                }
                            }
                            WireFrame::PtyStdin { .. } | WireFrame::FlowAck { .. } => {}
                        }
                    }
                    Ok(TungMessage::Close(frame_opt)) => {
                        close_reason = match frame_opt {
                            Some(cf) => {
                                let code: u16 = cf.code.into();
                                match code {
                                    WS_CLOSE_DEVICE_REVOKED => DisconnectReason::DeviceRevoked,
                                    WS_CLOSE_SESSION_EXPIRED => DisconnectReason::SessionExpired,
                                    WS_CLOSE_PROTOCOL_VIOLATION => {
                                        DisconnectReason::ProtocolViolation(code)
                                    }
                                    1000 => DisconnectReason::CleanClose,
                                    other => DisconnectReason::ProtocolViolation(other),
                                }
                            }
                            None => DisconnectReason::CleanClose,
                        };
                        break;
                    }
                    Ok(TungMessage::Ping(_) | TungMessage::Pong(_) | TungMessage::Text(_) | TungMessage::Frame(_)) => {}
                    Err(err) => {
                        close_reason = DisconnectReason::TransportClosed(err.to_string());
                        break;
                    }
                }
            }

            r_connected.store(false, Ordering::SeqCst);

            // Fail any waiting RPC callers immediately
            if let Ok(mut pending) = r_pending.lock() {
                for (_, tx) in pending.drain() {
                    let _ = tx.send(Err((-32099, "connection closed".into())));
                }
            }

            // Record disconnect reason, wipe screen on 4401/4403, and raise UnknownInputWarning if any inputs were unacked (0 auto-resends!).
            let maybe_unknown = if let Ok(mut st) = r_state.write() {
                st.disconnect_reason = Some(close_reason.clone());
                match close_reason {
                    DisconnectReason::DeviceRevoked | DisconnectReason::SessionExpired => {
                        st.vt_screen = vt100::Parser::new(24, 80, 0);
                        st.render_gate.clear_all();
                    }
                    _ => {
                        st.render_gate.on_transient_disconnect();
                    }
                }
                st.pending_inputs.on_disconnect()
            } else {
                None
            };

            if let Some(warn) = maybe_unknown {
                let _ = event_tx.send(NativeClientEvent::UnknownInputRaised(warn));
            }
            let _ = event_tx.send(NativeClientEvent::Disconnected(close_reason));
        });

        Ok((
            Self {
                profile,
                bearer_token,
                out_tx,
                pending_rpcs,
                readonly_streams,
                state,
                connected,
                next_rpc_id: AtomicU64::new(1),
                next_input_id: AtomicU32::new(1),
                reader_task,
                writer_task,
            },
            event_rx,
        ))
    }

    pub fn profile(&self) -> &HostProfile {
        &self.profile
    }

    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }

    pub fn disconnect_reason(&self) -> Option<DisconnectReason> {
        self.state.read().ok().and_then(|s| s.disconnect_reason.clone())
    }

    pub fn unknown_input_warning(&self) -> Option<UnknownInputWarning> {
        self.state
            .read()
            .ok()
            .and_then(|s| s.pending_inputs.unknown_warning.clone())
    }

    pub fn auto_resend_attempts(&self) -> u64 {
        self.state
            .read()
            .ok()
            .map(|s| s.pending_inputs.auto_resend_attempts)
            .unwrap_or(0)
    }

    pub fn clear_unknown_input_warning(&self) {
        if let Ok(mut st) = self.state.write() {
            st.pending_inputs.clear_warning();
        }
    }

    pub fn activate_session(&self, session_id: Option<u32>) {
        if let Ok(mut st) = self.state.write() {
            if st.render_gate.activate_session(session_id) {
                st.vt_screen = vt100::Parser::new(24, 80, 0);
            }
        }
    }

    /// Confirms that display bytes up to `(wire_seq, pty_offset, screen_gen)` have been rendered
    /// to the local terminal/viewport, then transmits `0x04 FLOW_ACK` (`docs/03 §1.2, §2.2`).
    pub fn confirm_rendered(
        &self,
        session_id: u32,
        wire_seq: u64,
        pty_offset: u64,
        screen_gen: u64,
    ) -> bool {
        let accepted = if let Ok(mut st) = self.state.write() {
            if let Some(tok) = st.render_gate.begin_render(session_id, true) {
                st.render_gate
                    .complete_render(tok, wire_seq, pty_offset, screen_gen)
            } else {
                false
            }
        } else {
            false
        };
        if accepted {
            let _ = self.out_tx.send(WireFrame::FlowAck {
                session_id,
                acked_wire_bytes: wire_seq,
            });
        }
        accepted
    }

    pub fn can_input(&self, session_id: u32) -> bool {
        let ws_up = self.is_connected();
        self.state
            .read()
            .ok()
            .map(|st| {
                st.render_gate
                    .can_input_for_session(ws_up, st.sessions.get(&session_id))
            })
            .unwrap_or(false)
    }

    pub fn session_summary(&self, session_id: u32) -> Option<SessionSummary> {
        self.state
            .read()
            .ok()
            .and_then(|st| st.sessions.get(&session_id).cloned())
    }

    /// Returns a plaintext snapshot of the in-memory `vt100` shadow screen (NEVER written to disk).
    pub fn shadow_screen_contents(&self) -> String {
        self.state
            .read()
            .map(|st| st.vt_screen.screen().contents())
            .unwrap_or_default()
    }

    /// Sends manual `0x02 PTY_STDIN` ONLY when write lease is held AND latest snapshot is rendered.
    pub fn send_input(
        &self,
        session_id: u32,
        mode: InputMode,
        payload: Vec<u8>,
    ) -> Result<u32, NativeClientError> {
        if !self.is_connected() {
            return Err(NativeClientError::Disconnected("WebSocket closed".into()));
        }
        let lease_epoch = {
            let st = self.state.read().expect("state lock poisoned");
            let sess = st
                .sessions
                .get(&session_id)
                .ok_or(NativeClientError::NotWriter(session_id))?;
            if !sess.write_lease.you_are_writer {
                return Err(NativeClientError::NotWriter(session_id));
            }
            if !st.render_gate.can_input_for_session(true, Some(sess)) {
                return Err(NativeClientError::SyncPendingBarrier);
            }
            sess.write_lease.lease_epoch
        };

        self.send_input_with_epoch(session_id, lease_epoch, mode, payload)
    }

    /// Low-level `0x02 PTY_STDIN` sender bypassing the client-side `NativeRenderGate` check so
    /// acceptance tests can verify the daemon's hard `0x05(RejectedSyncPending)` server barrier.
    pub fn send_input_bypassing_local_gate(
        &self,
        session_id: u32,
        lease_epoch: u64,
        mode: InputMode,
        payload: Vec<u8>,
    ) -> Result<u32, NativeClientError> {
        self.send_input_with_epoch(session_id, lease_epoch, mode, payload)
    }

    fn send_input_with_epoch(
        &self,
        session_id: u32,
        lease_epoch: u64,
        mode: InputMode,
        payload: Vec<u8>,
    ) -> Result<u32, NativeClientError> {
        let input_id = self.next_input_id.fetch_add(1, Ordering::Relaxed);
        let byte_len = payload.len();
        if let Ok(mut st) = self.state.write() {
            st.pending_inputs.record_sent(session_id, input_id, byte_len);
        }
        self.out_tx
            .send(WireFrame::PtyStdin {
                session_id,
                lease_epoch,
                client_input_id: input_id,
                input_mode: mode,
                payload,
            })
            .map_err(|_| NativeClientError::Disconnected("writer channel closed".into()))?;
        Ok(input_id)
    }

    pub fn send_ping(&self, timestamp_ms: u64) -> Result<(), NativeClientError> {
        self.out_tx
            .send(WireFrame::Ping { timestamp_ms })
            .map_err(|_| NativeClientError::Disconnected("writer channel closed".into()))
    }

    /// Proactively renews the active native bearer session using `keystore` without dropping WS.
    pub async fn renew_session(
        &self,
        tls: NativeTlsConfig,
        keystore: &dyn NativeKeystore,
    ) -> Result<u64, NativeClientError> {
        let auth = NativeAuthClient::from_profile(&self.profile, tls);
        let resp = auth
            .renew(&self.profile, &self.bearer_token, keystore)
            .await?;
        Ok(resp.session_expires_at_ms)
    }

    /// Gracefully closes the WebSocket connection and wipes the local screen mirror.
    pub fn close(self) {
        drop(self);
    }

    // === Wire Protocol v1 Control RPC Methods ===

    pub async fn rpc_call<P: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        params: P,
    ) -> Result<R, NativeClientError> {
        if !self.is_connected() {
            return Err(NativeClientError::Disconnected("WebSocket closed".into()));
        }
        let id = self.next_rpc_id.fetch_add(1, Ordering::Relaxed);
        let req = JsonRpcRequest::new(
            JsonRpcId::Number(id),
            method,
            serde_json::to_value(params).map_err(|e| NativeClientError::Json(e.to_string()))?,
        );
        let json =
            serde_json::to_string(&req).map_err(|e| NativeClientError::Json(e.to_string()))?;

        let (tx, rx) = oneshot::channel();
        self.pending_rpcs
            .lock()
            .expect("pending_rpcs lock poisoned")
            .insert(id, tx);

        if self.out_tx.send(WireFrame::ControlRpc { json }).is_err() {
            self.pending_rpcs
                .lock()
                .expect("pending_rpcs lock poisoned")
                .remove(&id);
            return Err(NativeClientError::Disconnected("writer closed".into()));
        }

        let res = tokio::time::timeout(DEFAULT_RPC_TIMEOUT, rx)
            .await
            .map_err(|_| {
                if let Ok(mut m) = self.pending_rpcs.lock() {
                    m.remove(&id);
                }
                NativeClientError::RpcTimeout(method.to_owned())
            })?
            .map_err(|_| NativeClientError::Disconnected("RPC channel dropped".into()))?;

        match res {
            Ok(val) => serde_json::from_value(val)
                .map_err(|e| NativeClientError::Json(format!("{method}: {e}"))),
            Err((code, message)) => Err(NativeClientError::RpcError {
                method: method.to_owned(),
                code,
                message,
            }),
        }
    }

    pub async fn catalog_list(&self) -> Result<CatalogListResult, NativeClientError> {
        self.rpc_call("catalog.list", serde_json::json!({})).await
    }

    pub async fn session_list(&self) -> Result<SessionListResult, NativeClientError> {
        let res: SessionListResult = self.rpc_call("session.list", serde_json::json!({})).await?;
        if let Ok(mut st) = self.state.write() {
            for s in &res.sessions {
                st.sessions.insert(s.session_id, s.clone());
            }
        }
        Ok(res)
    }

    pub async fn session_create(
        &self,
        workspace_id: &str,
        tool_id: &str,
        cols: u16,
        rows: u16,
    ) -> Result<SessionCreateResult, NativeClientError> {
        let res: SessionCreateResult = self
            .rpc_call(
                "session.create",
                SessionCreateParams {
                    workspace_id: workspace_id.to_owned(),
                    tool_id: tool_id.to_owned(),
                    cols,
                    rows,
                },
            )
            .await?;
        if let Ok(mut st) = self.state.write() {
            st.sessions
                .insert(res.session.session_id, res.session.clone());
        }
        Ok(res)
    }

    pub async fn session_attach(
        &self,
        session_id: u32,
        view_cols: Option<u16>,
        view_rows: Option<u16>,
    ) -> Result<SessionAttachResult, NativeClientError> {
        self.activate_session(Some(session_id));
        let (last_pty_offset, last_screen_gen) = self
            .state
            .read()
            .map(|st| st.render_gate.last_rendered_position(session_id))
            .unwrap_or((None, None));
        let res: SessionAttachResult = self
            .rpc_call(
                "session.attach",
                SessionAttachParams {
                    session_id,
                    last_seen_pty_offset: last_pty_offset,
                    last_seen_screen_gen: last_screen_gen,
                    view_cols,
                    view_rows,
                    accept_zstd: true,
                },
            )
            .await?;
        if let Ok(mut st) = self.state.write() {
            st.sessions
                .insert(res.session.session_id, res.session.clone());
        }
        Ok(res)
    }

    pub async fn session_detach(&self, session_id: u32) -> Result<(), NativeClientError> {
        let _: serde_json::Value = self
            .rpc_call("session.detach", SessionDetachParams { session_id })
            .await?;
        if let Ok(mut st) = self.state.write() {
            if st.render_gate.active_session_id() == Some(session_id) {
                st.render_gate.activate_session(None);
                st.vt_screen = vt100::Parser::new(24, 80, 0);
            }
        }
        Ok(())
    }

    pub async fn session_acquire_write(
        &self,
        session_id: u32,
        cols: u16,
        rows: u16,
    ) -> Result<SessionAcquireWriteResult, NativeClientError> {
        let res: SessionAcquireWriteResult = self
            .rpc_call(
                "session.acquire_write",
                SessionAcquireWriteParams {
                    session_id,
                    cols,
                    rows,
                    accept_zstd: true,
                },
            )
            .await?;
        if let Ok(mut st) = self.state.write() {
            if let Some(sess) = st.sessions.get_mut(&session_id) {
                sess.write_lease.lease_epoch = res.lease_epoch;
                sess.write_lease.has_active_writer = true;
                sess.write_lease.you_are_writer = true;
                sess.write_lease.writer_ready =
                    res.writer_state == mlca_protocol::WriterStateWire::Ready;
            }
        }
        Ok(res)
    }

    pub async fn session_release_write(&self, session_id: u32) -> Result<(), NativeClientError> {
        let _: serde_json::Value = self
            .rpc_call("session.release_write", SessionReleaseWriteParams { session_id })
            .await?;
        if let Ok(mut st) = self.state.write() {
            if let Some(sess) = st.sessions.get_mut(&session_id) {
                sess.write_lease.you_are_writer = false;
                sess.write_lease.writer_ready = false;
            }
        }
        Ok(())
    }

    pub async fn session_resize(
        &self,
        session_id: u32,
        lease_epoch: u64,
        cols: u16,
        rows: u16,
    ) -> Result<SessionResizeResult, NativeClientError> {
        let res: SessionResizeResult = self
            .rpc_call(
                "session.resize",
                SessionResizeParams {
                    session_id,
                    lease_epoch,
                    cols,
                    rows,
                    pixel_w: 0,
                    pixel_h: 0,
                },
            )
            .await?;
        if let Ok(mut st) = self.state.write() {
            if let Some(sess) = st.sessions.get_mut(&session_id) {
                sess.cols = res.cols;
                sess.rows = res.rows;
                sess.screen_gen = res.screen_gen;
                sess.write_lease.writer_ready =
                    res.writer_state == mlca_protocol::WriterStateWire::Ready;
            }
        }
        Ok(res)
    }

    pub async fn session_close(&self, session_id: u32) -> Result<(), NativeClientError> {
        let _: serde_json::Value = self
            .rpc_call("session.close", SessionCloseParams { session_id })
            .await?;
        if let Ok(mut st) = self.state.write() {
            st.sessions.remove(&session_id);
        }
        Ok(())
    }

    // === Stage 3 Extension Helpers (Transcript / Single-Window / Sandboxed Plugins) ===

    pub async fn transcript_list(
        &self,
        workspace_id: &str,
    ) -> Result<TranscriptListResult, NativeClientError> {
        self.rpc_call(
            "transcript.list",
            TranscriptListParams {
                workspace_id: workspace_id.to_owned(),
            },
        )
        .await
    }

    pub async fn transcript_read(
        &self,
        workspace_id: &str,
        relative_path: &str,
        byte_offset: Option<u64>,
        max_bytes: Option<usize>,
    ) -> Result<(TranscriptReadResult, Vec<u8>), NativeClientError> {
        let res: TranscriptReadResult = self
            .rpc_call(
                "transcript.read",
                TranscriptReadParams {
                    workspace_id: workspace_id.to_owned(),
                    relative_path: relative_path.to_owned(),
                    byte_offset: byte_offset.unwrap_or(0),
                    max_bytes,
                },
            )
            .await?;
        let data = self.collect_readonly_stream(res.stream_id).await?;
        Ok((res, data))
    }

    pub async fn window_status(
        &self,
        workspace_id: &str,
    ) -> Result<WindowStatusResult, NativeClientError> {
        self.rpc_call(
            "window.status",
            WindowStatusParams {
                workspace_id: workspace_id.to_owned(),
            },
        )
        .await
    }

    pub async fn window_capture(
        &self,
        workspace_id: &str,
    ) -> Result<(WindowCaptureResult, Vec<u8>), NativeClientError> {
        let res: WindowCaptureResult = self
            .rpc_call(
                "window.capture",
                WindowCaptureParams {
                    workspace_id: workspace_id.to_owned(),
                },
            )
            .await?;
        let data = self.collect_readonly_stream(res.stream_id).await?;
        Ok((res, data))
    }

    pub async fn window_clipboard(
        &self,
        workspace_id: &str,
        text: &str,
    ) -> Result<(), NativeClientError> {
        let _: serde_json::Value = self
            .rpc_call(
                "window.clipboard",
                WindowClipboardParams {
                    workspace_id: workspace_id.to_owned(),
                    text: text.to_owned(),
                },
            )
            .await?;
        Ok(())
    }

    pub async fn window_click(
        &self,
        workspace_id: &str,
        rel_x: f64,
        rel_y: f64,
        button: WindowClickButton,
    ) -> Result<(), NativeClientError> {
        let _: serde_json::Value = self
            .rpc_call(
                "window.click",
                WindowClickParams {
                    workspace_id: workspace_id.to_owned(),
                    rel_x,
                    rel_y,
                    button,
                },
            )
            .await?;
        Ok(())
    }

    pub async fn plugin_list(
        &self,
        workspace_id: &str,
    ) -> Result<PluginListResult, NativeClientError> {
        self.rpc_call(
            "plugin.list",
            PluginListParams {
                workspace_id: workspace_id.to_owned(),
            },
        )
        .await
    }

    pub async fn plugin_run(
        &self,
        workspace_id: &str,
        plugin_id: &str,
        action: Option<String>,
        input: serde_json::Value,
    ) -> Result<(PluginRunResult, Vec<u8>), NativeClientError> {
        let res: PluginRunResult = self
            .rpc_call(
                "plugin.run",
                PluginRunParams {
                    workspace_id: workspace_id.to_owned(),
                    plugin_id: plugin_id.to_owned(),
                    action,
                    input,
                },
            )
            .await?;
        let data = self.collect_readonly_stream(res.stream_id).await?;
        Ok((res, data))
    }

    async fn collect_readonly_stream(&self, stream_id: u32) -> Result<Vec<u8>, NativeClientError> {
        let rx = self
            .readonly_streams
            .lock()
            .expect("readonly_streams lock poisoned")
            .register_waiter(stream_id);
        tokio::time::timeout(DEFAULT_RPC_TIMEOUT, rx)
            .await
            .map_err(|_| NativeClientError::RpcTimeout(format!("0x20 stream #{stream_id}")))?
            .map_err(|_| NativeClientError::Disconnected("0x20 stream aborted".into()))
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_rpc_notification(
    method: &str,
    params: serde_json::Value,
    state: &Arc<RwLock<SharedClientState>>,
    event_tx: &mpsc::UnboundedSender<NativeClientEvent>,
    auto_renew: &AutoRenewPolicy,
    profile: &HostProfile,
    bearer: &Zeroizing<String>,
    tls: &NativeTlsConfig,
) {
    match method {
        "session.updated" => {
            if let Ok(p) = serde_json::from_value::<SessionUpdatedParams>(params) {
                if let Ok(mut st) = state.write() {
                    st.sessions.insert(p.session.session_id, p.session.clone());
                }
                let _ = event_tx.send(NativeClientEvent::SessionUpdated(p.session));
            }
        }
        "session.detached" => {
            if let Ok(p) = serde_json::from_value::<SessionDetachedParams>(params) {
                if let Ok(mut st) = state.write() {
                    if st.render_gate.active_session_id() == Some(p.session_id) {
                        st.render_gate.activate_session(None);
                        st.vt_screen = vt100::Parser::new(24, 80, 0);
                    }
                }
                let _ = event_tx.send(NativeClientEvent::SessionDetached {
                    session_id: p.session_id,
                    reason: p.reason,
                });
            }
        }
        "session.closed" => {
            if let Ok(p) = serde_json::from_value::<SessionClosedParams>(params) {
                if let Ok(mut st) = state.write() {
                    st.sessions.remove(&p.session_id);
                    if st.render_gate.active_session_id() == Some(p.session_id) {
                        st.render_gate.activate_session(None);
                        st.vt_screen = vt100::Parser::new(24, 80, 0);
                    }
                }
                let _ = event_tx.send(NativeClientEvent::SessionClosed {
                    session_id: p.session_id,
                    workspace_id: p.workspace_id,
                });
            }
        }
        "session.write_lease_changed" => {
            if let Ok(p) = serde_json::from_value::<WriteLeaseChangedParams>(params) {
                if let Ok(mut st) = state.write() {
                    if let Some(sess) = st.sessions.get_mut(&p.session_id) {
                        sess.write_lease.lease_epoch = p.lease_epoch;
                        sess.write_lease.has_active_writer = p.has_active_writer;
                        sess.write_lease.you_are_writer = p.you_are_writer;
                        sess.write_lease.writer_ready = p.writer_ready;
                    }
                }
                let _ = event_tx.send(NativeClientEvent::WriteLeaseChanged(p));
            }
        }
        "catalog.updated" => {
            if let Ok(cat) = serde_json::from_value::<CatalogListResult>(params) {
                let _ = event_tx.send(NativeClientEvent::CatalogUpdated(cat));
            }
        }
        "auth.expiring_soon" => {
            if let Ok(p) = serde_json::from_value::<AuthExpiringSoonParams>(params) {
                let _ = event_tx.send(NativeClientEvent::AuthExpiringSoon {
                    expires_in_secs: p.expires_in_secs,
                });
                if let AutoRenewPolicy::AutoWithKeystore(ks) = auto_renew {
                    let ks = Arc::clone(ks);
                    let prof = profile.clone();
                    let tok = bearer.clone();
                    let tls_c = tls.clone();
                    tokio::spawn(async move {
                        let auth = NativeAuthClient::from_profile(&prof, tls_c);
                        let _ = auth.renew(&prof, &tok, ks.as_ref()).await;
                    });
                }
            }
        }
        "auth.session_updated" => {
            if let Ok(p) = serde_json::from_value::<AuthSessionUpdatedParams>(params) {
                let _ = event_tx.send(NativeClientEvent::AuthSessionUpdated {
                    session_expires_at_ms: p.session_expires_at_ms,
                });
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mlca_protocol::{AttentionHint, WriteLeaseInfo};

    fn sample_session(id: u32, screen_gen: u64, writer: bool, ready: bool) -> SessionSummary {
        SessionSummary {
            session_id: id,
            workspace_id: "ws-1".into(),
            tool_id: "codex".into(),
            title: "Codex".into(),
            cols: 80,
            rows: 24,
            screen_gen,
            created_at_unix_ms: 1,
            state: SessionState::Active,
            exit_code: None,
            attention_hint: AttentionHint::None,
            write_lease: WriteLeaseInfo {
                lease_epoch: 1,
                has_active_writer: writer,
                you_are_writer: writer,
                writer_ready: ready,
                you_can_acquire: true,
            },
        }
    }

    #[test]
    fn native_render_gate_enforces_snapshot_screen_gen_barrier() {
        let mut gate = NativeRenderGate::new();
        gate.activate_session(Some(1));

        // Even if server marks writer_ready=true, unrendered screen_gen=2 MUST block input locally!
        let sess_gen2 = sample_session(1, 2, true, true);
        assert!(!gate.can_input_for_session(true, Some(&sess_gen2)));

        // Rendering gen=1 is still insufficient for gen=2
        let tok1 = gate.begin_render(1, true).unwrap();
        assert!(gate.complete_render(tok1, 100, 100, 1));
        assert!(!gate.can_input_for_session(true, Some(&sess_gen2)));

        // Rendering gen=2 unlocks local input
        let tok2 = gate.begin_render(1, true).unwrap();
        assert!(gate.complete_render(tok2, 250, 100, 2));
        assert!(gate.can_input_for_session(true, Some(&sess_gen2)));

        // Switching sessions invalidates pending render tokens and clears stale rendered state
        let stale_tok = gate.begin_render(1, true).unwrap();
        gate.activate_session(Some(2));
        assert!(!gate.complete_render(stale_tok, 300, 200, 3));
    }

    #[test]
    fn pending_input_tracker_raises_unknown_warning_with_zero_resends() {
        let mut tracker = PendingInputTracker::default();
        tracker.record_sent(1, 42, 12);
        let warn = tracker.on_disconnect().unwrap();
        assert_eq!(warn.session_id, 1);
        assert_eq!(warn.unacked_input_ids, vec![42]);
        assert_eq!(warn.total_bytes, 12);
        assert_eq!(tracker.auto_resend_attempts, 0);
    }
}
