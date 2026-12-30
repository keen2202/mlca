use axum::extract::ws::{CloseFrame, Message, WebSocket};
use futures_util::{SinkExt, StreamExt};
use mlca_adapter_readonly_transcript::{ReadonlyTranscriptAdapter, TranscriptError};
use mlca_authn_web::http::{BoxWsFuture, WsUpgradeHandler};
use mlca_authn_web::TailscaleClient;
use mlca_authz::{
    now_unix_ms, ActiveConnectionGuard, AuthzError, ConnectionControlEvent, UnifiedAuthRegistry,
};
use mlca_plugin_sandbox::{ExternalPluginHost, PluginHostError};
use mlca_protocol::rpc::error_codes;
use mlca_protocol::{
    AuthExpiringSoonParams, AuthSessionUpdatedParams, CatalogListResult, ExitNodeWarning,
    InputAckStatus, JsonRpcError, JsonRpcId, JsonRpcNotification, JsonRpcRequest, JsonRpcResponse,
    MlcaConfig, OkResult, PluginListParams, PluginListResult, PluginRunParams,
    SessionAcquireWriteParams, SessionAcquireWriteResult, SessionAttachParams, SessionAttachResult,
    SessionCloseParams, SessionClosedParams, SessionCreateParams, SessionCreateResult,
    SessionDetachParams, SessionDetachedParams, SessionListResult, SessionReleaseWriteParams,
    SessionResizeParams, SessionResizeResult, TranscriptListParams, TranscriptListResult,
    TranscriptReadParams, WindowCaptureParams, WindowClickParams, WindowClipboardParams,
    WindowStatusParams, WindowStatusResult, WireFrame, WorkspacePerm, WS_CLOSE_DEVICE_REVOKED,
    WS_CLOSE_PROTOCOL_VIOLATION, WS_CLOSE_SESSION_EXPIRED,
};
use mlca_pty::{SessionError, SessionEvent, SessionManager};
use mlca_stream_single_window::{SingleWindowController, WindowStreamError};
use std::borrow::Cow;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tracing::{debug, warn};

const EXPIRING_SOON_LEAD_MS: u64 = 300_000;
const EXPIRING_SOON_MIN_INTERVAL: Duration = Duration::from_secs(30);
const SESSION_EXPIRY_PUSH_DELTA_MS: u64 = 30_000;

/// Production WebSocket session handler wiring authenticated connections to `SessionManager`.
pub struct MlcaWsHandler {
    pub config: Arc<MlcaConfig>,
    pub auth_registry: Arc<UnifiedAuthRegistry>,
    pub tailscale: Arc<dyn TailscaleClient>,
    pub session_manager: Arc<SessionManager>,
    /// `None` when `extensions.readonly_transcript_adapter = false` (cold zero-overhead default).
    pub transcript_adapter: Option<Arc<ReadonlyTranscriptAdapter>>,
    /// `None` when `extensions.single_window_preview = false` (cold zero-overhead default).
    pub window_controller: Option<Arc<SingleWindowController>>,
    /// `None` when `extensions.external_third_party_plugins = false` (cold zero-overhead default).
    pub plugin_host: Option<Arc<ExternalPluginHost>>,
}

impl WsUpgradeHandler for MlcaWsHandler {
    fn handle_ws(&self, conn: ActiveConnectionGuard, socket: WebSocket) -> BoxWsFuture {
        let config = Arc::clone(&self.config);
        let auth_registry = Arc::clone(&self.auth_registry);
        let tailscale = Arc::clone(&self.tailscale);
        let session_manager = Arc::clone(&self.session_manager);
        let transcript_adapter = self.transcript_adapter.clone();
        let window_controller = self.window_controller.clone();
        let plugin_host = self.plugin_host.clone();

        Box::pin(async move {
            run_ws_connection(
                config,
                auth_registry,
                tailscale,
                session_manager,
                transcript_adapter,
                window_controller,
                plugin_host,
                conn,
                socket,
            )
            .await;
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_ws_connection(
    config: Arc<MlcaConfig>,
    auth_registry: Arc<UnifiedAuthRegistry>,
    tailscale: Arc<dyn TailscaleClient>,
    session_manager: Arc<SessionManager>,
    transcript_adapter: Option<Arc<ReadonlyTranscriptAdapter>>,
    window_controller: Option<Arc<SingleWindowController>>,
    plugin_host: Option<Arc<ExternalPluginHost>>,
    mut conn: ActiveConnectionGuard,
    socket: WebSocket,
) {
    let conn_id = conn.conn_id;
    let sid_hash = conn.sid_hash;
    let device_id = conn.device_id.clone();

    let (mut ws_sink, mut ws_stream) = socket.split();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<WireFrame>();

    let mut deadline_ms = conn.deadline_unix_ms;
    let mut last_pushed_deadline_ms = deadline_ms;
    let mut warned_for_deadline_ms: u64 = 0;
    let mut last_warn_sent_at: Option<Instant> = None;
    // Activated once this client queries `session.list` / `catalog.list` so console UIs receive
    // real-time workspace-filtered session creation, closure, and background weak-hint pushes.
    let mut session_events_rx: Option<tokio::sync::broadcast::Receiver<SessionEvent>> = None;

    let close_reason: Option<(u16, &'static str)> = loop {
        let now = now_unix_ms();
        if now >= deadline_ms {
            auth_registry.expire_session_by_hash(sid_hash);
            break Some((WS_CLOSE_SESSION_EXPIRED, "session_expired"));
        }

        let remaining_ms = deadline_ms.saturating_sub(now);
        let expiry_sleep = tokio::time::sleep(Duration::from_millis(remaining_ms));
        tokio::pin!(expiry_sleep);

        let recently_warned = last_warn_sent_at
            .map(|t| t.elapsed() < EXPIRING_SOON_MIN_INTERVAL)
            .unwrap_or(false);
        let should_schedule_warn = warned_for_deadline_ms != deadline_ms && !recently_warned;
        let warn_wait_ms = if !should_schedule_warn {
            u64::MAX
        } else if remaining_ms <= EXPIRING_SOON_LEAD_MS {
            0
        } else {
            remaining_ms - EXPIRING_SOON_LEAD_MS
        };
        let warn_sleep = async {
            if warn_wait_ms == u64::MAX {
                std::future::pending::<()>().await;
            } else {
                tokio::time::sleep(Duration::from_millis(warn_wait_ms)).await;
            }
        };
        tokio::pin!(warn_sleep);

        tokio::select! {
            biased;

            // 1. Real-time control events from UnifiedAuthRegistry (revocation, logout, reassert, perm updates)
            ctrl = conn.control_rx.recv() => {
                match ctrl {
                    Some(ConnectionControlEvent::DeviceRevoked) => {
                        break Some((WS_CLOSE_DEVICE_REVOKED, "device_revoked"));
                    }
                    Some(ConnectionControlEvent::SessionExpired) => {
                        break Some((WS_CLOSE_SESSION_EXPIRED, "session_expired"));
                    }
                    Some(ConnectionControlEvent::SessionDeadlineUpdated {
                        new_deadline_unix_ms,
                        explicit_renewal,
                    }) => {
                        let extended_past_warn =
                            new_deadline_unix_ms.saturating_sub(now_unix_ms()) > EXPIRING_SOON_LEAD_MS;
                        // Reset warning cooldown only when session was meaningfully extended beyond the warn window.
                        if extended_past_warn {
                            last_warn_sent_at = None;
                        }
                        deadline_ms = new_deadline_unix_ms;
                        // Always push immediately on explicit cryptographic reassert/renewal;
                        // throttle background keystroke-sliding pushes to avoid spam.
                        if explicit_renewal
                            || deadline_ms >= last_pushed_deadline_ms.saturating_add(SESSION_EXPIRY_PUSH_DELTA_MS)
                            || (warned_for_deadline_ms != 0 && extended_past_warn)
                        {
                            last_pushed_deadline_ms = deadline_ms;
                            let notif = JsonRpcNotification::new(
                                "auth.session_updated",
                                serde_json::to_value(AuthSessionUpdatedParams {
                                    session_expires_at_ms: deadline_ms,
                                }).unwrap_or_default(),
                            );
                            if let Ok(json) = serde_json::to_string(&notif) {
                                let _ = out_tx.send(WireFrame::ControlRpc { json });
                            }
                        }
                    }
                    Some(ConnectionControlEvent::PermissionsUpdated { allowed_workspaces, perms }) => {
                        let detached_ids = session_manager
                            .enforce_updated_permissions(conn_id, &allowed_workspaces, &perms)
                            .await;
                        for sid in detached_ids {
                            let notif = JsonRpcNotification::new(
                                "session.detached",
                                serde_json::to_value(SessionDetachedParams {
                                    session_id: sid,
                                    reason: "workspace_permission_revoked".into(),
                                }).unwrap_or_default(),
                            );
                            if let Ok(json) = serde_json::to_string(&notif) {
                                let _ = out_tx.send(WireFrame::ControlRpc { json });
                            }
                        }
                        if let Ok(authz) = auth_registry.check_session_live(sid_hash, &device_id) {
                            let exit_node_warning = resolve_exit_node_warning(&config, &tailscale).await;
                            let catalog_res = build_catalog_list_result(
                                &config,
                                &auth_registry,
                                &authz,
                                exit_node_warning,
                            );
                            let notif = JsonRpcNotification::new(
                                "catalog.updated",
                                serde_json::to_value(catalog_res).unwrap_or_default(),
                            );
                            if let Ok(json) = serde_json::to_string(&notif) {
                                let _ = out_tx.send(WireFrame::ControlRpc { json });
                            }
                        }
                    }
                    None => {
                        break Some((WS_CLOSE_DEVICE_REVOKED, "device_revoked"));
                    }
                }
            }

            // 2. Hard session expiry timer (`docs/02 §3.3`)
            _ = &mut expiry_sleep => {
                auth_registry.expire_session_by_hash(sid_hash);
                break Some((WS_CLOSE_SESSION_EXPIRED, "session_expired"));
            }

            // 3. Proactive `auth.expiring_soon` push notification (`docs/02 §3.2`)
            _ = &mut warn_sleep => {
                warned_for_deadline_ms = deadline_ms;
                last_warn_sent_at = Some(Instant::now());
                let left_secs = deadline_ms.saturating_sub(now_unix_ms()) / 1000;
                let notif = JsonRpcNotification::new(
                    "auth.expiring_soon",
                    serde_json::to_value(AuthExpiringSoonParams {
                        expires_in_secs: left_secs,
                    }).unwrap_or_default(),
                );
                if let Ok(json) = serde_json::to_string(&notif) {
                    let _ = out_tx.send(WireFrame::ControlRpc { json });
                }
            }

            // 4. Outgoing wire frames from PTY readers / writer ACKs / RPC replies
            Some(frame) = out_rx.recv() => {
                let encoded = frame.encode();
                if ws_sink.send(Message::Binary(encoded)).await.is_err() {
                    break None;
                }
            }

            // 4b. Workspace-scoped real-time session lifecycle & background weak-hint events
            ev = async {
                match session_events_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match ev {
                    Ok(SessionEvent::Updated { session_id, workspace_id }) => {
                        if let Ok(authz) = auth_registry.authorize_workspace(
                            sid_hash,
                            &device_id,
                            &workspace_id,
                            WorkspacePerm::View,
                        ) {
                            if let Some(sess) = session_manager.get(session_id) {
                                let can_write = authz.perms.contains(&WorkspacePerm::Write);
                                if let Some(summary) = sess.summary_if_not_subscribed(conn_id, can_write) {
                                    let notif = JsonRpcNotification::new(
                                        "session.updated",
                                        serde_json::json!({ "session": summary }),
                                    );
                                    if let Ok(json) = serde_json::to_string(&notif) {
                                        let _ = out_tx.send(WireFrame::ControlRpc { json });
                                    }
                                }
                            }
                        }
                    }
                    Ok(SessionEvent::Closed {
                        session_id,
                        workspace_id,
                        ..
                    }) => {
                        if auth_registry
                            .authorize_workspace(
                                sid_hash,
                                &device_id,
                                &workspace_id,
                                WorkspacePerm::View,
                            )
                            .is_ok()
                        {
                            let notif = JsonRpcNotification::new(
                                "session.closed",
                                serde_json::to_value(SessionClosedParams {
                                    session_id,
                                    workspace_id,
                                }).unwrap_or_default(),
                            );
                            if let Ok(json) = serde_json::to_string(&notif) {
                                let _ = out_tx.send(WireFrame::ControlRpc { json });
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        session_events_rx = None;
                    }
                }
            }

            // 5. Incoming client WebSocket binary frames
            incoming = ws_stream.next() => {
                match incoming {
                    Some(Ok(Message::Binary(data))) => {
                        let frame = match WireFrame::decode(&data) {
                            Ok(f) => f,
                            Err(err) => {
                                warn!(conn_id, error = %err, "protocol frame decode violation");
                                break Some((WS_CLOSE_PROTOCOL_VIOLATION, "protocol_or_ticket_violation"));
                            }
                        };
                        match frame {
                            WireFrame::Ping { timestamp_ms } => {
                                let _ = out_tx.send(WireFrame::Pong { timestamp_ms });
                            }
                            WireFrame::Pong { .. } => {}
                            WireFrame::FlowAck { session_id, acked_wire_bytes } => {
                                match auth_registry.check_session_live(sid_hash, &device_id) {
                                    Ok(_) => {}
                                    Err(AuthzError::DeviceNotFound(_)) => {
                                        break Some((WS_CLOSE_DEVICE_REVOKED, "device_revoked"));
                                    }
                                    Err(_) => {
                                        break Some((WS_CLOSE_SESSION_EXPIRED, "session_expired"));
                                    }
                                }
                                if let Some(sess) = session_manager.get(session_id) {
                                    sess.on_flow_ack(conn_id, acked_wire_bytes);
                                }
                            }
                            WireFrame::PtyStdin {
                                session_id,
                                lease_epoch,
                                client_input_id,
                                input_mode,
                                payload,
                            } => {
                                // Mandatory synchronous liveness check BEFORE every PTY_STDIN (`docs/02 §3.3`)!
                                match auth_registry.check_session_live(sid_hash, &device_id) {
                                    Ok(_) => {}
                                    Err(AuthzError::DeviceNotFound(_)) => {
                                        break Some((WS_CLOSE_DEVICE_REVOKED, "device_revoked"));
                                    }
                                    Err(_) => {
                                        break Some((WS_CLOSE_SESSION_EXPIRED, "session_expired"));
                                    }
                                }
                                if let Some(new_dl) = auth_registry.touch_activity(sid_hash) {
                                    deadline_ms = new_dl;
                                }
                                if let Some(sess) = session_manager.get(session_id) {
                                    sess.submit_stdin(
                                        conn_id,
                                        device_id.clone(),
                                        sid_hash,
                                        lease_epoch,
                                        client_input_id,
                                        input_mode,
                                        payload,
                                        out_tx.clone(),
                                    );
                                } else {
                                    let _ = out_tx.send(WireFrame::InputAck {
                                        session_id,
                                        client_input_id,
                                        status: InputAckStatus::RejectedSessionDead,
                                    });
                                }
                            }
                            WireFrame::ControlRpc { json } => {
                                // Mandatory synchronous liveness check BEFORE every CONTROL_RPC (`docs/02 §3.3`)!
                                match auth_registry.check_session_live(sid_hash, &device_id) {
                                    Ok(_) => {}
                                    Err(AuthzError::DeviceNotFound(_)) => {
                                        break Some((WS_CLOSE_DEVICE_REVOKED, "device_revoked"));
                                    }
                                    Err(_) => {
                                        break Some((WS_CLOSE_SESSION_EXPIRED, "session_expired"));
                                    }
                                }
                                if let Some(new_dl) = auth_registry.touch_activity(sid_hash) {
                                    deadline_ms = new_dl;
                                }
                                let (resp, enable_session_events) = handle_rpc_json(
                                    &config,
                                    &auth_registry,
                                    &tailscale,
                                    &session_manager,
                                    transcript_adapter.as_ref(),
                                    window_controller.as_ref(),
                                    plugin_host.as_ref(),
                                    conn_id,
                                    sid_hash,
                                    &device_id,
                                    &out_tx,
                                    &json,
                                )
                                .await;
                                if enable_session_events && session_events_rx.is_none() {
                                    session_events_rx = Some(session_manager.subscribe_events());
                                }
                                if let Some(resp_frame) = resp {
                                    let _ = out_tx.send(resp_frame);
                                }
                            }
                            WireFrame::PtyStdout { .. }
                            | WireFrame::ScreenSnapshot { .. }
                            | WireFrame::InputAck { .. }
                            | WireFrame::PluginReadonly { .. } => {
                                // Server-only frame types sent by client -> protocol violation
                                break Some((WS_CLOSE_PROTOCOL_VIOLATION, "protocol_or_ticket_violation"));
                            }
                        }
                    }
                    Some(Ok(Message::Ping(p))) => {
                        let _ = ws_sink.send(Message::Pong(p)).await;
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(_))) | None => {
                        break None;
                    }
                    Some(Ok(Message::Text(_))) => {
                        break Some((WS_CLOSE_PROTOCOL_VIOLATION, "protocol_or_ticket_violation"));
                    }
                    Some(Err(err)) => {
                        debug!(conn_id, error = %err, "websocket stream closed with error");
                        break None;
                    }
                }
            }
        }
    };

    // Always detach connection from all sessions immediately (releasing write leases, draining queues,
    // and waiting for any in-flight write from this connection to exit, while keeping PTY processes alive!).
    session_manager.detach_connection_all(conn_id).await;

    // Flush any remaining terminal frames only if not revoked/expired, then send explicit Close frame.
    if let Some((code, reason)) = close_reason {
        let _ = ws_sink
            .send(Message::Close(Some(CloseFrame {
                code,
                reason: Cow::Borrowed(reason),
            })))
            .await;
    }
    let _ = ws_sink.close().await;
}

#[allow(clippy::too_many_arguments)]
async fn handle_rpc_json(
    config: &Arc<MlcaConfig>,
    auth_registry: &Arc<UnifiedAuthRegistry>,
    tailscale: &Arc<dyn TailscaleClient>,
    session_manager: &Arc<SessionManager>,
    transcript_adapter: Option<&Arc<ReadonlyTranscriptAdapter>>,
    window_controller: Option<&Arc<SingleWindowController>>,
    plugin_host: Option<&Arc<ExternalPluginHost>>,
    conn_id: u64,
    sid_hash: mlca_authz::SessionIdHash,
    device_id: &str,
    out_tx: &mpsc::UnboundedSender<WireFrame>,
    raw_json: &str,
) -> (Option<WireFrame>, bool) {
    let req: JsonRpcRequest = match serde_json::from_str(raw_json) {
        Ok(r) => r,
        Err(err) => {
            let resp = JsonRpcResponse::err(
                JsonRpcId::Null,
                JsonRpcError::new(error_codes::PARSE_ERROR, format!("invalid JSON-RPC: {err}")),
            );
            return (
                Some(WireFrame::ControlRpc {
                    json: serde_json::to_string(&resp).unwrap_or_default(),
                }),
                false,
            );
        }
    };

    if req.jsonrpc != "2.0" {
        let resp = JsonRpcResponse::err(
            req.id,
            JsonRpcError::new(error_codes::INVALID_REQUEST, "jsonrpc must be '2.0'"),
        );
        return (
            Some(WireFrame::ControlRpc {
                json: serde_json::to_string(&resp).unwrap_or_default(),
            }),
            false,
        );
    }

    let enable_session_events = matches!(req.method.as_str(), "catalog.list" | "session.list");

    let outcome: Result<serde_json::Value, JsonRpcError> = match req.method.as_str() {
        "catalog.list" => {
            match auth_registry.check_session_live(sid_hash, device_id) {
                Ok(authz) => {
                    let exit_node_warning = resolve_exit_node_warning(config, tailscale).await;
                    let res =
                        build_catalog_list_result(config, auth_registry, &authz, exit_node_warning);
                    Ok(serde_json::to_value(res).unwrap_or_default())
                }
                Err(e) => Err(map_authz_error(e)),
            }
        }
        "session.list" => match auth_registry.check_session_live(sid_hash, device_id) {
            Ok(authz) => {
                let sessions = session_manager.list_for_connection(
                    conn_id,
                    &authz.allowed_workspaces,
                    &authz.perms,
                );
                Ok(serde_json::to_value(SessionListResult { sessions }).unwrap_or_default())
            }
            Err(e) => Err(map_authz_error(e)),
        },
        "session.create" => match serde_json::from_value::<SessionCreateParams>(req.params) {
            Ok(params) => {
                match auth_registry.authorize_workspace(
                    sid_hash,
                    device_id,
                    &params.workspace_id,
                    WorkspacePerm::Manage,
                ) {
                    Ok(authz) => {
                        // Re-check global Tailscale Exit Node status right before launching a new session (`docs/02 §6.4`).
                        let exit_node_warning =
                            resolve_exit_node_warning(config, tailscale).await;
                        match session_manager.create_session(
                            &params.workspace_id,
                            &params.tool_id,
                            params.cols,
                            params.rows,
                        ) {
                            Ok(sess) => {
                                if exit_node_warning.is_some() {
                                    let catalog_res = build_catalog_list_result(
                                        config,
                                        auth_registry,
                                        &authz,
                                        exit_node_warning.clone(),
                                    );
                                    let notif = JsonRpcNotification::new(
                                        "catalog.updated",
                                        serde_json::to_value(catalog_res).unwrap_or_default(),
                                    );
                                    if let Ok(json) = serde_json::to_string(&notif) {
                                        let _ = out_tx.send(WireFrame::ControlRpc { json });
                                    }
                                }
                                let can_write = authz.perms.contains(&WorkspacePerm::Write);
                                let summary = sess.summary_for(conn_id, can_write);
                                Ok(serde_json::to_value(SessionCreateResult {
                                    session: summary,
                                    exit_node_warning,
                                })
                                .unwrap_or_default())
                            }
                            Err(e) => Err(map_session_error(e)),
                        }
                    }
                    Err(e) => Err(map_authz_error(e)),
                }
            }
            Err(e) => Err(JsonRpcError::new(
                error_codes::INVALID_PARAMS,
                format!("invalid session.create params: {e}"),
            )),
        },
        "session.attach" => match serde_json::from_value::<SessionAttachParams>(req.params) {
            Ok(params) => {
                let Some(sess) = session_manager.get(params.session_id) else {
                    return (
                        Some(encode_rpc_err(
                            req.id,
                            JsonRpcError::new(error_codes::SESSION_NOT_FOUND, "session not found"),
                        )),
                        false,
                    );
                };
                match auth_registry.authorize_workspace(
                    sid_hash,
                    device_id,
                    &sess.workspace_id,
                    WorkspacePerm::View,
                ) {
                    Ok(authz) => {
                        let can_write = authz.perms.contains(&WorkspacePerm::Write);
                        let attached = sess.attach_with_zstd(
                            conn_id,
                            can_write,
                            params.last_seen_pty_offset,
                            params.last_seen_screen_gen,
                            params.view_cols,
                            params.view_rows,
                            params.accept_zstd,
                            out_tx.clone(),
                        );
                        Ok(serde_json::to_value(SessionAttachResult {
                            session: attached.summary,
                            mode: attached.mode,
                        })
                        .unwrap_or_default())
                    }
                    Err(e) => Err(map_authz_error(e)),
                }
            }
            Err(e) => Err(JsonRpcError::new(
                error_codes::INVALID_PARAMS,
                format!("invalid session.attach params: {e}"),
            )),
        },
        "session.detach" => match serde_json::from_value::<SessionDetachParams>(req.params) {
            Ok(params) => {
                if let Some(sess) = session_manager.get(params.session_id) {
                    if let Err(e) = auth_registry.authorize_workspace(
                        sid_hash,
                        device_id,
                        &sess.workspace_id,
                        WorkspacePerm::View,
                    ) {
                        return (Some(encode_rpc_err(req.id, map_authz_error(e))), false);
                    }
                    sess.detach(conn_id).await;
                }
                Ok(serde_json::to_value(OkResult { ok: true }).unwrap_or_default())
            }
            Err(e) => Err(JsonRpcError::new(
                error_codes::INVALID_PARAMS,
                format!("invalid session.detach params: {e}"),
            )),
        },
        "session.acquire_write" => {
            match serde_json::from_value::<SessionAcquireWriteParams>(req.params) {
                Ok(params) => {
                    let Some(sess) = session_manager.get(params.session_id) else {
                        return (
                            Some(encode_rpc_err(
                                req.id,
                                JsonRpcError::new(
                                    error_codes::SESSION_NOT_FOUND,
                                    "session not found",
                                ),
                            )),
                            false,
                        );
                    };
                    match auth_registry.authorize_workspace(
                        sid_hash,
                        device_id,
                        &sess.workspace_id,
                        WorkspacePerm::Write,
                    ) {
                        Ok(_) => match sess
                            .acquire_write_with_zstd(
                                conn_id,
                                device_id.to_owned(),
                                params.cols,
                                params.rows,
                                params.accept_zstd,
                                out_tx.clone(),
                            )
                            .await
                        {
                            Ok(acq) => Ok(serde_json::to_value(SessionAcquireWriteResult {
                                lease_epoch: acq.lease_epoch,
                                writer_state: acq.writer_state,
                                sync_wire_seq: acq.sync_wire_seq,
                            })
                            .unwrap_or_default()),
                            Err(e) => Err(map_session_error(e)),
                        },
                        Err(e) => Err(map_authz_error(e)),
                    }
                }
                Err(e) => Err(JsonRpcError::new(
                    error_codes::INVALID_PARAMS,
                    format!("invalid session.acquire_write params: {e}"),
                )),
            }
        }
        "session.release_write" => {
            match serde_json::from_value::<SessionReleaseWriteParams>(req.params) {
                Ok(params) => {
                    let Some(sess) = session_manager.get(params.session_id) else {
                        return (
                            Some(encode_rpc_err(
                                req.id,
                                JsonRpcError::new(
                                    error_codes::SESSION_NOT_FOUND,
                                    "session not found",
                                ),
                            )),
                            false,
                        );
                    };
                    match auth_registry.authorize_workspace(
                        sid_hash,
                        device_id,
                        &sess.workspace_id,
                        WorkspacePerm::Write,
                    ) {
                        Ok(_) => {
                            sess.release_write(conn_id).await;
                            Ok(serde_json::to_value(OkResult { ok: true }).unwrap_or_default())
                        }
                        Err(e) => Err(map_authz_error(e)),
                    }
                }
                Err(e) => Err(JsonRpcError::new(
                    error_codes::INVALID_PARAMS,
                    format!("invalid session.release_write params: {e}"),
                )),
            }
        }
        "session.resize" => match serde_json::from_value::<SessionResizeParams>(req.params) {
            Ok(params) => {
                let Some(sess) = session_manager.get(params.session_id) else {
                    return (
                        Some(encode_rpc_err(
                            req.id,
                            JsonRpcError::new(error_codes::SESSION_NOT_FOUND, "session not found"),
                        )),
                        false,
                    );
                };
                match auth_registry.authorize_workspace(
                    sid_hash,
                    device_id,
                    &sess.workspace_id,
                    WorkspacePerm::Write,
                ) {
                    Ok(_) => match sess
                        .resize(conn_id, params.lease_epoch, params.cols, params.rows)
                        .await
                    {
                        Ok(res) => Ok(serde_json::to_value(SessionResizeResult {
                            cols: res.cols,
                            rows: res.rows,
                            screen_gen: res.screen_gen,
                            writer_state: res.writer_state,
                            sync_wire_seq: res.sync_wire_seq,
                        })
                        .unwrap_or_default()),
                        Err(e) => Err(map_session_error(e)),
                    },
                    Err(e) => Err(map_authz_error(e)),
                }
            }
            Err(e) => Err(JsonRpcError::new(
                error_codes::INVALID_PARAMS,
                format!("invalid session.resize params: {e}"),
            )),
        },
        "session.close" => match serde_json::from_value::<SessionCloseParams>(req.params) {
            Ok(params) => {
                let Some(sess) = session_manager.get(params.session_id) else {
                    return (
                        Some(encode_rpc_err(
                            req.id,
                            JsonRpcError::new(error_codes::SESSION_NOT_FOUND, "session not found"),
                        )),
                        false,
                    );
                };
                match auth_registry.authorize_workspace(
                    sid_hash,
                    device_id,
                    &sess.workspace_id,
                    WorkspacePerm::Manage,
                ) {
                    Ok(_) => match session_manager.close_session(params.session_id) {
                        Ok(()) => Ok(serde_json::to_value(OkResult { ok: true }).unwrap_or_default()),
                        Err(e) => Err(map_session_error(e)),
                    },
                    Err(e) => Err(map_authz_error(e)),
                }
            }
            Err(e) => Err(JsonRpcError::new(
                error_codes::INVALID_PARAMS,
                format!("invalid session.close params: {e}"),
            )),
        },
        "transcript.list" => {
            let Some(adapter) = transcript_adapter else {
                return (
                    Some(encode_rpc_err(
                        req.id,
                        JsonRpcError::with_code_tag(
                            error_codes::EXTENSION_DISABLED,
                            "E_EXTENSION_DISABLED",
                            "readonly_transcript_adapter is disabled",
                        ),
                    )),
                    false,
                );
            };
            match serde_json::from_value::<TranscriptListParams>(req.params) {
                Ok(params) => match auth_registry.authorize_workspace(
                    sid_hash,
                    device_id,
                    &params.workspace_id,
                    WorkspacePerm::View,
                ) {
                    Ok(_) => match config.workspace(&params.workspace_id) {
                        Some(ws) => {
                            let adapter = Arc::clone(adapter);
                            let ws_owned = ws.clone();
                            let ws_id = params.workspace_id;
                            match tokio::task::spawn_blocking(move || {
                                adapter.list_workspace_transcripts(&ws_owned)
                            })
                            .await
                            {
                                Ok(Ok(entries)) => Ok(serde_json::to_value(TranscriptListResult {
                                    workspace_id: ws_id,
                                    entries,
                                })
                                .unwrap_or_default()),
                                Ok(Err(e)) => Err(map_transcript_error(e)),
                                Err(e) => Err(JsonRpcError::new(
                                    error_codes::INTERNAL_ERROR,
                                    format!("transcript list worker failed: {e}"),
                                )),
                            }
                        }
                        None => Err(JsonRpcError::new(
                            error_codes::CATALOG_NOT_FOUND,
                            "workspace not found",
                        )),
                    },
                    Err(e) => Err(map_authz_error(e)),
                },
                Err(e) => Err(JsonRpcError::new(
                    error_codes::INVALID_PARAMS,
                    format!("invalid transcript.list params: {e}"),
                )),
            }
        }
        "transcript.read" => {
            let Some(adapter) = transcript_adapter else {
                return (
                    Some(encode_rpc_err(
                        req.id,
                        JsonRpcError::with_code_tag(
                            error_codes::EXTENSION_DISABLED,
                            "E_EXTENSION_DISABLED",
                            "readonly_transcript_adapter is disabled",
                        ),
                    )),
                    false,
                );
            };
            match serde_json::from_value::<TranscriptReadParams>(req.params) {
                Ok(params) => match auth_registry.authorize_workspace(
                    sid_hash,
                    device_id,
                    &params.workspace_id,
                    WorkspacePerm::View,
                ) {
                    Ok(_) => match config.workspace(&params.workspace_id) {
                        Some(ws) => {
                            let adapter = Arc::clone(adapter);
                            let ws_owned = ws.clone();
                            let rel_path = params.relative_path;
                            let byte_offset = params.byte_offset;
                            let max_bytes = params.max_bytes;
                            match tokio::task::spawn_blocking(move || {
                                adapter.read_transcript_slice(
                                    &ws_owned,
                                    &rel_path,
                                    byte_offset,
                                    max_bytes,
                                )
                            })
                            .await
                            {
                                Ok(Ok(chunk)) => {
                                    // Emit unidirectional downstream `0x20 PLUGIN_READONLY` frame + RPC result.
                                    let _ = out_tx.send(chunk.binary_frame);
                                    Ok(serde_json::to_value(chunk.rpc_result).unwrap_or_default())
                                }
                                Ok(Err(e)) => Err(map_transcript_error(e)),
                                Err(e) => Err(JsonRpcError::new(
                                    error_codes::INTERNAL_ERROR,
                                    format!("transcript read worker failed: {e}"),
                                )),
                            }
                        }
                        None => Err(JsonRpcError::new(
                            error_codes::CATALOG_NOT_FOUND,
                            "workspace not found",
                        )),
                    },
                    Err(e) => Err(map_authz_error(e)),
                },
                Err(e) => Err(JsonRpcError::new(
                    error_codes::INVALID_PARAMS,
                    format!("invalid transcript.read params: {e}"),
                )),
            }
        }
        "window.status" => {
            let Some(wc) = window_controller else {
                return (
                    Some(encode_rpc_err(
                        req.id,
                        JsonRpcError::with_code_tag(
                            error_codes::EXTENSION_DISABLED,
                            "E_EXTENSION_DISABLED",
                            "single_window_preview is disabled",
                        ),
                    )),
                    false,
                );
            };
            match serde_json::from_value::<WindowStatusParams>(req.params) {
                Ok(params) => match auth_registry.authorize_workspace(
                    sid_hash,
                    device_id,
                    &params.workspace_id,
                    WorkspacePerm::View,
                ) {
                    Ok(_) => Ok(serde_json::to_value(WindowStatusResult {
                        active_grant: wc.remote_status(&params.workspace_id),
                    })
                    .unwrap_or_default()),
                    Err(e) => Err(map_authz_error(e)),
                },
                Err(e) => Err(JsonRpcError::new(
                    error_codes::INVALID_PARAMS,
                    format!("invalid window.status params: {e}"),
                )),
            }
        }
        "window.capture" => {
            let Some(wc) = window_controller else {
                return (
                    Some(encode_rpc_err(
                        req.id,
                        JsonRpcError::with_code_tag(
                            error_codes::EXTENSION_DISABLED,
                            "E_EXTENSION_DISABLED",
                            "single_window_preview is disabled",
                        ),
                    )),
                    false,
                );
            };
            match serde_json::from_value::<WindowCaptureParams>(req.params) {
                Ok(params) => match auth_registry.authorize_workspace(
                    sid_hash,
                    device_id,
                    &params.workspace_id,
                    WorkspacePerm::View,
                ) {
                    Ok(_) => {
                        let wc = Arc::clone(wc);
                        let ws_id = params.workspace_id;
                        match tokio::task::spawn_blocking(move || wc.remote_capture_frame(&ws_id))
                            .await
                        {
                            Ok(Ok(chunk)) => {
                                let _ = out_tx.send(chunk.binary_frame);
                                Ok(serde_json::to_value(chunk.rpc_result).unwrap_or_default())
                            }
                            Ok(Err(e)) => Err(map_window_error(e)),
                            Err(e) => Err(JsonRpcError::new(
                                error_codes::INTERNAL_ERROR,
                                format!("window capture worker failed: {e}"),
                            )),
                        }
                    }
                    Err(e) => Err(map_authz_error(e)),
                },
                Err(e) => Err(JsonRpcError::new(
                    error_codes::INVALID_PARAMS,
                    format!("invalid window.capture params: {e}"),
                )),
            }
        }
        "window.clipboard" => {
            let Some(wc) = window_controller else {
                return (
                    Some(encode_rpc_err(
                        req.id,
                        JsonRpcError::with_code_tag(
                            error_codes::EXTENSION_DISABLED,
                            "E_EXTENSION_DISABLED",
                            "single_window_preview is disabled",
                        ),
                    )),
                    false,
                );
            };
            match serde_json::from_value::<WindowClipboardParams>(req.params) {
                Ok(params) => match auth_registry.authorize_workspace(
                    sid_hash,
                    device_id,
                    &params.workspace_id,
                    WorkspacePerm::Write,
                ) {
                    Ok(_) => match wc.remote_deliver_clipboard(&params.workspace_id, &params.text) {
                        Ok(()) => Ok(serde_json::to_value(OkResult { ok: true }).unwrap_or_default()),
                        Err(e) => Err(map_window_error(e)),
                    },
                    Err(e) => Err(map_authz_error(e)),
                },
                Err(e) => Err(JsonRpcError::new(
                    error_codes::INVALID_PARAMS,
                    format!("invalid window.clipboard params: {e}"),
                )),
            }
        }
        "window.click" => {
            let Some(wc) = window_controller else {
                return (
                    Some(encode_rpc_err(
                        req.id,
                        JsonRpcError::with_code_tag(
                            error_codes::EXTENSION_DISABLED,
                            "E_EXTENSION_DISABLED",
                            "single_window_preview is disabled",
                        ),
                    )),
                    false,
                );
            };
            match serde_json::from_value::<WindowClickParams>(req.params) {
                Ok(params) => match auth_registry.authorize_workspace(
                    sid_hash,
                    device_id,
                    &params.workspace_id,
                    WorkspacePerm::Write,
                ) {
                    Ok(_) => {
                        let wc = Arc::clone(wc);
                        match tokio::task::spawn_blocking(move || {
                            wc.remote_deliver_click(
                                &params.workspace_id,
                                params.rel_x,
                                params.rel_y,
                                params.button,
                            )
                        })
                        .await
                        {
                            Ok(Ok(())) => {
                                Ok(serde_json::to_value(OkResult { ok: true }).unwrap_or_default())
                            }
                            Ok(Err(e)) => Err(map_window_error(e)),
                            Err(e) => Err(JsonRpcError::new(
                                error_codes::INTERNAL_ERROR,
                                format!("window click worker failed: {e}"),
                            )),
                        }
                    }
                    Err(e) => Err(map_authz_error(e)),
                },
                Err(e) => Err(JsonRpcError::new(
                    error_codes::INVALID_PARAMS,
                    format!("invalid window.click params: {e}"),
                )),
            }
        }
        "plugin.list" => {
            let Some(host) = plugin_host else {
                return (
                    Some(encode_rpc_err(
                        req.id,
                        JsonRpcError::with_code_tag(
                            error_codes::EXTENSION_DISABLED,
                            "E_EXTENSION_DISABLED",
                            "external_third_party_plugins is disabled",
                        ),
                    )),
                    false,
                );
            };
            match serde_json::from_value::<PluginListParams>(req.params) {
                Ok(params) => match auth_registry.authorize_workspace(
                    sid_hash,
                    device_id,
                    &params.workspace_id,
                    WorkspacePerm::View,
                ) {
                    Ok(_) => {
                        let plugins = host.list_for_workspace(&params.workspace_id);
                        Ok(serde_json::to_value(PluginListResult {
                            workspace_id: params.workspace_id,
                            plugins,
                        })
                        .unwrap_or_default())
                    }
                    Err(e) => Err(map_authz_error(e)),
                },
                Err(e) => Err(JsonRpcError::new(
                    error_codes::INVALID_PARAMS,
                    format!("invalid plugin.list params: {e}"),
                )),
            }
        }
        "plugin.run" => {
            let Some(host) = plugin_host else {
                return (
                    Some(encode_rpc_err(
                        req.id,
                        JsonRpcError::with_code_tag(
                            error_codes::EXTENSION_DISABLED,
                            "E_EXTENSION_DISABLED",
                            "external_third_party_plugins is disabled",
                        ),
                    )),
                    false,
                );
            };
            match serde_json::from_value::<PluginRunParams>(req.params) {
                Ok(params) => match auth_registry.authorize_workspace(
                    sid_hash,
                    device_id,
                    &params.workspace_id,
                    WorkspacePerm::View,
                ) {
                    Ok(_) => match config.workspace(&params.workspace_id).cloned() {
                        Some(ws) => {
                            let host = Arc::clone(host);
                            let plugin_id = params.plugin_id;
                            let action = params.action;
                            let input = params.input;
                            match tokio::task::spawn_blocking(move || {
                                host.invoke_plugin(&ws, &plugin_id, action.as_deref(), input)
                            })
                            .await
                            {
                                Ok(Ok(chunk)) => {
                                    let _ = out_tx.send(chunk.binary_frame);
                                    Ok(serde_json::to_value(chunk.rpc_result).unwrap_or_default())
                                }
                                Ok(Err(e)) => Err(map_plugin_error(e)),
                                Err(e) => Err(JsonRpcError::new(
                                    error_codes::INTERNAL_ERROR,
                                    format!("plugin sandbox worker panicked: {e}"),
                                )),
                            }
                        }
                        None => Err(JsonRpcError::new(
                            error_codes::CATALOG_NOT_FOUND,
                            "workspace not found",
                        )),
                    },
                    Err(e) => Err(map_authz_error(e)),
                },
                Err(e) => Err(JsonRpcError::new(
                    error_codes::INVALID_PARAMS,
                    format!("invalid plugin.run params: {e}"),
                )),
            }
        }
        other => Err(JsonRpcError::new(
            error_codes::METHOD_NOT_FOUND,
            format!("unknown RPC method '{other}'"),
        )),
    };

    let resp = match outcome {
        Ok(val) => JsonRpcResponse::ok(req.id, val),
        Err(err) => JsonRpcResponse::err(req.id, err),
    };
    (
        Some(WireFrame::ControlRpc {
            json: serde_json::to_string(&resp).unwrap_or_default(),
        }),
        enable_session_events,
    )
}

fn build_catalog_list_result(
    config: &MlcaConfig,
    auth_registry: &UnifiedAuthRegistry,
    authz: &mlca_authz::EffectiveAuthz,
    exit_node_warning: Option<ExitNodeWarning>,
) -> CatalogListResult {
    let (workspaces, tools, workspace_roles) = auth_registry
        .catalog()
        .visible_for_device(&authz.allowed_workspaces, &authz.perms);
    let dsh_web_origin = if config.extensions.dsh_official_web_forward {
        config.dsh_web.expected_origin(&config.network.tailnet_fqdn)
    } else {
        None
    };
    CatalogListResult {
        workspaces,
        tools,
        workspace_roles,
        session_expires_at_ms: authz.expires_at_unix_ms,
        exit_node_warning,
        readonly_transcript_enabled: config.extensions.readonly_transcript_adapter,
        single_window_preview_enabled: config.extensions.single_window_preview,
        dsh_web_origin,
        external_plugins_enabled: config.extensions.external_third_party_plugins,
    }
}

async fn resolve_exit_node_warning(
    config: &Arc<MlcaConfig>,
    tailscale: &Arc<dyn TailscaleClient>,
) -> Option<ExitNodeWarning> {
    if !config.hygiene.warn_on_tailscale_exit_node {
        return None;
    }
    match tailscale.status().await {
        Ok(st) if st.exit_node_active => Some(ExitNodeWarning {
            active: true,
            message: "Tailscale Exit Node is currently active on this host; AI CLI outbound traffic may route through the exit node IP.".into(),
        }),
        _ => None,
    }
}

fn encode_rpc_err(id: JsonRpcId, err: JsonRpcError) -> WireFrame {
    let resp = JsonRpcResponse::err(id, err);
    WireFrame::ControlRpc {
        json: serde_json::to_string(&resp).unwrap_or_default(),
    }
}

fn map_authz_error(err: AuthzError) -> JsonRpcError {
    match err {
        AuthzError::ForbiddenWorkspace(_) => {
            JsonRpcError::new(error_codes::FORBIDDEN_WORKSPACE, err.to_string())
        }
        AuthzError::ForbiddenRole { .. } => {
            JsonRpcError::new(error_codes::FORBIDDEN_ROLE, err.to_string())
        }
        AuthzError::SessionExpired | AuthzError::Unauthenticated => {
            JsonRpcError::new(error_codes::SESSION_EXPIRED, err.to_string())
        }
        AuthzError::DeviceNotFound(_) => {
            JsonRpcError::new(error_codes::DEVICE_REVOKED, err.to_string())
        }
        other => JsonRpcError::new(error_codes::INTERNAL_ERROR, other.to_string()),
    }
}

fn map_session_error(err: SessionError) -> JsonRpcError {
    match err {
        SessionError::NotFound(_) => {
            JsonRpcError::new(error_codes::SESSION_NOT_FOUND, err.to_string())
        }
        SessionError::SessionDead(_) => {
            JsonRpcError::new(error_codes::SESSION_DEAD, err.to_string())
        }
        SessionError::NotWriter(_) | SessionError::LeaseEpochMismatch { .. } => {
            JsonRpcError::new(error_codes::NOT_WRITER, err.to_string())
        }
        SessionError::WslProbe(ref probe_err) => JsonRpcError::with_code_tag(
            error_codes::WSL_USER_INVALID_OR_ROOT,
            "E_WSL_USER_INVALID_OR_ROOT",
            probe_err.to_string(),
        ),
        SessionError::InvalidDimensions { .. } => {
            JsonRpcError::new(error_codes::INVALID_PARAMS, err.to_string())
        }
        other => JsonRpcError::new(error_codes::INTERNAL_ERROR, other.to_string()),
    }
}

fn map_transcript_error(err: TranscriptError) -> JsonRpcError {
    match err {
        TranscriptError::NotFound(_) => {
            JsonRpcError::new(error_codes::TRANSCRIPT_NOT_FOUND, err.to_string())
        }
        TranscriptError::WslUserInvalidOrRoot(_) => JsonRpcError::with_code_tag(
            error_codes::WSL_USER_INVALID_OR_ROOT,
            "E_WSL_USER_INVALID_OR_ROOT",
            err.to_string(),
        ),
        TranscriptError::InvalidRelativePath(_) => JsonRpcError::with_code_tag(
            error_codes::TRANSCRIPT_ACCESS_DENIED,
            "E_TRANSCRIPT_ACCESS_DENIED",
            err.to_string(),
        ),
        TranscriptError::ForbiddenCredentialPath(_)
        | TranscriptError::PathEscapesWorkspace
        | TranscriptError::DisallowedExtension
        | TranscriptError::UnsupportedWorkspaceKind(_) => JsonRpcError::with_code_tag(
            error_codes::TRANSCRIPT_ACCESS_DENIED,
            "E_TRANSCRIPT_ACCESS_DENIED",
            err.to_string(),
        ),
        TranscriptError::WorkspaceRootUnavailable(_, _) | TranscriptError::Io(_) => {
            JsonRpcError::new(error_codes::INTERNAL_ERROR, err.to_string())
        }
    }
}

fn map_window_error(err: WindowStreamError) -> JsonRpcError {
    match err {
        WindowStreamError::NoActiveLocalGrant(_) => JsonRpcError::with_code_tag(
            error_codes::WINDOW_NOT_GRANTED,
            "E_WINDOW_NOT_GRANTED",
            err.to_string(),
        ),
        WindowStreamError::ClipboardNotGranted | WindowStreamError::ClickNotGranted => {
            JsonRpcError::with_code_tag(
                error_codes::WINDOW_ACTION_NOT_GRANTED,
                "E_WINDOW_ACTION_NOT_GRANTED",
                err.to_string(),
            )
        }
        WindowStreamError::OutOfWindowBounds { .. }
        | WindowStreamError::InvalidClipboardPayload(_)
        | WindowStreamError::ForbiddenOrInvalidWindowId(_)
        | WindowStreamError::InvalidWindowDimensions { .. } => {
            JsonRpcError::new(error_codes::INVALID_PARAMS, err.to_string())
        }
        WindowStreamError::Backend(_) => {
            JsonRpcError::new(error_codes::INTERNAL_ERROR, err.to_string())
        }
    }
}

fn map_plugin_error(err: PluginHostError) -> JsonRpcError {
    match err {
        PluginHostError::KernelSandboxUnavailable => JsonRpcError::with_code_tag(
            error_codes::PLUGIN_SANDBOX_UNAVAILABLE,
            "E_PLUGIN_SANDBOX_UNAVAILABLE",
            err.to_string(),
        ),
        PluginHostError::NotFound(_) | PluginHostError::ViewNotDeclared(_) => {
            JsonRpcError::new(error_codes::PLUGIN_NOT_FOUND, err.to_string())
        }
        PluginHostError::IntegrityFailed { .. } => JsonRpcError::with_code_tag(
            error_codes::PLUGIN_INTEGRITY_FAILED,
            "E_PLUGIN_INTEGRITY_FAILED",
            err.to_string(),
        ),
        PluginHostError::UnsupportedWorkspaceKind(_)
        | PluginHostError::InvalidPlugin { .. }
        | PluginHostError::InvalidInput(_) => {
            JsonRpcError::new(error_codes::INVALID_PARAMS, err.to_string())
        }
        PluginHostError::Execution(_) => JsonRpcError::with_code_tag(
            error_codes::PLUGIN_EXECUTION_FAILED,
            "E_PLUGIN_EXECUTION_FAILED",
            err.to_string(),
        ),
    }
}
