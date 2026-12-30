use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

use crate::config::{ToolFamily, WorkspacePerm};

/// Standard & MLCA application JSON-RPC 2.0 error codes.
pub mod error_codes {
    pub const PARSE_ERROR: i32 = -32700;
    pub const INVALID_REQUEST: i32 = -32600;
    pub const METHOD_NOT_FOUND: i32 = -32601;
    pub const INVALID_PARAMS: i32 = -32602;
    pub const INTERNAL_ERROR: i32 = -32603;

    pub const FORBIDDEN_WORKSPACE: i32 = -32001;
    pub const FORBIDDEN_ROLE: i32 = -32002;
    pub const SESSION_NOT_FOUND: i32 = -32003;
    pub const CATALOG_NOT_FOUND: i32 = -32004;
    pub const NOT_WRITER: i32 = -32005;
    pub const SESSION_EXPIRED: i32 = -32006;
    pub const DEVICE_REVOKED: i32 = -32007;
    pub const WSL_USER_INVALID_OR_ROOT: i32 = -32010;
    pub const SESSION_DEAD: i32 = -32011;
    pub const EXTENSION_DISABLED: i32 = -32012;
    pub const TRANSCRIPT_ACCESS_DENIED: i32 = -32013;
    pub const TRANSCRIPT_NOT_FOUND: i32 = -32014;
    pub const WINDOW_NOT_GRANTED: i32 = -32015;
    pub const WINDOW_ACTION_NOT_GRANTED: i32 = -32016;
    pub const PLUGIN_NOT_FOUND: i32 = -32017;
    pub const PLUGIN_INTEGRITY_FAILED: i32 = -32018;
    pub const PLUGIN_EXECUTION_FAILED: i32 = -32019;
    pub const PLUGIN_SANDBOX_UNAVAILABLE: i32 = -32020;
}

/// JSON-RPC 2.0 request/response identifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum JsonRpcId {
    Number(u64),
    String(String),
    Null,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub id: JsonRpcId,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

impl JsonRpcRequest {
    pub fn new(id: JsonRpcId, method: impl Into<String>, params: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            id,
            method: method.into(),
            params,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl JsonRpcError {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    pub fn with_code_tag(code: i32, tag: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: Some(serde_json::json!({ "errorCode": tag })),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: JsonRpcId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    pub fn ok(id: JsonRpcId, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: JsonRpcId, error: JsonRpcError) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            id,
            result: None,
            error: Some(error),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcNotification {
    pub jsonrpc: String,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

impl JsonRpcNotification {
    pub fn new(method: impl Into<String>, params: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            method: method.into(),
            params,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum JsonRpcMessage {
    Request(JsonRpcRequest),
    Response(JsonRpcResponse),
    Notification(JsonRpcNotification),
}

// === Core Domain Schemas (`docs/03 §4.1` & `§4.2`) ===

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisteredWorkspace {
    pub workspace_id: String,
    pub display_name: String,
    pub environment_label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisteredTool {
    pub tool_id: String,
    pub display_name: String,
    pub family: ToolFamily,
    pub compatible_workspaces: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    Starting,
    Active,
    Quiet,
    Exited,
}

/// Non-authoritative weak attention hint (`docs/01 §3`, `docs/03 §4.1`).
/// NEVER carries terminal text excerpts or approval buttons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttentionHint {
    None,
    MaybeWaitingInput,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WriteLeaseInfo {
    pub lease_epoch: u64,
    pub has_active_writer: bool,
    pub you_are_writer: bool,
    pub writer_ready: bool,
    pub you_can_acquire: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionSummary {
    pub session_id: u32,
    pub workspace_id: String,
    pub tool_id: String,
    pub title: String,
    pub cols: u16,
    pub rows: u16,
    pub screen_gen: u64,
    pub created_at_unix_ms: u64,
    pub state: SessionState,
    pub exit_code: Option<i32>,
    pub attention_hint: AttentionHint,
    pub write_lease: WriteLeaseInfo,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExitNodeWarning {
    pub active: bool,
    pub message: String,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogListResult {
    pub workspaces: Vec<RegisteredWorkspace>,
    pub tools: Vec<RegisteredTool>,
    /// Per-workspace effective roles granted to the current device.
    pub workspace_roles: BTreeMap<String, Vec<WorkspacePerm>>,
    pub session_expires_at_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_node_warning: Option<ExitNodeWarning>,
    /// Stage 3 Gate-1 read-only transcript viewer enabled on this host.
    #[serde(default, skip_serializing_if = "is_false")]
    pub readonly_transcript_enabled: bool,
    /// Stage 3 Gate-2B single-window preview enabled on this host (still requires host-local grant).
    #[serde(default, skip_serializing_if = "is_false")]
    pub single_window_preview_enabled: bool,
    /// Stage 3 Gate-2A separate Web Origin URL for DSH official Web (`https://<fqdn>:<dsh_port>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dsh_web_origin: Option<String>,
    /// Stage 3 Gate-3 kernel-sandboxed external plugins enabled on this host.
    #[serde(default, skip_serializing_if = "is_false")]
    pub external_plugins_enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionListResult {
    pub sessions: Vec<SessionSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionCreateParams {
    pub workspace_id: String,
    pub tool_id: String,
    pub cols: u16,
    pub rows: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionCreateResult {
    pub session: SessionSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_node_warning: Option<ExitNodeWarning>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionAttachParams {
    pub session_id: u32,
    #[serde(default)]
    pub last_seen_pty_offset: Option<u64>,
    #[serde(default)]
    pub last_seen_screen_gen: Option<u64>,
    #[serde(default)]
    pub view_cols: Option<u16>,
    #[serde(default)]
    pub view_rows: Option<u16>,
    /// Optional capability flag opting into RFC 8878 Zstd-compressed `0x03 SCREEN_SNAPSHOT` frames.
    #[serde(default)]
    pub accept_zstd: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionAttachMode {
    Snapshot,
    Delta,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionAttachResult {
    pub session: SessionSummary,
    pub mode: SessionAttachMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionDetachParams {
    pub session_id: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionAcquireWriteParams {
    pub session_id: u32,
    pub cols: u16,
    pub rows: u16,
    /// Optional capability flag opting into RFC 8878 Zstd-compressed `0x03 SCREEN_SNAPSHOT` frames.
    #[serde(default)]
    pub accept_zstd: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriterStateWire {
    SyncPending,
    Ready,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionAcquireWriteResult {
    pub lease_epoch: u64,
    pub writer_state: WriterStateWire,
    pub sync_wire_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionReleaseWriteParams {
    pub session_id: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionResizeParams {
    pub session_id: u32,
    pub lease_epoch: u64,
    pub cols: u16,
    pub rows: u16,
    #[serde(default)]
    pub pixel_w: u16,
    #[serde(default)]
    pub pixel_h: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionResizeResult {
    pub cols: u16,
    pub rows: u16,
    pub screen_gen: u64,
    pub writer_state: WriterStateWire,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sync_wire_seq: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionCloseParams {
    pub session_id: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OkResult {
    pub ok: bool,
}

// === Server -> Client Push Notifications ===

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthExpiringSoonParams {
    pub expires_in_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionUpdatedParams {
    pub session: SessionSummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WriteLeaseChangedParams {
    pub session_id: u32,
    pub lease_epoch: u64,
    pub you_are_writer: bool,
    pub writer_ready: bool,
    pub has_active_writer: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionDetachedParams {
    pub session_id: u32,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionClosedParams {
    pub session_id: u32,
    pub workspace_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthSessionUpdatedParams {
    pub session_expires_at_ms: u64,
}

// ============================================================================
// Stage 3 Gate-1 Built-In Read-Only Transcript Adapter RPC (`docs/05 §3.2`)
// Zero PTY write-back capability: strictly `view`-permission read-only queries.
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TranscriptListParams {
    pub workspace_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TranscriptEntry {
    pub relative_path: String,
    pub size_bytes: u64,
    pub modified_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TranscriptListResult {
    pub workspace_id: String,
    pub entries: Vec<TranscriptEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TranscriptReadParams {
    pub workspace_id: String,
    pub relative_path: String,
    #[serde(default)]
    pub byte_offset: u64,
    #[serde(default)]
    pub max_bytes: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TranscriptReadResult {
    pub stream_id: u32,
    pub relative_path: String,
    pub byte_offset: u64,
    pub byte_len: usize,
    pub total_size_bytes: u64,
    pub eof: bool,
}

// ============================================================================
// Stage 3 Gate-2B Single-Window Preview & Staged Local-Grant RPC (`docs/04 §4.3`)
// Remote clients CANNOT enable or pick windows; only host-local Admin IPC can grant.
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WindowStatusParams {
    pub workspace_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowGrantSummary {
    pub workspace_id: String,
    pub window_id: String,
    pub window_title: String,
    pub width: u32,
    pub height: u32,
    pub allow_clipboard: bool,
    pub allow_click: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowStatusResult {
    pub active_grant: Option<WindowGrantSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WindowCaptureParams {
    pub workspace_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowCaptureResult {
    pub stream_id: u32,
    pub window_id: String,
    pub width: u32,
    pub height: u32,
    pub mime_type: String,
    pub byte_len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WindowClipboardParams {
    pub workspace_id: String,
    pub text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WindowClickButton {
    #[default]
    Left,
    Right,
    Middle,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopWindowInfo {
    pub window_id: String,
    pub title: String,
    pub width: u32,
    pub height: u32,
    pub pid: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WindowClickParams {
    pub workspace_id: String,
    pub rel_x: f64,
    pub rel_y: f64,
    #[serde(default)]
    pub button: WindowClickButton,
}

// ============================================================================
// Stage 3 Gate-3 Kernel-Sandboxed External Third-Party Plugin RPC (`docs/05 §5`)
// Zero PTY write-back capability: strictly `view`-permission read-only invocation.
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginSummary {
    pub plugin_id: String,
    pub display_name: String,
    pub version: String,
    pub has_view: bool,
    pub timeout_secs: u64,
    pub max_output_bytes: usize,
    pub allowed_workspaces: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PluginListParams {
    pub workspace_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginListResult {
    pub workspace_id: String,
    pub plugins: Vec<PluginSummary>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PluginRunParams {
    pub workspace_id: String,
    pub plugin_id: String,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub input: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginRunResult {
    pub stream_id: u32,
    pub plugin_id: String,
    pub exit_code: Option<i32>,
    pub content_type: String,
    pub byte_len: usize,
    pub truncated: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_create_rejects_arbitrary_launch_command() {
        let bad = serde_json::json!({
            "workspaceId": "mlca-main",
            "toolId": "codex-wsl",
            "cols": 80,
            "rows": 24,
            "launchCommand": "rm -rf /"
        });
        assert!(serde_json::from_value::<SessionCreateParams>(bad).is_err());
    }

    #[test]
    fn acquire_write_result_wire_json_matches_spec() {
        let res = SessionAcquireWriteResult {
            lease_epoch: 2,
            writer_state: WriterStateWire::SyncPending,
            sync_wire_seq: 9200,
        };
        let v = serde_json::to_value(&res).unwrap();
        assert_eq!(
            v,
            serde_json::json!({
                "leaseEpoch": 2,
                "writerState": "sync_pending",
                "syncWireSeq": 9200
            })
        );
    }

    #[test]
    fn session_summary_json_matches_spec() {
        let summary = SessionSummary {
            session_id: 1,
            workspace_id: "mlca-main".into(),
            tool_id: "codex-wsl".into(),
            title: "OpenAI Codex CLI".into(),
            cols: 88,
            rows: 34,
            screen_gen: 5,
            created_at_unix_ms: 1_796_659_200_000,
            state: SessionState::Quiet,
            exit_code: None,
            attention_hint: AttentionHint::MaybeWaitingInput,
            write_lease: WriteLeaseInfo {
                lease_epoch: 2,
                has_active_writer: true,
                you_are_writer: true,
                writer_ready: false,
                you_can_acquire: true,
            },
        };
        let v = serde_json::to_value(&summary).unwrap();
        assert_eq!(v["attentionHint"], "maybe_waiting_input");
        assert_eq!(v["writeLease"]["writerReady"], false);
        assert_eq!(v["screenGen"], 5);
    }
}
