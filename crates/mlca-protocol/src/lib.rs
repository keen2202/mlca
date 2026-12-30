#![deny(warnings)]
#![forbid(unsafe_code)]

//! MLCA Wire Protocol v1, JSON-RPC 2.0 schemas, and strong-validated `config.toml` parser.

pub mod config;
pub mod frame;
pub mod native_auth;
pub mod rpc;
pub mod zstd_codec;

pub use config::{
    ConfigError, DshWebBridgeConfig, ExtensionsConfig, ExternalPluginConfig, HygieneConfig,
    MlcaConfig, NativeClientConfig, NetworkConfig, NotificationConfig, PrivacyConfig,
    SecurityConfig, SingleWindowPreviewConfig, ToolConfig, ToolFamily, TranscriptAdapterConfig,
    WorkspaceConfig, WorkspaceKind, WorkspacePerm, DEFAULT_NATIVE_CHALLENGE_TTL_SECS,
    DEFAULT_TRANSCRIPT_MAX_READ_BYTES, DEFAULT_WINDOW_MAX_FRAME_BYTES,
};
pub use frame::{
    FrameError, FrameType, InputAckStatus, InputMode, PluginReadonlyFlags, SnapshotFlags,
    WireFrame, FLOW_ACK_FRAME_LEN, HEARTBEAT_FRAME_LEN, INPUT_ACK_FRAME_LEN,
    MAX_CONTROL_RPC_PAYLOAD_BYTES, MAX_DISPLAY_PAYLOAD_BYTES, MAX_PLUGIN_READONLY_PAYLOAD_BYTES,
    MAX_STDIN_PAYLOAD_BYTES, PLUGIN_READONLY_HEADER_LEN, PTY_STDIN_HEADER_LEN,
    PTY_STDOUT_HEADER_LEN, SCREEN_SNAPSHOT_HEADER_LEN,
};
pub use native_auth::{
    build_native_login_transcript, build_native_pair_transcript, build_native_renew_transcript,
    format_server_authority, DecodedNativePublicKey, NativeAuthSessionResponse,
    NativeAuthStatusResponse, NativeKeyAlgorithm, NativeKeyWireError, NativeLoginBeginRequest,
    NativeLoginBeginResponse, NativeLoginFinishRequest, NativePairBeginRequest,
    NativePairBeginResponse, NativePairFinishRequest, NativePublicKeyWire,
    NativeRenewBeginResponse, NativeRenewFinishRequest, NativeRenewFinishResponse,
    NativeWsTicketResponse, NATIVE_POP_DOMAIN,
};
pub use rpc::{
    AttentionHint, AuthExpiringSoonParams, AuthSessionUpdatedParams, CatalogListResult,
    DesktopWindowInfo, ExitNodeWarning, JsonRpcError, JsonRpcId, JsonRpcMessage,
    JsonRpcNotification, JsonRpcRequest, JsonRpcResponse, OkResult, PluginListParams,
    PluginListResult, PluginRunParams, PluginRunResult, PluginSummary, RegisteredTool,
    RegisteredWorkspace, SessionAcquireWriteParams, SessionAcquireWriteResult, SessionAttachMode,
    SessionAttachParams, SessionAttachResult, SessionCloseParams, SessionClosedParams,
    SessionCreateParams, SessionCreateResult, SessionDetachParams, SessionDetachedParams,
    SessionListResult, SessionReleaseWriteParams, SessionResizeParams, SessionResizeResult,
    SessionState, SessionSummary, SessionUpdatedParams, TranscriptEntry, TranscriptListParams,
    TranscriptListResult, TranscriptReadParams, TranscriptReadResult, WindowCaptureParams,
    WindowCaptureResult, WindowClickButton, WindowClickParams, WindowClipboardParams,
    WindowGrantSummary, WindowStatusParams, WindowStatusResult, WriteLeaseChangedParams,
    WriteLeaseInfo, WriterStateWire,
};
pub use zstd_codec::{
    compress_zstd, decompress_zstd_bounded, try_compress_snapshot_beneficial, xxh64_checksum32,
    ZstdError, MIN_ZSTD_SNAPSHOT_BYTES, ZSTD_MAGIC_NUMBER,
};

/// WebSocket subprotocol identifier negotiated via `Sec-WebSocket-Protocol`.
pub const WS_SUBPROTOCOL: &str = "mlca.v1";

/// Prefix for single-use WebSocket upgrade tickets inside `Sec-WebSocket-Protocol`.
pub const WS_TICKET_SUBPROTOCOL_PREFIX: &str = "ticket.";

/// Strict `__Host-` session cookie name.
pub const SESSION_COOKIE_NAME: &str = "__Host-mlca_sid";

/// Required CSRF defense header for all mutating HTTP POST endpoints.
pub const CSRF_HEADER_NAME: &str = "x-mlca-csrf";
pub const CSRF_HEADER_VALUE: &str = "1";

/// Required protocol-firewall header for independent Stage 3 native client endpoints (`/v1/native/*`).
pub const NATIVE_CLIENT_HEADER_NAME: &str = "x-mlca-native-client";
pub const NATIVE_CLIENT_HEADER_VALUE: &str = "mlca-native/1";

/// Dedicated header carrying the 15s single-use native WebSocket upgrade ticket (`GET /v1/native/ws`).
pub const NATIVE_WS_TICKET_HEADER_NAME: &str = "x-mlca-native-ws-ticket";

/// Prefix distinguishing memory-only native bearer session tokens from browser `__Host-mlca_sid` cookies.
pub const NATIVE_BEARER_PREFIX: &str = "mlca_nat_";

/// Standard MLCA WebSocket close codes (`docs/03 §2.1`).
pub const WS_CLOSE_DEVICE_REVOKED: u16 = 4401;
pub const WS_CLOSE_SESSION_EXPIRED: u16 = 4403;
pub const WS_CLOSE_PROTOCOL_VIOLATION: u16 = 4408;

/// Process exit code when daemon refuses privileged (root / Windows Admin) execution (`docs/02 §1.1`).
pub const PRIVILEGED_EXIT_CODE: i32 = 77;

/// Flow-control watermarks measured strictly in actually-sent wire bytes (`docs/03 §1.4`).
pub const FLOW_HIGH_WATERMARK_BYTES: u64 = 256 * 1024;
pub const FLOW_LOW_WATERMARK_BYTES: u64 = 64 * 1024;

/// Maximum ring-buffer gap eligible for incremental `0x01` catch-up on `session.attach` (`docs/03 §1.2`).
pub const ATTACH_MAX_DELTA_BYTES: u64 = 32 * 1024;

/// Single-use `ws_ticket` lifetime in seconds (`docs/02 §3.2`).
pub const WS_TICKET_TTL_SECS: u64 = 15;

/// Pairing window lifetime in seconds (`docs/02 §3.1`).
pub const PAIRING_CODE_TTL_SECS: u64 = 60;

/// Maximum consecutive wrong pairing code attempts before immediate invalidation (`docs/02 §3.1`).
pub const PAIRING_MAX_FAILED_ATTEMPTS: u32 = 3;
