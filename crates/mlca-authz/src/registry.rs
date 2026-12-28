use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use mlca_protocol::{
    WorkspacePerm, NATIVE_BEARER_PREFIX, PAIRING_CODE_TTL_SECS, PAIRING_MAX_FAILED_ATTEMPTS,
    WS_TICKET_TTL_SECS,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::sync::mpsc;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::catalog::{Catalog, CatalogError};

/// Globally unique active WebSocket connection identifier within a daemon process.
pub type ConnectionId = u64;

/// SHA-256 digest of a raw `__Host-mlca_sid` cookie token (never store plaintext session tokens).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionIdHash([u8; 32]);

impl SessionIdHash {
    pub fn from_raw_token(token: &str) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(token.as_bytes());
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Self(out)
    }
}

/// Supported WebAuthn public keys: ES256 (P-256) and EdDSA (Ed25519) (`docs/02 §3.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "alg", rename_all = "UPPERCASE")]
pub enum WebAuthnPublicKey {
    Es256 { x: [u8; 32], y: [u8; 32] },
    EdDsa { pubkey: [u8; 32] },
}

/// Physical authentication surface binding for a trusted device (`docs/02 §3.4`).
/// WebAuthn (browser) and NativeKey (OS keystore) devices are strictly non-interchangeable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceAuthKind {
    #[default]
    WebAuthn,
    NativeKey,
}

impl DeviceAuthKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WebAuthn => "webauthn",
            Self::NativeKey => "native",
        }
    }
}

/// Physical session transport kind preventing browser Cookie and native Bearer cross-use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionKind {
    WebCookie,
    NativeBearer,
}

/// Persisted trusted device metadata (contains ZERO terminal content).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedDevice {
    pub device_id: String,
    pub label: String,
    #[serde(default)]
    pub auth_kind: DeviceAuthKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keystore_backend: Option<String>,
    #[serde(with = "b64url_bytes")]
    pub cred_id: Vec<u8>,
    pub public_key: WebAuthnPublicKey,
    pub sign_count: u32,
    pub bound_tailscale_node_id: String,
    pub allowed_workspaces: Vec<String>,
    pub perms: Vec<WorkspacePerm>,
    pub created_at_unix_ms: u64,
}

impl TrustedDevice {
    pub fn has_workspace_perm(&self, workspace_id: &str, required: WorkspacePerm) -> bool {
        if !self.allowed_workspaces.iter().any(|w| w == workspace_id) {
            return false;
        }
        match required {
            WorkspacePerm::View => {
                self.perms.contains(&WorkspacePerm::View)
                    || self.perms.contains(&WorkspacePerm::Write)
                    || self.perms.contains(&WorkspacePerm::Manage)
            }
            WorkspacePerm::Write => self.perms.contains(&WorkspacePerm::Write),
            WorkspacePerm::Manage => self.perms.contains(&WorkspacePerm::Manage),
        }
    }

    pub fn to_view(&self, active_connections: usize) -> TrustedDeviceView {
        TrustedDeviceView {
            device_id: self.device_id.clone(),
            label: self.label.clone(),
            auth_kind: self.auth_kind,
            keystore_backend: self.keystore_backend.clone(),
            bound_tailscale_node_id: self.bound_tailscale_node_id.clone(),
            allowed_workspaces: self.allowed_workspaces.clone(),
            perms: self.perms.clone(),
            created_at_unix_ms: self.created_at_unix_ms,
            active_connections,
        }
    }
}

/// Public device listing view for `mlca devices list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedDeviceView {
    pub device_id: String,
    pub label: String,
    #[serde(default)]
    pub auth_kind: DeviceAuthKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keystore_backend: Option<String>,
    pub bound_tailscale_node_id: String,
    pub allowed_workspaces: Vec<String>,
    pub perms: Vec<WorkspacePerm>,
    pub created_at_unix_ms: u64,
    pub active_connections: usize,
}

/// Input parameters for registering a newly paired WebAuthn device.
#[derive(Debug, Clone)]
pub struct DeviceRegistration {
    pub cred_id: Vec<u8>,
    pub public_key: WebAuthnPublicKey,
    pub sign_count: u32,
    pub bound_tailscale_node_id: String,
}

/// Input parameters for registering a newly paired independent native keystore device (`docs/02 §3.4`).
#[derive(Debug, Clone)]
pub struct NativeDeviceRegistration {
    pub public_key: WebAuthnPublicKey,
    pub keystore_backend: String,
    pub sign_count: u32,
    pub bound_tailscale_node_id: String,
}

/// Input for initiating a 60-second single-use host pairing window.
#[derive(Debug, Clone)]
pub struct PairingRequest {
    pub label: String,
    pub allowed_workspaces: Vec<String>,
    pub perms: Vec<WorkspacePerm>,
    pub replace_device_id: Option<String>,
}

/// Returned to `mlca pair` CLI for QR rendering and user display.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingCodeInfo {
    pub pairing_id: String,
    pub pairing_code: String,
    pub label: String,
    #[serde(default)]
    pub auth_kind: DeviceAuthKind,
    pub allowed_workspaces: Vec<String>,
    pub perms: Vec<WorkspacePerm>,
    pub expires_at_unix_ms: u64,
}

#[derive(Debug, Clone)]
struct ActivePairingWindow {
    pairing_id: String,
    code_hash: [u8; 32],
    label: String,
    auth_kind: DeviceAuthKind,
    allowed_workspaces: Vec<String>,
    perms: Vec<WorkspacePerm>,
    replace_device_id: Option<String>,
    expires_at_unix_ms: u64,
    failed_attempts: u32,
}

/// In-memory authenticated session bound either to `__Host-mlca_sid` (WebCookie) or `Authorization: Bearer` (NativeBearer).
#[derive(Debug, Clone)]
struct AuthSession {
    kind: SessionKind,
    device_id: String,
    bound_tailscale_node_id: String,
    idle_ttl_ms: u64,
    idle_exp_ms: u64,
    abs_exp_ms: u64,
}

impl AuthSession {
    fn effective_deadline_ms(&self) -> u64 {
        self.idle_exp_ms.min(self.abs_exp_ms)
    }

    fn is_expired(&self, now_ms: u64) -> bool {
        now_ms >= self.effective_deadline_ms()
    }
}

/// Snapshot of an active authenticated session returned to callers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthSessionInfo {
    pub sid_hash: SessionIdHash,
    pub device_id: String,
    pub label: String,
    pub bound_tailscale_node_id: String,
    pub allowed_workspaces: Vec<String>,
    pub perms: Vec<WorkspacePerm>,
    pub expires_at_unix_ms: u64,
}

#[derive(Debug, Clone)]
struct WsTicketRecord {
    kind: SessionKind,
    sid_hash: SessionIdHash,
    device_id: String,
    bound_tailscale_node_id: String,
    expires_at_unix_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WsTicketIssued {
    pub ws_ticket: String,
    pub ttl_secs: u64,
}

/// Real-time control events pushed directly to active WebSocket connection tasks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionControlEvent {
    /// Device was revoked via `mlca devices revoke`: immediately close with `4401` and release locks.
    DeviceRevoked,
    /// AuthSession expired or logged out: immediately close with `4403` and release locks.
    SessionExpired,
    /// AuthSession was extended via explicit reassert/renewal (`explicit_renewal = true`)
    /// or sliding idle window (`explicit_renewal = false`).
    SessionDeadlineUpdated {
        new_deadline_unix_ms: u64,
        explicit_renewal: bool,
    },
    /// Device permissions/workspaces were updated online via `mlca devices update`.
    PermissionsUpdated {
        allowed_workspaces: Vec<String>,
        perms: Vec<WorkspacePerm>,
    },
}

struct ActiveConnectionEntry {
    device_id: String,
    sid_hash: SessionIdHash,
    control_tx: mpsc::UnboundedSender<ConnectionControlEvent>,
}

/// Returned upon atomic WebSocket upgrade verification + registration.
#[derive(Debug)]
pub struct ActiveConnectionGuard {
    pub conn_id: ConnectionId,
    pub sid_hash: SessionIdHash,
    pub device_id: String,
    pub label: String,
    pub deadline_unix_ms: u64,
    pub control_rx: mpsc::UnboundedReceiver<ConnectionControlEvent>,
    registry: Arc<UnifiedAuthRegistry>,
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        self.registry.unregister_connection(self.conn_id);
    }
}

/// Result of verifying active session + workspace authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveAuthz {
    pub device_id: String,
    pub allowed_workspaces: Vec<String>,
    pub perms: Vec<WorkspacePerm>,
    pub expires_at_unix_ms: u64,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuthzError {
    #[error("catalog error: {0}")]
    Catalog(#[from] CatalogError),
    #[error("no active pairing window")]
    NoActivePairing,
    #[error("pairing window expired")]
    PairingExpired,
    #[error("invalid pairing code")]
    InvalidPairingCode,
    #[error("pairing code invalidated after too many failed attempts")]
    PairingLockedOut,
    #[error("device '{0}' not found or revoked")]
    DeviceNotFound(String),
    #[error("tailscale node identity mismatch")]
    NodeMismatch,
    #[error("unauthenticated or missing session")]
    Unauthenticated,
    #[error("session expired")]
    SessionExpired,
    #[error("invalid or already-consumed ws_ticket")]
    InvalidWsTicket,
    #[error("workspace '{0}' is not authorized for this device")]
    ForbiddenWorkspace(String),
    #[error("missing required role '{role}' on workspace '{workspace_id}'")]
    ForbiddenRole {
        workspace_id: String,
        role: &'static str,
    },
    #[error("sign_count rollback detected")]
    SignCountRollback,
    #[error("authentication surface kind mismatch between WebAuthn and native client")]
    AuthKindMismatch,
    #[error("device registry persistence failed: {0}")]
    Persistence(String),
}

#[derive(Debug, Serialize, Deserialize)]
struct DevicesFile {
    version: u32,
    devices: Vec<TrustedDevice>,
}

/// Internal lock-protected registry state.
/// Single lock ensures zero race window between concurrent handshakes and device revocation (`docs/02 §3.3`).
pub struct RegistryState {
    devices: HashMap<String, TrustedDevice>,
    cred_to_device: HashMap<Vec<u8>, String>,
    pairing_window: Option<ActivePairingWindow>,
    sessions: HashMap<SessionIdHash, AuthSession>,
    ws_tickets: HashMap<[u8; 32], WsTicketRecord>,
    active_connections: HashMap<ConnectionId, ActiveConnectionEntry>,
}

/// Thread-safe unified registry governing device trust, sessions, single-use WS tickets,
/// active WS connections, and per-workspace authorization.
pub struct UnifiedAuthRegistry {
    catalog: Catalog,
    devices_file_path: PathBuf,
    idle_ttl_ms: u64,
    abs_ttl_ms: u64,
    native_idle_ttl_ms: AtomicU64,
    native_abs_ttl_ms: AtomicU64,
    next_conn_id: AtomicU64,
    state: RwLock<RegistryState>,
}

impl std::fmt::Debug for UnifiedAuthRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnifiedAuthRegistry")
            .field("devices_file_path", &self.devices_file_path)
            .field("idle_ttl_ms", &self.idle_ttl_ms)
            .field("abs_ttl_ms", &self.abs_ttl_ms)
            .finish()
    }
}

impl UnifiedAuthRegistry {
    pub fn load_or_create(
        catalog: Catalog,
        devices_file_path: PathBuf,
        idle_ttl_secs: u64,
        abs_ttl_secs: u64,
    ) -> Result<Arc<Self>, AuthzError> {
        let mut devices = HashMap::new();
        let mut cred_to_device = HashMap::new();

        if devices_file_path.exists() {
            let raw = std::fs::read_to_string(&devices_file_path)
                .map_err(|e| AuthzError::Persistence(e.to_string()))?;
            let parsed: DevicesFile = serde_json::from_str(&raw)
                .map_err(|e| AuthzError::Persistence(e.to_string()))?;
            for dev in parsed.devices {
                if dev.auth_kind == DeviceAuthKind::WebAuthn && !dev.cred_id.is_empty() {
                    cred_to_device.insert(dev.cred_id.clone(), dev.device_id.clone());
                }
                devices.insert(dev.device_id.clone(), dev);
            }
        }

        let idle_ttl_ms = idle_ttl_secs.saturating_mul(1000);
        let abs_ttl_ms = abs_ttl_secs.saturating_mul(1000);
        Ok(Arc::new(Self {
            catalog,
            devices_file_path,
            idle_ttl_ms,
            abs_ttl_ms,
            native_idle_ttl_ms: AtomicU64::new(idle_ttl_ms),
            native_abs_ttl_ms: AtomicU64::new(abs_ttl_ms),
            next_conn_id: AtomicU64::new(1),
            state: RwLock::new(RegistryState {
                devices,
                cred_to_device,
                pairing_window: None,
                sessions: HashMap::new(),
                ws_tickets: HashMap::new(),
                active_connections: HashMap::new(),
            }),
        }))
    }

    /// Configures optional tighter TTL bounds for Stage 3 independent native bearer sessions.
    pub fn configure_native_ttls(&self, idle_secs: u64, abs_secs: u64) {
        self.native_idle_ttl_ms
            .store(idle_secs.saturating_mul(1000), Ordering::Relaxed);
        self.native_abs_ttl_ms
            .store(abs_secs.saturating_mul(1000), Ordering::Relaxed);
    }

    pub fn native_idle_ttl_ms(&self) -> u64 {
        self.native_idle_ttl_ms.load(Ordering::Relaxed)
    }

    pub fn native_abs_ttl_ms(&self) -> u64 {
        self.native_abs_ttl_ms.load(Ordering::Relaxed)
    }

    pub fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    pub fn idle_ttl_ms(&self) -> u64 {
        self.idle_ttl_ms
    }

    pub fn abs_ttl_ms(&self) -> u64 {
        self.abs_ttl_ms
    }

    /// Start a 60-second single-use WebAuthn pairing window (called via local `mlca pair`).
    pub fn start_pairing(&self, req: PairingRequest) -> Result<PairingCodeInfo, AuthzError> {
        self.start_pairing_for_kind_at(req, DeviceAuthKind::WebAuthn, now_unix_ms())
    }

    pub fn start_pairing_at(
        &self,
        req: PairingRequest,
        now_ms: u64,
    ) -> Result<PairingCodeInfo, AuthzError> {
        self.start_pairing_for_kind_at(req, DeviceAuthKind::WebAuthn, now_ms)
    }

    /// Start a 60-second single-use pairing window bound strictly to `auth_kind`
    /// (`WebAuthn` for browser PWA vs `NativeKey` for Stage 3 independent native client).
    pub fn start_pairing_for_kind(
        &self,
        req: PairingRequest,
        auth_kind: DeviceAuthKind,
    ) -> Result<PairingCodeInfo, AuthzError> {
        self.start_pairing_for_kind_at(req, auth_kind, now_unix_ms())
    }

    pub fn start_pairing_for_kind_at(
        &self,
        req: PairingRequest,
        auth_kind: DeviceAuthKind,
        now_ms: u64,
    ) -> Result<PairingCodeInfo, AuthzError> {
        self.catalog
            .validate_workspace_ids(&req.allowed_workspaces)?;
        if req.allowed_workspaces.is_empty() || req.perms.is_empty() {
            return Err(AuthzError::ForbiddenWorkspace(
                "at least one workspace and permission required".into(),
            ));
        }

        let mut normalized_perms = req.perms.clone();
        if (normalized_perms.contains(&WorkspacePerm::Write)
            || normalized_perms.contains(&WorkspacePerm::Manage))
            && !normalized_perms.contains(&WorkspacePerm::View)
        {
            normalized_perms.push(WorkspacePerm::View);
        }
        normalized_perms.sort();
        normalized_perms.dedup();

        let pairing_code = generate_high_entropy_token(24);
        let code_hash = sha256_bytes(pairing_code.as_bytes());
        let pairing_id = Uuid::new_v4().to_string();
        let expires_at_unix_ms = now_ms.saturating_add(PAIRING_CODE_TTL_SECS * 1000);

        let mut guard = self.state.write().expect("registry lock poisoned");
        if let Some(ref replace_id) = req.replace_device_id {
            if !guard.devices.contains_key(replace_id) {
                return Err(AuthzError::DeviceNotFound(replace_id.clone()));
            }
        }
        guard.pairing_window = Some(ActivePairingWindow {
            pairing_id: pairing_id.clone(),
            code_hash,
            label: req.label.clone(),
            auth_kind,
            allowed_workspaces: req.allowed_workspaces.clone(),
            perms: normalized_perms.clone(),
            replace_device_id: req.replace_device_id,
            expires_at_unix_ms,
            failed_attempts: 0,
        });

        Ok(PairingCodeInfo {
            pairing_id,
            pairing_code,
            label: req.label,
            auth_kind,
            allowed_workspaces: req.allowed_workspaces,
            perms: normalized_perms,
            expires_at_unix_ms,
        })
    }

    /// Validate submitted pairing code during `/v1/auth/pair/begin` (WebAuthn-only).
    /// Constant-time checked; 3 consecutive wrong attempts immediately invalidate the code (`docs/02 §3.1`).
    pub fn verify_pairing_code(&self, submitted_code: &str) -> Result<(String, String), AuthzError> {
        self.verify_pairing_code_for_kind_at(
            submitted_code,
            DeviceAuthKind::WebAuthn,
            now_unix_ms(),
        )
    }

    pub fn verify_pairing_code_at(
        &self,
        submitted_code: &str,
        now_ms: u64,
    ) -> Result<(String, String), AuthzError> {
        self.verify_pairing_code_for_kind_at(submitted_code, DeviceAuthKind::WebAuthn, now_ms)
    }

    /// Validate submitted pairing code during `/v1/native/auth/pair/begin` (NativeKey-only).
    pub fn verify_native_pairing_code(
        &self,
        submitted_code: &str,
    ) -> Result<(String, String), AuthzError> {
        self.verify_pairing_code_for_kind_at(
            submitted_code,
            DeviceAuthKind::NativeKey,
            now_unix_ms(),
        )
    }

    pub fn verify_pairing_code_for_kind_at(
        &self,
        submitted_code: &str,
        expected_kind: DeviceAuthKind,
        now_ms: u64,
    ) -> Result<(String, String), AuthzError> {
        let mut guard = self.state.write().expect("registry lock poisoned");
        let Some(window) = guard.pairing_window.as_mut() else {
            return Err(AuthzError::NoActivePairing);
        };
        if now_ms >= window.expires_at_unix_ms {
            guard.pairing_window = None;
            return Err(AuthzError::PairingExpired);
        }
        if window.auth_kind != expected_kind {
            return Err(AuthzError::AuthKindMismatch);
        }
        let submitted_hash = sha256_bytes(submitted_code.as_bytes());
        let eq: bool = submitted_hash.ct_eq(&window.code_hash).into();
        if !eq {
            window.failed_attempts += 1;
            if window.failed_attempts >= PAIRING_MAX_FAILED_ATTEMPTS {
                guard.pairing_window = None;
                return Err(AuthzError::PairingLockedOut);
            }
            return Err(AuthzError::InvalidPairingCode);
        }
        Ok((window.pairing_id.clone(), window.label.clone()))
    }

    /// Atomically consume a WebAuthn pairing window, optionally replace old device, persist new trusted device,
    /// and mint an initial in-memory `WebCookie` `AuthSession` returning `(raw_sid_token, AuthSessionInfo)`.
    pub fn complete_pairing(
        &self,
        pairing_id: &str,
        reg: DeviceRegistration,
    ) -> Result<(String, AuthSessionInfo), AuthzError> {
        self.complete_pairing_at(pairing_id, reg, now_unix_ms())
    }

    pub fn complete_pairing_at(
        &self,
        pairing_id: &str,
        reg: DeviceRegistration,
        now_ms: u64,
    ) -> Result<(String, AuthSessionInfo), AuthzError> {
        let mut guard = self.state.write().expect("registry lock poisoned");
        let Some(window) = guard.pairing_window.as_ref() else {
            return Err(AuthzError::NoActivePairing);
        };
        if window.pairing_id != pairing_id {
            return Err(AuthzError::NoActivePairing);
        }
        if window.auth_kind != DeviceAuthKind::WebAuthn {
            return Err(AuthzError::AuthKindMismatch);
        }
        if now_ms >= window.expires_at_unix_ms {
            guard.pairing_window = None;
            return Err(AuthzError::PairingExpired);
        }

        // Single-use burn!
        let window = guard.pairing_window.take().expect("checked Some");

        // Atomically replace old device if `--replace <old_device_id>` was given (`docs/02 §3.3`).
        if let Some(old_id) = window.replace_device_id.as_deref() {
            revoke_device_locked(&mut guard, old_id);
        }

        let device_id = Uuid::new_v4().to_string();
        let device = TrustedDevice {
            device_id: device_id.clone(),
            label: window.label.clone(),
            auth_kind: DeviceAuthKind::WebAuthn,
            keystore_backend: None,
            cred_id: reg.cred_id.clone(),
            public_key: reg.public_key,
            sign_count: reg.sign_count,
            bound_tailscale_node_id: reg.bound_tailscale_node_id.clone(),
            allowed_workspaces: window.allowed_workspaces,
            perms: window.perms,
            created_at_unix_ms: now_ms,
        };

        guard
            .cred_to_device
            .insert(device.cred_id.clone(), device.device_id.clone());
        guard.devices.insert(device.device_id.clone(), device.clone());
        persist_devices_locked(&self.devices_file_path, &guard.devices)?;

        let (raw_token, info) =
            self.create_session_locked(&mut guard, &device, SessionKind::WebCookie, now_ms);
        Ok((raw_token, info))
    }

    /// Atomically consume a NativeKey pairing window, optionally replace old device, persist new trusted native device,
    /// and mint an initial in-memory `NativeBearer` `AuthSession` returning `(raw_bearer_token, AuthSessionInfo)`.
    pub fn complete_native_pairing(
        &self,
        pairing_id: &str,
        reg: NativeDeviceRegistration,
    ) -> Result<(String, AuthSessionInfo), AuthzError> {
        self.complete_native_pairing_at(pairing_id, reg, now_unix_ms())
    }

    pub fn complete_native_pairing_at(
        &self,
        pairing_id: &str,
        reg: NativeDeviceRegistration,
        now_ms: u64,
    ) -> Result<(String, AuthSessionInfo), AuthzError> {
        let mut guard = self.state.write().expect("registry lock poisoned");
        let Some(window) = guard.pairing_window.as_ref() else {
            return Err(AuthzError::NoActivePairing);
        };
        if window.pairing_id != pairing_id {
            return Err(AuthzError::NoActivePairing);
        }
        if window.auth_kind != DeviceAuthKind::NativeKey {
            return Err(AuthzError::AuthKindMismatch);
        }
        if now_ms >= window.expires_at_unix_ms {
            guard.pairing_window = None;
            return Err(AuthzError::PairingExpired);
        }

        // Single-use burn!
        let window = guard.pairing_window.take().expect("checked Some");

        if let Some(old_id) = window.replace_device_id.as_deref() {
            revoke_device_locked(&mut guard, old_id);
        }

        let device_id = Uuid::new_v4().to_string();
        let device = TrustedDevice {
            device_id: device_id.clone(),
            label: window.label.clone(),
            auth_kind: DeviceAuthKind::NativeKey,
            keystore_backend: Some(reg.keystore_backend),
            cred_id: Vec::new(),
            public_key: reg.public_key,
            sign_count: reg.sign_count,
            bound_tailscale_node_id: reg.bound_tailscale_node_id.clone(),
            allowed_workspaces: window.allowed_workspaces,
            perms: window.perms,
            created_at_unix_ms: now_ms,
        };

        guard.devices.insert(device.device_id.clone(), device.clone());
        persist_devices_locked(&self.devices_file_path, &guard.devices)?;

        let (raw_token, info) =
            self.create_session_locked(&mut guard, &device, SessionKind::NativeBearer, now_ms);
        Ok((raw_token, info))
    }

    /// Look up registered WebAuthn credentials bound to a specific Tailscale `StableNodeID` for browser login.
    /// Strictly excludes `DeviceAuthKind::NativeKey` devices.
    pub fn credentials_for_node(&self, stable_node_id: &str) -> Vec<Vec<u8>> {
        let guard = self.state.read().expect("registry lock poisoned");
        guard
            .devices
            .values()
            .filter(|d| {
                d.auth_kind == DeviceAuthKind::WebAuthn
                    && d.bound_tailscale_node_id == stable_node_id
                    && !d.cred_id.is_empty()
            })
            .map(|d| d.cred_id.clone())
            .collect()
    }

    /// Look up the single registered WebAuthn credential ID for a specific `device_id`
    /// (used to narrow `allowCredentials` during `/v1/auth/reassert`).
    pub fn credential_for_device(&self, device_id: &str) -> Option<Vec<u8>> {
        let guard = self.state.read().expect("registry lock poisoned");
        guard
            .devices
            .get(device_id)
            .filter(|d| d.auth_kind == DeviceAuthKind::WebAuthn && !d.cred_id.is_empty())
            .map(|d| d.cred_id.clone())
    }

    /// Look up trusted WebAuthn device by `cred_id` (strictly excludes `NativeKey` devices).
    pub fn find_device_by_cred_id(&self, cred_id: &[u8]) -> Option<TrustedDevice> {
        let guard = self.state.read().expect("registry lock poisoned");
        let dev_id = guard.cred_to_device.get(cred_id)?;
        guard
            .devices
            .get(dev_id)
            .filter(|d| d.auth_kind == DeviceAuthKind::WebAuthn)
            .cloned()
    }

    /// Look up trusted `NativeKey` device by `device_id` (strictly excludes `WebAuthn` devices).
    pub fn find_native_device(&self, device_id: &str) -> Option<TrustedDevice> {
        let guard = self.state.read().expect("registry lock poisoned");
        guard
            .devices
            .get(device_id)
            .filter(|d| d.auth_kind == DeviceAuthKind::NativeKey)
            .cloned()
    }

    /// Atomically finalize WebAuthn login after cryptographic signature verification:
    /// re-checks device was NOT concurrently revoked, validates sign_count progression,
    /// updates sign_count, and creates an `AuthSession`.
    pub fn complete_login(
        &self,
        device_id: &str,
        peer_stable_node_id: &str,
        new_sign_count: u32,
    ) -> Result<(String, AuthSessionInfo), AuthzError> {
        self.complete_login_at(device_id, peer_stable_node_id, new_sign_count, now_unix_ms())
    }

    pub fn complete_login_at(
        &self,
        device_id: &str,
        peer_stable_node_id: &str,
        new_sign_count: u32,
        now_ms: u64,
    ) -> Result<(String, AuthSessionInfo), AuthzError> {
        let mut guard = self.state.write().expect("registry lock poisoned");
        let (device_clone, need_persist) = {
            let Some(dev) = guard.devices.get_mut(device_id) else {
                return Err(AuthzError::DeviceNotFound(device_id.to_owned()));
            };
            if dev.auth_kind != DeviceAuthKind::WebAuthn {
                return Err(AuthzError::AuthKindMismatch);
            }
            if dev.bound_tailscale_node_id != peer_stable_node_id {
                return Err(AuthzError::NodeMismatch);
            }
            if (dev.sign_count > 0 || new_sign_count > 0) && new_sign_count <= dev.sign_count {
                return Err(AuthzError::SignCountRollback);
            }
            let updated = if new_sign_count > dev.sign_count {
                dev.sign_count = new_sign_count;
                true
            } else {
                false
            };
            (dev.clone(), updated)
        };
        if need_persist {
            let _ = persist_devices_locked(&self.devices_file_path, &guard.devices);
        }
        let (raw_token, info) = self.create_session_locked(
            &mut guard,
            &device_clone,
            SessionKind::WebCookie,
            now_ms,
        );
        Ok((raw_token, info))
    }

    /// Atomically finalize independent native keystore login after PoP signature verification:
    /// verifies device is `NativeKey`, not concurrently revoked, node matches, and `new_sign_count > stored`.
    pub fn complete_native_login(
        &self,
        device_id: &str,
        peer_stable_node_id: &str,
        new_sign_count: u32,
    ) -> Result<(String, AuthSessionInfo), AuthzError> {
        self.complete_native_login_at(device_id, peer_stable_node_id, new_sign_count, now_unix_ms())
    }

    pub fn complete_native_login_at(
        &self,
        device_id: &str,
        peer_stable_node_id: &str,
        new_sign_count: u32,
        now_ms: u64,
    ) -> Result<(String, AuthSessionInfo), AuthzError> {
        let mut guard = self.state.write().expect("registry lock poisoned");
        let device_clone = {
            let Some(dev) = guard.devices.get_mut(device_id) else {
                return Err(AuthzError::DeviceNotFound(device_id.to_owned()));
            };
            if dev.auth_kind != DeviceAuthKind::NativeKey {
                return Err(AuthzError::AuthKindMismatch);
            }
            if dev.bound_tailscale_node_id != peer_stable_node_id {
                return Err(AuthzError::NodeMismatch);
            }
            if new_sign_count <= dev.sign_count {
                return Err(AuthzError::SignCountRollback);
            }
            dev.sign_count = new_sign_count;
            dev.clone()
        };
        persist_devices_locked(&self.devices_file_path, &guard.devices)?;
        let (raw_token, info) = self.create_session_locked(
            &mut guard,
            &device_clone,
            SessionKind::NativeBearer,
            now_ms,
        );
        Ok((raw_token, info))
    }

    /// Extend an active `AuthSession` after WebAuthn `/v1/auth/reassert` succeeds,
    /// and notify all active WebSockets bound to that session to extend their expiry timers.
    pub fn reassert_session(
        &self,
        raw_sid_token: &str,
        device_id: &str,
        peer_stable_node_id: &str,
        new_sign_count: u32,
    ) -> Result<AuthSessionInfo, AuthzError> {
        self.reassert_session_at(
            raw_sid_token,
            device_id,
            peer_stable_node_id,
            new_sign_count,
            now_unix_ms(),
        )
    }

    pub fn reassert_session_at(
        &self,
        raw_sid_token: &str,
        device_id: &str,
        peer_stable_node_id: &str,
        new_sign_count: u32,
        now_ms: u64,
    ) -> Result<AuthSessionInfo, AuthzError> {
        let sid_hash = SessionIdHash::from_raw_token(raw_sid_token);
        let mut guard = self.state.write().expect("registry lock poisoned");

        // Validate session existence, kind, ownership, node binding, and liveness BEFORE mutating
        // or persisting `dev.sign_count` on disk.
        {
            let Some(session) = guard.sessions.get(&sid_hash) else {
                return Err(AuthzError::Unauthenticated);
            };
            if session.kind != SessionKind::WebCookie {
                return Err(AuthzError::Unauthenticated);
            }
            if session.device_id != device_id {
                return Err(AuthzError::Unauthenticated);
            }
            if session.bound_tailscale_node_id != peer_stable_node_id {
                return Err(AuthzError::NodeMismatch);
            }
            if session.is_expired(now_ms) {
                guard.sessions.remove(&sid_hash);
                return Err(AuthzError::SessionExpired);
            }
        }

        let (dev_clone, need_persist) = {
            let Some(dev) = guard.devices.get_mut(device_id) else {
                return Err(AuthzError::DeviceNotFound(device_id.to_owned()));
            };
            if dev.auth_kind != DeviceAuthKind::WebAuthn {
                return Err(AuthzError::AuthKindMismatch);
            }
            if dev.bound_tailscale_node_id != peer_stable_node_id {
                return Err(AuthzError::NodeMismatch);
            }
            if (dev.sign_count > 0 || new_sign_count > 0) && new_sign_count <= dev.sign_count {
                return Err(AuthzError::SignCountRollback);
            }
            let updated = if new_sign_count > dev.sign_count {
                dev.sign_count = new_sign_count;
                true
            } else {
                false
            };
            (dev.clone(), updated)
        };
        if need_persist {
            let _ = persist_devices_locked(&self.devices_file_path, &guard.devices);
        }

        let session = guard
            .sessions
            .get_mut(&sid_hash)
            .expect("session verified above");
        session.idle_exp_ms = now_ms.saturating_add(self.idle_ttl_ms);
        session.abs_exp_ms = now_ms.saturating_add(self.abs_ttl_ms);
        let new_deadline = session.effective_deadline_ms();

        for conn in guard.active_connections.values() {
            if conn.sid_hash == sid_hash {
                let _ = conn
                    .control_tx
                    .send(ConnectionControlEvent::SessionDeadlineUpdated {
                        new_deadline_unix_ms: new_deadline,
                        explicit_renewal: true,
                    });
            }
        }

        Ok(AuthSessionInfo {
            sid_hash,
            device_id: dev_clone.device_id,
            label: dev_clone.label,
            bound_tailscale_node_id: dev_clone.bound_tailscale_node_id,
            allowed_workspaces: dev_clone.allowed_workspaces,
            perms: dev_clone.perms,
            expires_at_unix_ms: new_deadline,
        })
    }

    /// Extend an active `NativeBearer` session after keystore PoP renewal succeeds,
    /// and notify all active native WebSockets bound to that session.
    pub fn renew_native_session(
        &self,
        raw_bearer_token: &str,
        device_id: &str,
        peer_stable_node_id: &str,
        new_sign_count: u32,
    ) -> Result<AuthSessionInfo, AuthzError> {
        self.renew_native_session_at(
            raw_bearer_token,
            device_id,
            peer_stable_node_id,
            new_sign_count,
            now_unix_ms(),
        )
    }

    pub fn renew_native_session_at(
        &self,
        raw_bearer_token: &str,
        device_id: &str,
        peer_stable_node_id: &str,
        new_sign_count: u32,
        now_ms: u64,
    ) -> Result<AuthSessionInfo, AuthzError> {
        let sid_hash = SessionIdHash::from_raw_token(raw_bearer_token);
        let mut guard = self.state.write().expect("registry lock poisoned");

        {
            let Some(session) = guard.sessions.get(&sid_hash) else {
                return Err(AuthzError::Unauthenticated);
            };
            if session.kind != SessionKind::NativeBearer {
                return Err(AuthzError::Unauthenticated);
            }
            if session.device_id != device_id {
                return Err(AuthzError::Unauthenticated);
            }
            if session.bound_tailscale_node_id != peer_stable_node_id {
                return Err(AuthzError::NodeMismatch);
            }
            if session.is_expired(now_ms) {
                guard.sessions.remove(&sid_hash);
                return Err(AuthzError::SessionExpired);
            }
        }

        let dev_clone = {
            let Some(dev) = guard.devices.get_mut(device_id) else {
                return Err(AuthzError::DeviceNotFound(device_id.to_owned()));
            };
            if dev.auth_kind != DeviceAuthKind::NativeKey {
                return Err(AuthzError::AuthKindMismatch);
            }
            if dev.bound_tailscale_node_id != peer_stable_node_id {
                return Err(AuthzError::NodeMismatch);
            }
            if new_sign_count <= dev.sign_count {
                return Err(AuthzError::SignCountRollback);
            }
            dev.sign_count = new_sign_count;
            dev.clone()
        };
        persist_devices_locked(&self.devices_file_path, &guard.devices)?;

        let nat_idle = self.native_idle_ttl_ms();
        let nat_abs = self.native_abs_ttl_ms();
        let session = guard
            .sessions
            .get_mut(&sid_hash)
            .expect("session verified above");
        session.idle_ttl_ms = nat_idle;
        session.idle_exp_ms = now_ms.saturating_add(nat_idle);
        session.abs_exp_ms = now_ms.saturating_add(nat_abs);
        let new_deadline = session.effective_deadline_ms();

        for conn in guard.active_connections.values() {
            if conn.sid_hash == sid_hash {
                let _ = conn
                    .control_tx
                    .send(ConnectionControlEvent::SessionDeadlineUpdated {
                        new_deadline_unix_ms: new_deadline,
                        explicit_renewal: true,
                    });
            }
        }

        Ok(AuthSessionInfo {
            sid_hash,
            device_id: dev_clone.device_id,
            label: dev_clone.label,
            bound_tailscale_node_id: dev_clone.bound_tailscale_node_id,
            allowed_workspaces: dev_clone.allowed_workspaces,
            perms: dev_clone.perms,
            expires_at_unix_ms: new_deadline,
        })
    }

    /// Validate a `__Host-mlca_sid` cookie token and peer `WhoIs.StableNodeID` (WebCookie-only).
    pub fn validate_session_cookie(
        &self,
        raw_sid_token: &str,
        peer_stable_node_id: &str,
    ) -> Result<AuthSessionInfo, AuthzError> {
        self.validate_session_for_kind_at(
            raw_sid_token,
            peer_stable_node_id,
            SessionKind::WebCookie,
            DeviceAuthKind::WebAuthn,
            now_unix_ms(),
        )
    }

    pub fn validate_session_cookie_at(
        &self,
        raw_sid_token: &str,
        peer_stable_node_id: &str,
        now_ms: u64,
    ) -> Result<AuthSessionInfo, AuthzError> {
        self.validate_session_for_kind_at(
            raw_sid_token,
            peer_stable_node_id,
            SessionKind::WebCookie,
            DeviceAuthKind::WebAuthn,
            now_ms,
        )
    }

    /// Validate an independent native `Authorization: Bearer` token and peer `WhoIs.StableNodeID` (NativeBearer-only).
    pub fn validate_native_bearer(
        &self,
        raw_bearer_token: &str,
        peer_stable_node_id: &str,
    ) -> Result<AuthSessionInfo, AuthzError> {
        self.validate_session_for_kind_at(
            raw_bearer_token,
            peer_stable_node_id,
            SessionKind::NativeBearer,
            DeviceAuthKind::NativeKey,
            now_unix_ms(),
        )
    }

    pub fn validate_native_bearer_at(
        &self,
        raw_bearer_token: &str,
        peer_stable_node_id: &str,
        now_ms: u64,
    ) -> Result<AuthSessionInfo, AuthzError> {
        self.validate_session_for_kind_at(
            raw_bearer_token,
            peer_stable_node_id,
            SessionKind::NativeBearer,
            DeviceAuthKind::NativeKey,
            now_ms,
        )
    }

    fn validate_session_for_kind_at(
        &self,
        raw_token: &str,
        peer_stable_node_id: &str,
        expected_session_kind: SessionKind,
        expected_device_kind: DeviceAuthKind,
        now_ms: u64,
    ) -> Result<AuthSessionInfo, AuthzError> {
        let sid_hash = SessionIdHash::from_raw_token(raw_token);
        let guard = self.state.read().expect("registry lock poisoned");
        let Some(session) = guard.sessions.get(&sid_hash) else {
            return Err(AuthzError::Unauthenticated);
        };
        if session.kind != expected_session_kind {
            return Err(AuthzError::Unauthenticated);
        }
        if session.bound_tailscale_node_id != peer_stable_node_id {
            return Err(AuthzError::NodeMismatch);
        }
        if session.is_expired(now_ms) {
            return Err(AuthzError::SessionExpired);
        }
        let Some(dev) = guard.devices.get(&session.device_id) else {
            return Err(AuthzError::DeviceNotFound(session.device_id.clone()));
        };
        if dev.auth_kind != expected_device_kind {
            return Err(AuthzError::AuthKindMismatch);
        }
        if dev.bound_tailscale_node_id != peer_stable_node_id {
            return Err(AuthzError::NodeMismatch);
        }
        Ok(AuthSessionInfo {
            sid_hash,
            device_id: dev.device_id.clone(),
            label: dev.label.clone(),
            bound_tailscale_node_id: dev.bound_tailscale_node_id.clone(),
            allowed_workspaces: dev.allowed_workspaces.clone(),
            perms: dev.perms.clone(),
            expires_at_unix_ms: session.effective_deadline_ms(),
        })
    }

    /// Destroy `WebCookie` `AuthSession`, purge its pending `ws_ticket`s, and immediately disconnect
    /// active WebSockets bound to that session (`Close(4403, "session_expired")`).
    pub fn logout_session(&self, raw_sid_token: &str) {
        let sid_hash = SessionIdHash::from_raw_token(raw_sid_token);
        let is_web = {
            let guard = self.state.read().expect("registry lock poisoned");
            guard
                .sessions
                .get(&sid_hash)
                .map(|s| s.kind == SessionKind::WebCookie)
                .unwrap_or(false)
        };
        if is_web {
            self.expire_session_by_hash(sid_hash);
        }
    }

    /// Destroy a `NativeBearer` session belonging to `peer_stable_node_id` and kick its active native WebSockets (`4403`).
    pub fn logout_native_session(
        &self,
        raw_bearer_token: &str,
        peer_stable_node_id: &str,
    ) -> Result<(), AuthzError> {
        let info = self.validate_native_bearer(raw_bearer_token, peer_stable_node_id)?;
        self.expire_session_by_hash(info.sid_hash);
        Ok(())
    }

    pub fn expire_session_by_hash(&self, sid_hash: SessionIdHash) {
        let mut guard = self.state.write().expect("registry lock poisoned");
        guard.sessions.remove(&sid_hash);
        guard.ws_tickets.retain(|_, t| t.sid_hash != sid_hash);
        let mut expired_conns = Vec::new();
        for (&cid, entry) in &guard.active_connections {
            if entry.sid_hash == sid_hash {
                let _ = entry.control_tx.send(ConnectionControlEvent::SessionExpired);
                expired_conns.push(cid);
            }
        }
        for cid in expired_conns {
            guard.active_connections.remove(&cid);
        }
    }

    /// Issue a 15-second single-use `ws_ticket` for browser WebSocket upgrade (`POST /v1/auth/ws-ticket`).
    pub fn issue_ws_ticket(
        &self,
        raw_sid_token: &str,
        peer_stable_node_id: &str,
    ) -> Result<WsTicketIssued, AuthzError> {
        self.issue_ws_ticket_for_kind_at(
            raw_sid_token,
            peer_stable_node_id,
            SessionKind::WebCookie,
            DeviceAuthKind::WebAuthn,
            now_unix_ms(),
        )
    }

    pub fn issue_ws_ticket_at(
        &self,
        raw_sid_token: &str,
        peer_stable_node_id: &str,
        now_ms: u64,
    ) -> Result<WsTicketIssued, AuthzError> {
        self.issue_ws_ticket_for_kind_at(
            raw_sid_token,
            peer_stable_node_id,
            SessionKind::WebCookie,
            DeviceAuthKind::WebAuthn,
            now_ms,
        )
    }

    /// Issue a 15-second single-use `ws_ticket` for native WebSocket upgrade (`POST /v1/native/auth/ws-ticket`).
    pub fn issue_native_ws_ticket(
        &self,
        raw_bearer_token: &str,
        peer_stable_node_id: &str,
    ) -> Result<WsTicketIssued, AuthzError> {
        self.issue_ws_ticket_for_kind_at(
            raw_bearer_token,
            peer_stable_node_id,
            SessionKind::NativeBearer,
            DeviceAuthKind::NativeKey,
            now_unix_ms(),
        )
    }

    pub fn issue_native_ws_ticket_at(
        &self,
        raw_bearer_token: &str,
        peer_stable_node_id: &str,
        now_ms: u64,
    ) -> Result<WsTicketIssued, AuthzError> {
        self.issue_ws_ticket_for_kind_at(
            raw_bearer_token,
            peer_stable_node_id,
            SessionKind::NativeBearer,
            DeviceAuthKind::NativeKey,
            now_ms,
        )
    }

    fn issue_ws_ticket_for_kind_at(
        &self,
        raw_token: &str,
        peer_stable_node_id: &str,
        expected_session_kind: SessionKind,
        expected_device_kind: DeviceAuthKind,
        now_ms: u64,
    ) -> Result<WsTicketIssued, AuthzError> {
        let sid_hash = SessionIdHash::from_raw_token(raw_token);
        let mut guard = self.state.write().expect("registry lock poisoned");

        // Opportunistically sweep expired tickets.
        guard
            .ws_tickets
            .retain(|_, rec| now_ms < rec.expires_at_unix_ms);

        let Some(session) = guard.sessions.get(&sid_hash).cloned() else {
            return Err(AuthzError::Unauthenticated);
        };
        if session.kind != expected_session_kind {
            return Err(AuthzError::Unauthenticated);
        }
        if session.bound_tailscale_node_id != peer_stable_node_id {
            return Err(AuthzError::NodeMismatch);
        }
        if session.is_expired(now_ms) {
            guard.sessions.remove(&sid_hash);
            return Err(AuthzError::SessionExpired);
        }
        let Some(dev) = guard.devices.get(&session.device_id) else {
            return Err(AuthzError::DeviceNotFound(session.device_id));
        };
        if dev.auth_kind != expected_device_kind {
            return Err(AuthzError::AuthKindMismatch);
        }
        if dev.bound_tailscale_node_id != peer_stable_node_id {
            return Err(AuthzError::NodeMismatch);
        }

        let ws_ticket = generate_high_entropy_token(24);
        let ticket_hash = sha256_bytes(ws_ticket.as_bytes());
        guard.ws_tickets.insert(
            ticket_hash,
            WsTicketRecord {
                kind: expected_session_kind,
                sid_hash,
                device_id: session.device_id,
                bound_tailscale_node_id: session.bound_tailscale_node_id,
                expires_at_unix_ms: now_ms.saturating_add(WS_TICKET_TTL_SECS * 1000),
            },
        );

        Ok(WsTicketIssued {
            ws_ticket,
            ttl_secs: WS_TICKET_TTL_SECS,
        })
    }

    /// Atomically consume a single-use browser `ws_ticket`, re-verify session + device non-revocation + WhoIs,
    /// AND register the active WebSocket connection inside the SAME write-lock critical section!
    /// Guarantees ZERO leaked connections under concurrent `revoke_device` (`docs/02 §3.3`).
    pub fn consume_ws_ticket_and_register(
        self: &Arc<Self>,
        raw_sid_token: &str,
        raw_ws_ticket: &str,
        peer_stable_node_id: &str,
    ) -> Result<ActiveConnectionGuard, AuthzError> {
        self.consume_ws_ticket_for_kind_and_register_at(
            raw_sid_token,
            raw_ws_ticket,
            peer_stable_node_id,
            SessionKind::WebCookie,
            DeviceAuthKind::WebAuthn,
            now_unix_ms(),
        )
    }

    pub fn consume_ws_ticket_and_register_at(
        self: &Arc<Self>,
        raw_sid_token: &str,
        raw_ws_ticket: &str,
        peer_stable_node_id: &str,
        now_ms: u64,
    ) -> Result<ActiveConnectionGuard, AuthzError> {
        self.consume_ws_ticket_for_kind_and_register_at(
            raw_sid_token,
            raw_ws_ticket,
            peer_stable_node_id,
            SessionKind::WebCookie,
            DeviceAuthKind::WebAuthn,
            now_ms,
        )
    }

    /// Atomically consume a single-use native `ws_ticket`, re-verify `NativeBearer` session +
    /// `NativeKey` device non-revocation + WhoIs, AND register the active WebSocket connection
    /// inside the SAME write-lock critical section!
    pub fn consume_native_ws_ticket_and_register(
        self: &Arc<Self>,
        raw_bearer_token: &str,
        raw_ws_ticket: &str,
        peer_stable_node_id: &str,
    ) -> Result<ActiveConnectionGuard, AuthzError> {
        self.consume_ws_ticket_for_kind_and_register_at(
            raw_bearer_token,
            raw_ws_ticket,
            peer_stable_node_id,
            SessionKind::NativeBearer,
            DeviceAuthKind::NativeKey,
            now_unix_ms(),
        )
    }

    pub fn consume_native_ws_ticket_and_register_at(
        self: &Arc<Self>,
        raw_bearer_token: &str,
        raw_ws_ticket: &str,
        peer_stable_node_id: &str,
        now_ms: u64,
    ) -> Result<ActiveConnectionGuard, AuthzError> {
        self.consume_ws_ticket_for_kind_and_register_at(
            raw_bearer_token,
            raw_ws_ticket,
            peer_stable_node_id,
            SessionKind::NativeBearer,
            DeviceAuthKind::NativeKey,
            now_ms,
        )
    }

    fn consume_ws_ticket_for_kind_and_register_at(
        self: &Arc<Self>,
        raw_token: &str,
        raw_ws_ticket: &str,
        peer_stable_node_id: &str,
        expected_session_kind: SessionKind,
        expected_device_kind: DeviceAuthKind,
        now_ms: u64,
    ) -> Result<ActiveConnectionGuard, AuthzError> {
        let sid_hash = SessionIdHash::from_raw_token(raw_token);
        let ticket_hash = sha256_bytes(raw_ws_ticket.as_bytes());
        let mut guard = self.state.write().expect("registry lock poisoned");

        // Atomically pop & destroy ws_ticket immediately to defeat any replay race.
        let Some(ticket) = guard.ws_tickets.remove(&ticket_hash) else {
            return Err(AuthzError::InvalidWsTicket);
        };
        if ticket.kind != expected_session_kind {
            return Err(AuthzError::InvalidWsTicket);
        }
        if now_ms >= ticket.expires_at_unix_ms {
            return Err(AuthzError::InvalidWsTicket);
        }
        if ticket.sid_hash != sid_hash {
            return Err(AuthzError::InvalidWsTicket);
        }
        if ticket.bound_tailscale_node_id != peer_stable_node_id {
            return Err(AuthzError::NodeMismatch);
        }

        let Some(session) = guard.sessions.get(&sid_hash).cloned() else {
            return Err(AuthzError::Unauthenticated);
        };
        if session.kind != expected_session_kind {
            return Err(AuthzError::Unauthenticated);
        }
        if session.is_expired(now_ms) {
            guard.sessions.remove(&sid_hash);
            return Err(AuthzError::SessionExpired);
        }

        let Some(dev) = guard.devices.get(&ticket.device_id).cloned() else {
            return Err(AuthzError::DeviceNotFound(ticket.device_id));
        };
        if dev.auth_kind != expected_device_kind {
            return Err(AuthzError::AuthKindMismatch);
        }
        if dev.bound_tailscale_node_id != peer_stable_node_id {
            return Err(AuthzError::NodeMismatch);
        }

        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let (control_tx, control_rx) = mpsc::unbounded_channel();
        guard.active_connections.insert(
            conn_id,
            ActiveConnectionEntry {
                device_id: dev.device_id.clone(),
                sid_hash,
                control_tx,
            },
        );

        Ok(ActiveConnectionGuard {
            conn_id,
            sid_hash,
            device_id: dev.device_id,
            label: dev.label,
            deadline_unix_ms: session.effective_deadline_ms(),
            control_rx,
            registry: Arc::clone(self),
        })
    }

    fn unregister_connection(&self, conn_id: ConnectionId) {
        if let Ok(mut guard) = self.state.write() {
            guard.active_connections.remove(&conn_id);
        }
    }

    /// Synchronous per-frame & check-at-sink authorization check (`docs/02 §3.3`, `docs/03 §1.3`).
    pub fn check_session_live(&self, sid_hash: SessionIdHash, device_id: &str) -> Result<EffectiveAuthz, AuthzError> {
        self.check_session_live_at(sid_hash, device_id, now_unix_ms())
    }

    pub fn check_session_live_at(
        &self,
        sid_hash: SessionIdHash,
        device_id: &str,
        now_ms: u64,
    ) -> Result<EffectiveAuthz, AuthzError> {
        let guard = self.state.read().expect("registry lock poisoned");
        let Some(dev) = guard.devices.get(device_id) else {
            return Err(AuthzError::DeviceNotFound(device_id.to_owned()));
        };
        let Some(session) = guard.sessions.get(&sid_hash) else {
            return Err(AuthzError::SessionExpired);
        };
        if session.device_id != device_id {
            return Err(AuthzError::Unauthenticated);
        }
        if session.is_expired(now_ms) {
            return Err(AuthzError::SessionExpired);
        }
        Ok(EffectiveAuthz {
            device_id: dev.device_id.clone(),
            allowed_workspaces: dev.allowed_workspaces.clone(),
            perms: dev.perms.clone(),
            expires_at_unix_ms: session.effective_deadline_ms(),
        })
    }

    /// Verify live session + device not revoked + specific workspace role (`view` / `write` / `manage`).
    pub fn authorize_workspace(
        &self,
        sid_hash: SessionIdHash,
        device_id: &str,
        workspace_id: &str,
        required: WorkspacePerm,
    ) -> Result<EffectiveAuthz, AuthzError> {
        self.authorize_workspace_at(sid_hash, device_id, workspace_id, required, now_unix_ms())
    }

    pub fn authorize_workspace_at(
        &self,
        sid_hash: SessionIdHash,
        device_id: &str,
        workspace_id: &str,
        required: WorkspacePerm,
        now_ms: u64,
    ) -> Result<EffectiveAuthz, AuthzError> {
        let authz = self.check_session_live_at(sid_hash, device_id, now_ms)?;
        if !authz.allowed_workspaces.iter().any(|w| w == workspace_id) {
            return Err(AuthzError::ForbiddenWorkspace(workspace_id.to_owned()));
        }
        let has_role = match required {
            WorkspacePerm::View => {
                authz.perms.contains(&WorkspacePerm::View)
                    || authz.perms.contains(&WorkspacePerm::Write)
                    || authz.perms.contains(&WorkspacePerm::Manage)
            }
            WorkspacePerm::Write => authz.perms.contains(&WorkspacePerm::Write),
            WorkspacePerm::Manage => authz.perms.contains(&WorkspacePerm::Manage),
        };
        if !has_role {
            return Err(AuthzError::ForbiddenRole {
                workspace_id: workspace_id.to_owned(),
                role: required.as_str(),
            });
        }
        Ok(authz)
    }

    /// Slide the idle timeout forward on legitimate user interaction (never exceeding `abs_exp_ms`).
    /// Throttled to >= 1 second increments under a fast read-lock precheck to avoid global write-lock
    /// contention and notification spam on rapid keystrokes.
    pub fn touch_activity(&self, sid_hash: SessionIdHash) -> Option<u64> {
        self.touch_activity_at(sid_hash, now_unix_ms())
    }

    pub fn touch_activity_at(&self, sid_hash: SessionIdHash, now_ms: u64) -> Option<u64> {
        {
            let guard = self.state.read().expect("registry lock poisoned");
            let session = guard.sessions.get(&sid_hash)?;
            if session.is_expired(now_ms) {
                return None;
            }
            let old_deadline = session.effective_deadline_ms();
            let candidate = now_ms
                .saturating_add(session.idle_ttl_ms)
                .min(session.abs_exp_ms);
            if candidate < old_deadline.saturating_add(1_000) {
                return Some(old_deadline);
            }
        }

        let mut guard = self.state.write().expect("registry lock poisoned");
        let session = guard.sessions.get_mut(&sid_hash)?;
        if session.is_expired(now_ms) {
            return None;
        }
        let old_deadline = session.effective_deadline_ms();
        let candidate_idle = now_ms.saturating_add(session.idle_ttl_ms);
        session.idle_exp_ms = candidate_idle.min(session.abs_exp_ms);
        let new_deadline = session.effective_deadline_ms();
        if new_deadline >= old_deadline.saturating_add(1_000) {
            for conn in guard.active_connections.values() {
                if conn.sid_hash == sid_hash {
                    let _ = conn
                        .control_tx
                        .send(ConnectionControlEvent::SessionDeadlineUpdated {
                            new_deadline_unix_ms: new_deadline,
                            explicit_renewal: false,
                        });
                }
            }
        }
        Some(new_deadline)
    }

    /// List all trusted devices and their current active connection counts (`mlca devices list`).
    pub fn list_devices(&self) -> Vec<TrustedDeviceView> {
        let guard = self.state.read().expect("registry lock poisoned");
        let mut counts: HashMap<&str, usize> = HashMap::new();
        for conn in guard.active_connections.values() {
            *counts.entry(conn.device_id.as_str()).or_insert(0) += 1;
        }
        let mut list: Vec<TrustedDeviceView> = guard
            .devices
            .values()
            .map(|d| d.to_view(*counts.get(d.device_id.as_str()).unwrap_or(&0)))
            .collect();
        list.sort_by(|a, b| a.created_at_unix_ms.cmp(&b.created_at_unix_ms));
        list
    }

    /// Online immediate permission/workspace update (`mlca devices update`).
    /// Notifies all active connections of the device to drop unauthorized subscriptions & write locks.
    pub fn update_device(
        &self,
        device_id: &str,
        allowed_workspaces: Vec<String>,
        perms: Vec<WorkspacePerm>,
    ) -> Result<TrustedDeviceView, AuthzError> {
        self.catalog.validate_workspace_ids(&allowed_workspaces)?;
        let mut normalized_perms = perms;
        if (normalized_perms.contains(&WorkspacePerm::Write)
            || normalized_perms.contains(&WorkspacePerm::Manage))
            && !normalized_perms.contains(&WorkspacePerm::View)
        {
            normalized_perms.push(WorkspacePerm::View);
        }
        normalized_perms.sort();
        normalized_perms.dedup();

        let mut guard = self.state.write().expect("registry lock poisoned");
        let Some(dev) = guard.devices.get_mut(device_id) else {
            return Err(AuthzError::DeviceNotFound(device_id.to_owned()));
        };
        dev.allowed_workspaces = allowed_workspaces.clone();
        dev.perms = normalized_perms.clone();
        let updated_clone = dev.clone();
        persist_devices_locked(&self.devices_file_path, &guard.devices)?;

        let mut active_count = 0usize;
        for conn in guard.active_connections.values() {
            if conn.device_id == device_id {
                active_count += 1;
                let _ = conn
                    .control_tx
                    .send(ConnectionControlEvent::PermissionsUpdated {
                        allowed_workspaces: allowed_workspaces.clone(),
                        perms: normalized_perms.clone(),
                    });
            }
        }

        Ok(updated_clone.to_view(active_count))
    }

    /// Immediate atomic device revocation (`mlca devices revoke <device_id>`).
    /// Inside one write lock: removes device, destroys all its AuthSessions & ws_tickets,
    /// persists `devices.json`, and immediately signals every active WS connection to close (`4401`).
    pub fn revoke_device(&self, device_id: &str) -> Result<usize, AuthzError> {
        let mut guard = self.state.write().expect("registry lock poisoned");
        if !guard.devices.contains_key(device_id) {
            return Err(AuthzError::DeviceNotFound(device_id.to_owned()));
        }
        let kicked = revoke_device_locked(&mut guard, device_id);
        persist_devices_locked(&self.devices_file_path, &guard.devices)?;
        Ok(kicked)
    }

    fn create_session_locked(
        &self,
        guard: &mut RegistryState,
        device: &TrustedDevice,
        kind: SessionKind,
        now_ms: u64,
    ) -> (String, AuthSessionInfo) {
        let (raw_token, idle_ttl_ms, abs_ttl_ms) = match kind {
            SessionKind::WebCookie => (
                generate_high_entropy_token(32),
                self.idle_ttl_ms,
                self.abs_ttl_ms,
            ),
            SessionKind::NativeBearer => (
                format!("{NATIVE_BEARER_PREFIX}{}", generate_high_entropy_token(32)),
                self.native_idle_ttl_ms(),
                self.native_abs_ttl_ms(),
            ),
        };
        let sid_hash = SessionIdHash::from_raw_token(&raw_token);
        let idle_exp_ms = now_ms.saturating_add(idle_ttl_ms);
        let abs_exp_ms = now_ms.saturating_add(abs_ttl_ms);
        let session = AuthSession {
            kind,
            device_id: device.device_id.clone(),
            bound_tailscale_node_id: device.bound_tailscale_node_id.clone(),
            idle_ttl_ms,
            idle_exp_ms,
            abs_exp_ms,
        };
        let expires_at_unix_ms = session.effective_deadline_ms();
        guard.sessions.insert(sid_hash, session);
        let info = AuthSessionInfo {
            sid_hash,
            device_id: device.device_id.clone(),
            label: device.label.clone(),
            bound_tailscale_node_id: device.bound_tailscale_node_id.clone(),
            allowed_workspaces: device.allowed_workspaces.clone(),
            perms: device.perms.clone(),
            expires_at_unix_ms,
        };
        (raw_token, info)
    }
}

fn revoke_device_locked(guard: &mut RegistryState, device_id: &str) -> usize {
    if let Some(removed) = guard.devices.remove(device_id) {
        if !removed.cred_id.is_empty() {
            guard.cred_to_device.remove(&removed.cred_id);
        }
    }
    guard.sessions.retain(|_, s| s.device_id != device_id);
    guard.ws_tickets.retain(|_, t| t.device_id != device_id);
    let mut kicked_ids = Vec::new();
    for (&cid, entry) in &guard.active_connections {
        if entry.device_id == device_id {
            let _ = entry.control_tx.send(ConnectionControlEvent::DeviceRevoked);
            kicked_ids.push(cid);
        }
    }
    let count = kicked_ids.len();
    for cid in kicked_ids {
        guard.active_connections.remove(&cid);
    }
    count
}

fn persist_devices_locked(
    path: &Path,
    devices: &HashMap<String, TrustedDevice>,
) -> Result<(), AuthzError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| AuthzError::Persistence(e.to_string()))?;
    }
    let mut list: Vec<TrustedDevice> = devices.values().cloned().collect();
    list.sort_by(|a, b| a.created_at_unix_ms.cmp(&b.created_at_unix_ms));
    let payload = DevicesFile {
        version: 1,
        devices: list,
    };
    let json = serde_json::to_string_pretty(&payload)
        .map_err(|e| AuthzError::Persistence(e.to_string()))?;

    let tmp_path = path.with_extension(format!("tmp.{}", Uuid::new_v4()));
    write_restricted_file(&tmp_path, json.as_bytes())?;
    std::fs::rename(&tmp_path, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        AuthzError::Persistence(e.to_string())
    })?;
    Ok(())
}

#[cfg(unix)]
fn write_restricted_file(path: &Path, data: &[u8]) -> Result<(), AuthzError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| AuthzError::Persistence(e.to_string()))?;
    file.write_all(data)
        .map_err(|e| AuthzError::Persistence(e.to_string()))?;
    file.sync_all()
        .map_err(|e| AuthzError::Persistence(e.to_string()))?;
    Ok(())
}

#[cfg(not(unix))]
fn write_restricted_file(path: &Path, data: &[u8]) -> Result<(), AuthzError> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
        .map_err(|e| AuthzError::Persistence(e.to_string()))?;
    file.write_all(data)
        .map_err(|e| AuthzError::Persistence(e.to_string()))?;
    file.sync_all()
        .map_err(|e| AuthzError::Persistence(e.to_string()))?;
    Ok(())
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(input);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn generate_high_entropy_token(num_bytes: usize) -> String {
    let mut raw = vec![0u8; num_bytes];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let encoded = URL_SAFE_NO_PAD.encode(&raw);
    raw.zeroize();
    encoded
}

mod b64url_bytes {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&URL_SAFE_NO_PAD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(deserializer)?;
        URL_SAFE_NO_PAD
            .decode(s.as_bytes())
            .map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mlca_protocol::MlcaConfig;
    use tempfile::tempdir;

    fn test_catalog() -> Catalog {
        let raw = r#"
[network]
tailnet_fqdn = "host.tailnet.ts.net"
tls_cert_path = "/tmp/cert.pem"
tls_key_path = "/tmp/key.pem"

[[workspaces]]
id = "ws-a"
display_name = "Workspace A"
kind = "wsl2"
distro = "Ubuntu-24.04"
wsl_user = "dev"
cwd = "/home/dev/a"

[[workspaces]]
id = "ws-b"
display_name = "Workspace B"
kind = "wsl2"
distro = "Ubuntu-24.04"
wsl_user = "dev"
cwd = "/home/dev/b"

[[tools]]
id = "codex"
display_name = "Codex"
family = "codex"
program = "/usr/bin/codex"
allowed_workspaces = ["ws-a", "ws-b"]
"#;
        let cfg = MlcaConfig::parse_and_validate(raw).unwrap();
        Catalog::from_config(&cfg)
    }

    #[test]
    fn pairing_code_lockout_and_single_use_burn() {
        let dir = tempdir().unwrap();
        let reg = UnifiedAuthRegistry::load_or_create(
            test_catalog(),
            dir.path().join("devices.json"),
            3600,
            7200,
        )
        .unwrap();

        let pair = reg
            .start_pairing_at(
                PairingRequest {
                    label: "iPhone".into(),
                    allowed_workspaces: vec!["ws-a".into()],
                    perms: vec![WorkspacePerm::View, WorkspacePerm::Write],
                    replace_device_id: None,
                },
                10_000,
            )
            .unwrap();

        // Wrong attempts 1 & 2 return InvalidPairingCode; 3rd invalidates immediately.
        assert_eq!(
            reg.verify_pairing_code_at("wrong-1", 11_000),
            Err(AuthzError::InvalidPairingCode)
        );
        assert_eq!(
            reg.verify_pairing_code_at("wrong-2", 12_000),
            Err(AuthzError::InvalidPairingCode)
        );
        assert_eq!(
            reg.verify_pairing_code_at("wrong-3", 13_000),
            Err(AuthzError::PairingLockedOut)
        );
        // Even the real code is now burned!
        assert_eq!(
            reg.verify_pairing_code_at(&pair.pairing_code, 14_000),
            Err(AuthzError::NoActivePairing)
        );
    }

    #[test]
    fn ws_ticket_single_use_and_atomic_revocation() {
        let dir = tempdir().unwrap();
        let reg = UnifiedAuthRegistry::load_or_create(
            test_catalog(),
            dir.path().join("devices.json"),
            60,
            120,
        )
        .unwrap();

        let pair = reg
            .start_pairing_at(
                PairingRequest {
                    label: "iPhone".into(),
                    allowed_workspaces: vec!["ws-a".into()],
                    perms: vec![WorkspacePerm::View, WorkspacePerm::Write],
                    replace_device_id: None,
                },
                1_000,
            )
            .unwrap();

        let (sid, session) = reg
            .complete_pairing_at(
                &pair.pairing_id,
                DeviceRegistration {
                    cred_id: vec![1, 2, 3, 4],
                    public_key: WebAuthnPublicKey::EdDsa { pubkey: [7u8; 32] },
                    sign_count: 1,
                    bound_tailscale_node_id: "node-iphone".into(),
                },
                2_000,
            )
            .unwrap();

        // Workspace isolation: ws-a allowed for write, ws-b forbidden, manage forbidden on ws-a.
        assert!(reg
            .authorize_workspace_at(session.sid_hash, &session.device_id, "ws-a", WorkspacePerm::Write, 3_000)
            .is_ok());
        assert!(matches!(
            reg.authorize_workspace_at(session.sid_hash, &session.device_id, "ws-b", WorkspacePerm::View, 3_000),
            Err(AuthzError::ForbiddenWorkspace(_))
        ));
        assert!(matches!(
            reg.authorize_workspace_at(session.sid_hash, &session.device_id, "ws-a", WorkspacePerm::Manage, 3_000),
            Err(AuthzError::ForbiddenRole { .. })
        ));

        // Issue two ws_tickets; first consumes cleanly, replay fails; second invalidated on revoke.
        let t1 = reg.issue_ws_ticket_at(&sid, "node-iphone", 3_000).unwrap();
        let t2 = reg.issue_ws_ticket_at(&sid, "node-iphone", 3_000).unwrap();

        let mut conn = reg
            .consume_ws_ticket_and_register_at(&sid, &t1.ws_ticket, "node-iphone", 4_000)
            .unwrap();
        // Replaying t1 MUST fail.
        assert_eq!(
            reg.consume_ws_ticket_and_register_at(&sid, &t1.ws_ticket, "node-iphone", 4_100)
                .unwrap_err(),
            AuthzError::InvalidWsTicket
        );

        // Revoke device -> active conn receives DeviceRevoked AND unconsumed t2 fails immediately!
        let kicked = reg.revoke_device(&session.device_id).unwrap();
        assert_eq!(kicked, 1);
        assert_eq!(
            conn.control_rx.try_recv().unwrap(),
            ConnectionControlEvent::DeviceRevoked
        );
        assert_eq!(
            reg.consume_ws_ticket_and_register_at(&sid, &t2.ws_ticket, "node-iphone", 4_200)
                .unwrap_err(),
            AuthzError::InvalidWsTicket
        );
    }

    #[test]
    fn online_device_update_notifies_active_connections() {
        let dir = tempdir().unwrap();
        let reg = UnifiedAuthRegistry::load_or_create(
            test_catalog(),
            dir.path().join("devices.json"),
            60,
            120,
        )
        .unwrap();

        let pair = reg
            .start_pairing_at(
                PairingRequest {
                    label: "Laptop".into(),
                    allowed_workspaces: vec!["ws-a".into(), "ws-b".into()],
                    perms: vec![WorkspacePerm::View, WorkspacePerm::Write],
                    replace_device_id: None,
                },
                1_000,
            )
            .unwrap();
        let (sid, session) = reg
            .complete_pairing_at(
                &pair.pairing_id,
                DeviceRegistration {
                    cred_id: vec![9, 9],
                    public_key: WebAuthnPublicKey::EdDsa { pubkey: [8u8; 32] },
                    sign_count: 1,
                    bound_tailscale_node_id: "node-laptop".into(),
                },
                2_000,
            )
            .unwrap();
        let ticket = reg.issue_ws_ticket_at(&sid, "node-laptop", 2_500).unwrap();
        let mut conn = reg
            .consume_ws_ticket_and_register_at(&sid, &ticket.ws_ticket, "node-laptop", 2_600)
            .unwrap();

        // Downgrade device online to ws-a view-only.
        reg.update_device(&session.device_id, vec!["ws-a".into()], vec![WorkspacePerm::View])
            .unwrap();

        assert_eq!(
            conn.control_rx.try_recv().unwrap(),
            ConnectionControlEvent::PermissionsUpdated {
                allowed_workspaces: vec!["ws-a".into()],
                perms: vec![WorkspacePerm::View],
            }
        );
        assert!(matches!(
            reg.authorize_workspace_at(session.sid_hash, &session.device_id, "ws-a", WorkspacePerm::Write, 3_000),
            Err(AuthzError::ForbiddenRole { .. })
        ));
    }

    #[test]
    fn physical_isolation_between_webauthn_and_native_devices_sessions_and_tickets() {
        let dir = tempdir().unwrap();
        let devices_path = dir.path().join("devices.json");
        let reg = UnifiedAuthRegistry::load_or_create(test_catalog(), devices_path.clone(), 60, 120)
            .unwrap();
        reg.configure_native_ttls(30, 90);

        // 1. WebAuthn pairing window rejects native verification
        let web_pair = reg
            .start_pairing_for_kind_at(
                PairingRequest {
                    label: "WebBrowser".into(),
                    allowed_workspaces: vec!["ws-a".into()],
                    perms: vec![WorkspacePerm::View, WorkspacePerm::Write],
                    replace_device_id: None,
                },
                DeviceAuthKind::WebAuthn,
                1_000,
            )
            .unwrap();
        assert_eq!(
            reg.verify_pairing_code_for_kind_at(
                &web_pair.pairing_code,
                DeviceAuthKind::NativeKey,
                1_100
            ),
            Err(AuthzError::AuthKindMismatch)
        );
        let (web_sid, web_sess) = reg
            .complete_pairing_at(
                &web_pair.pairing_id,
                DeviceRegistration {
                    cred_id: vec![1, 2, 3],
                    public_key: WebAuthnPublicKey::EdDsa { pubkey: [1u8; 32] },
                    sign_count: 1,
                    bound_tailscale_node_id: "node-shared".into(),
                },
                1_200,
            )
            .unwrap();

        // 2. Native pairing window rejects web verification
        let nat_pair = reg
            .start_pairing_for_kind_at(
                PairingRequest {
                    label: "NativeCLI".into(),
                    allowed_workspaces: vec!["ws-a".into()],
                    perms: vec![WorkspacePerm::View, WorkspacePerm::Write],
                    replace_device_id: None,
                },
                DeviceAuthKind::NativeKey,
                2_000,
            )
            .unwrap();
        assert_eq!(
            reg.verify_pairing_code_at(&nat_pair.pairing_code, 2_100),
            Err(AuthzError::AuthKindMismatch)
        );
        let (nat_tok, nat_sess) = reg
            .complete_native_pairing_at(
                &nat_pair.pairing_id,
                NativeDeviceRegistration {
                    public_key: WebAuthnPublicKey::EdDsa { pubkey: [2u8; 32] },
                    keystore_backend: "encrypted-file-vault".into(),
                    sign_count: 1,
                    bound_tailscale_node_id: "node-shared".into(),
                },
                2_200,
            )
            .unwrap();
        assert!(nat_tok.starts_with(NATIVE_BEARER_PREFIX));
        assert_eq!(nat_sess.expires_at_unix_ms, 2_200 + 30_000);

        // 3. Cross-surface token & ticket confusion MUST fail 100%
        assert_eq!(
            reg.validate_session_cookie_at(&nat_tok, "node-shared", 2_300),
            Err(AuthzError::Unauthenticated)
        );
        assert_eq!(
            reg.validate_native_bearer_at(&web_sid, "node-shared", 2_300),
            Err(AuthzError::Unauthenticated)
        );
        assert!(reg.find_native_device(&web_sess.device_id).is_none());
        assert!(reg.find_native_device(&nat_sess.device_id).is_some());
        assert_eq!(reg.credentials_for_node("node-shared").len(), 1);

        let web_ticket = reg.issue_ws_ticket_at(&web_sid, "node-shared", 2_400).unwrap();
        let nat_ticket = reg
            .issue_native_ws_ticket_at(&nat_tok, "node-shared", 2_400)
            .unwrap();
        // Cross-consuming tickets fails AND burns the ticket
        assert_eq!(
            reg.consume_native_ws_ticket_and_register_at(
                &nat_tok,
                &web_ticket.ws_ticket,
                "node-shared",
                2_500
            )
            .unwrap_err(),
            AuthzError::InvalidWsTicket
        );
        assert_eq!(
            reg.consume_ws_ticket_and_register_at(
                &web_sid,
                &nat_ticket.ws_ticket,
                "node-shared",
                2_500
            )
            .unwrap_err(),
            AuthzError::InvalidWsTicket
        );

        // 4. Native monotonic sign_count rollback rejected; strictly higher succeeds
        assert_eq!(
            reg.complete_native_login_at(&nat_sess.device_id, "node-shared", 1, 3_000),
            Err(AuthzError::SignCountRollback)
        );
        let (nat_tok2, _) = reg
            .complete_native_login_at(&nat_sess.device_id, "node-shared", 2, 3_100)
            .unwrap();
        let nat_ticket2 = reg
            .issue_native_ws_ticket_at(&nat_tok2, "node-shared", 3_200)
            .unwrap();
        let mut conn = reg
            .consume_native_ws_ticket_and_register_at(
                &nat_tok2,
                &nat_ticket2.ws_ticket,
                "node-shared",
                3_300,
            )
            .unwrap();

        // 5. Persistence round-trip preserves auth_kind and keystore_backend
        let reloaded =
            UnifiedAuthRegistry::load_or_create(test_catalog(), devices_path, 60, 120).unwrap();
        assert_eq!(reloaded.list_devices().len(), 2);
        assert!(reloaded.find_native_device(&nat_sess.device_id).is_some());
        assert_eq!(reloaded.credentials_for_node("node-shared").len(), 1);

        // 6. Revoking native device kicks active native WS immediately
        assert_eq!(reg.revoke_device(&nat_sess.device_id).unwrap(), 1);
        assert_eq!(
            conn.control_rx.try_recv().unwrap(),
            ConnectionControlEvent::DeviceRevoked
        );
    }
}
