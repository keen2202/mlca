#![deny(warnings)]
#![forbid(unsafe_code)]

//! Pre-registered workspace/tool catalog, per-workspace authorization (`view`/`write`/`manage`),
//! trusted device persistence, in-memory `AuthSession` & single-use `ws_ticket` store,
//! and atomic concurrent-safe device revocation & live connection registry.

pub mod catalog;
pub mod registry;

pub use catalog::{Catalog, CatalogError, ResolvedLaunchSpec};
pub use registry::{
    now_unix_ms, ActiveConnectionGuard, AuthSessionInfo, AuthzError, ConnectionControlEvent,
    ConnectionId, DeviceAuthKind, DeviceRegistration, EffectiveAuthz, NativeDeviceRegistration,
    PairingCodeInfo, PairingRequest, RegistryState, SessionIdHash, SessionKind, TrustedDevice,
    TrustedDeviceView, UnifiedAuthRegistry, WebAuthnPublicKey, WsTicketIssued,
};
