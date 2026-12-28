#![deny(warnings)]
#![forbid(unsafe_code)]

//! Layer 0 Tailscale `WhoIs` gate, trusted TLS certificate validator & hot reloader,
//! standard WebAuthn (ES256 & EdDSA) registration/login/reassertion,
//! strict Bootstrap vs Business HTTP surface isolation, and atomic WebSocket ticket upgrade.

pub mod http;
pub mod native_auth;
pub mod tailscale;
pub mod tls;
pub mod webauthn;

pub use http::{
    build_router, AuthWebState, PluginViewError, PluginViewProvider, StaticAsset, StaticAssetStore,
    WsUpgradeHandler,
};
pub use native_auth::{
    NativeAuthError, NativeAuthService, VerifiedNativeAssertion, VerifiedNativePair,
};
pub use tailscale::{
    enumerate_tailscale_bind_addrs, is_tailscale_ip, LocalTailscaledClient, TailscaleClient,
    TailscaleError, TailscaleStatus, WhoIsIdentity,
};
#[cfg(any(test, feature = "test-support"))]
pub use tailscale::MockTailscaleClient;
pub use tls::{
    load_and_validate_certified_key, load_and_validate_certified_key_with_roots,
    load_default_root_store, HotReloadCertResolver, TlsError, ValidatedCertInfo,
};
pub use webauthn::{
    AuthenticationChallenge, RegistrationChallenge, WebAuthnError, WebAuthnService,
};
#[cfg(any(test, feature = "test-support"))]
pub use webauthn::{SoftwareAuthenticator, SoftwareKeyAlgorithm};
