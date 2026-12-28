#![deny(warnings)]

//! Stage 3 Independent Native Client SDK & Multi-Node Terminal Relay (`modules-staged/native-app`,
//! `docs/01 §1.1`, `docs/02 §3.4`, `docs/06 §1`).
//!
//! Physically separated from the browser PWA WebAuthn/Cookie stack:
//! - Uses OS-native keystores (`windows-dpapi`, `macos-keychain`, `linux-secret-service`,
//!   `encrypted-file-vault` AES-256-GCM + PBKDF2-600k, or `ExternalHardwareSigner` for mobile FFI).
//! - Authenticates over verified trusted TLS via `/v1/native/*` PoP transcripts with zero cookies
//!   and zero `Origin` headers.
//! - Enforces MLCA Wire Protocol v1 render barriers, unknown-input zero-resend invariants,
//!   instant `4401` revocation handling, hard `4403` expiry handling, and zero-trace client storage.

pub mod auth_client;
pub mod ffi;
pub mod hosts;
pub mod keystore;
pub mod multi_node;
pub mod session_client;
pub mod tls;
pub mod tty;

pub use auth_client::{NativeAuthClient, NativeAuthClientError};
pub use hosts::{
    default_native_config_dir, parse_host_authority, validate_host_alias, HostProfile, HostStore,
    HostStoreError,
};
pub use keystore::{
    describe_platform_keystore, try_open_os_native_keystore, EncryptedFileVaultKeystore,
    ExternalHardwareSigner, ExternalSignerKeystore, KeyProtectionLevel, KeystoreError,
    KeystorePlatformInfo, MemoryKeystore, NativeKeystore, NativePublicKeyInfo, SignedTranscript,
    DEFAULT_PBKDF2_ITERATIONS,
};
pub use multi_node::{HostNodeSnapshot, MultiNodeManager, MultiNodeOverview};
pub use session_client::{
    AutoRenewPolicy, DisconnectReason, NativeClientError, NativeClientEvent, NativeRenderGate,
    NativeSessionClient, RenderToken, RenderedSessionPosition, UnknownInputWarning,
};
pub use tls::{NativeTlsConfig, NativeTlsError};
pub use zeroize::Zeroizing;

/// Applies zero-trace process hardening to the native client (`docs/02 §5`):
/// disables core dumps (`RLIMIT_CORE = 0`) and Linux `ptrace`/dumpability (`PR_SET_DUMPABLE = 0`).
pub fn harden_native_client_process() {
    #[cfg(unix)]
    {
        let lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: setting RLIMIT_CORE=0 for the current native client process.
        let _ = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &lim) };
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: disabling PR_SET_DUMPABLE for the current process.
        let _ = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    }
}
