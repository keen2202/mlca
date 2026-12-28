//! Platform Secure Keystore Abstraction (`docs/01 §1.1`, `docs/02 §3.4`).
//!
//! Enforces per-host asymmetric keypair isolation (`ES256` P-256 default or `EdDSA` Ed25519),
//! strictly monotonic signature counters, zero plaintext private keys on disk, and an
//! `ExternalSigner` boundary for future iOS Secure Enclave / Android StrongBox mobile shells.

#[cfg(target_os = "linux")]
pub mod linux_secret;
#[cfg(target_os = "macos")]
pub mod macos_keychain;
pub mod vault;
#[cfg(windows)]
pub mod windows_dpapi;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::Signer as _;
use mlca_protocol::{NativeKeyAlgorithm, NativePublicKeyWire};
use p256::ecdsa::DerSignature;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, RwLock};
use thiserror::Error;
use zeroize::Zeroizing;

pub use vault::{EncryptedFileVaultKeystore, DEFAULT_PBKDF2_ITERATIONS};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyProtectionLevel {
    /// Protected by OS credential manager / hardware keystore (DPAPI, macOS Keychain, Secret Service).
    OsHardwareOrKeyring,
    /// Protected at rest by AES-256-GCM + PBKDF2-HMAC-SHA256 (600k iterations) with `0o600` owner permissions.
    EncryptedLocalVault,
    /// Process-memory-only zeroized key (tests or ephemeral headless use).
    EphemeralMemory,
    /// Signing delegated across FFI to external hardware keystore (iOS Secure Enclave / Android StrongBox).
    ExternalHardwareSigner,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativePublicKeyInfo {
    pub key_alias: String,
    pub algorithm: NativeKeyAlgorithm,
    pub public_key: NativePublicKeyWire,
    pub fingerprint_sha256: String,
    pub sign_count: u32,
    pub backend: String,
    pub protection_level: KeyProtectionLevel,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedTranscript {
    pub signature_bytes: Vec<u8>,
    pub signature_b64: String,
    pub sign_count: u32,
    pub algorithm: NativeKeyAlgorithm,
}

#[derive(Debug, Error)]
pub enum KeystoreError {
    #[error("invalid key alias '{0}': must be 1..=96 chars of [a-zA-Z0-9._-]")]
    InvalidAlias(String),
    #[error("key alias '{0}' not found in keystore")]
    NotFound(String),
    #[error("key alias '{0}' already exists in keystore")]
    AlreadyExists(String),
    #[error("invalid vault passphrase or corrupted key envelope")]
    InvalidPassphrase,
    #[error("keystore cryptographic error: {0}")]
    Crypto(String),
    #[error("keystore I/O error: {0}")]
    Io(String),
    #[error("platform keystore backend unavailable: {0}")]
    BackendUnavailable(String),
    #[error("external hardware signer failed: {0}")]
    ExternalSignerFailed(String),
}

/// Core platform keystore trait (`docs/02 §3.4`).
/// Raw private key bytes NEVER cross this trait boundary.
pub trait NativeKeystore: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn protection_level(&self) -> KeyProtectionLevel;
    fn generate_key(
        &self,
        key_alias: &str,
        alg: NativeKeyAlgorithm,
    ) -> Result<NativePublicKeyInfo, KeystoreError>;
    fn public_key(&self, key_alias: &str) -> Result<NativePublicKeyInfo, KeystoreError>;
    fn sign_transcript(
        &self,
        key_alias: &str,
        transcript: &[u8],
    ) -> Result<SignedTranscript, KeystoreError>;
    fn delete_key(&self, key_alias: &str) -> Result<bool, KeystoreError>;
    fn list_keys(&self) -> Result<Vec<String>, KeystoreError>;
}

/// Validates a keystore key alias to prevent path traversal or injection into OS keystore tools.
pub fn validate_key_alias(alias: &str) -> Result<(), KeystoreError> {
    if alias.is_empty()
        || alias.len() > 96
        || alias.starts_with('.')
        || alias.contains("..")
        || !alias
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(KeystoreError::InvalidAlias(alias.to_owned()));
    }
    Ok(())
}

/// Generates a fresh 32-byte private key scalar for `alg` inside a `Zeroizing` container.
pub(crate) fn generate_raw_secret(alg: NativeKeyAlgorithm) -> Zeroizing<[u8; 32]> {
    match alg {
        NativeKeyAlgorithm::Es256 => {
            let sk = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
            let mut out = Zeroizing::new([0u8; 32]);
            out.copy_from_slice(&sk.to_bytes()[..]);
            out
        }
        NativeKeyAlgorithm::EdDsa => {
            let mut out = Zeroizing::new([0u8; 32]);
            rand::rngs::OsRng.fill_bytes(&mut *out);
            out
        }
    }
}

/// Derives canonical wire public key from a 32-byte private scalar.
pub(crate) fn derive_public_key_wire(
    alg: NativeKeyAlgorithm,
    secret: &[u8; 32],
) -> Result<NativePublicKeyWire, KeystoreError> {
    match alg {
        NativeKeyAlgorithm::Es256 => {
            let sk = p256::ecdsa::SigningKey::from_bytes(secret.into())
                .map_err(|e| KeystoreError::Crypto(format!("invalid P-256 scalar: {e}")))?;
            let pt = sk.verifying_key().to_encoded_point(false);
            let mut x = [0u8; 32];
            let mut y = [0u8; 32];
            x.copy_from_slice(
                &pt.x()
                    .ok_or_else(|| KeystoreError::Crypto("missing P-256 x coordinate".into()))?[..],
            );
            y.copy_from_slice(
                &pt.y()
                    .ok_or_else(|| KeystoreError::Crypto("missing P-256 y coordinate".into()))?[..],
            );
            Ok(NativePublicKeyWire::from_es256(&x, &y))
        }
        NativeKeyAlgorithm::EdDsa => {
            let sk = ed25519_dalek::SigningKey::from_bytes(secret);
            Ok(NativePublicKeyWire::from_eddsa(
                &sk.verifying_key().to_bytes(),
            ))
        }
    }
}

/// Signs `transcript` using `secret`, returning ASN.1 DER (ES256) or 64-byte raw (EdDSA).
pub(crate) fn sign_raw_secret(
    alg: NativeKeyAlgorithm,
    secret: &[u8; 32],
    transcript: &[u8],
) -> Result<Vec<u8>, KeystoreError> {
    match alg {
        NativeKeyAlgorithm::Es256 => {
            let sk = p256::ecdsa::SigningKey::from_bytes(secret.into())
                .map_err(|e| KeystoreError::Crypto(format!("invalid P-256 scalar: {e}")))?;
            let sig: DerSignature = sk.sign(transcript);
            Ok(sig.as_bytes().to_vec())
        }
        NativeKeyAlgorithm::EdDsa => {
            let sk = ed25519_dalek::SigningKey::from_bytes(secret);
            Ok(sk.sign(transcript).to_bytes().to_vec())
        }
    }
}

/// Writes sensitive keystore files atomically with `0o600` permissions on Unix (`0o700` parent dir).
pub(crate) fn write_atomic_restricted(path: &Path, bytes: &[u8]) -> Result<(), KeystoreError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| KeystoreError::Io(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let tmp = path.with_extension(format!("tmp.{}", uuid::Uuid::new_v4()));
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| KeystoreError::Io(e.to_string()))?;
        f.write_all(bytes)
            .map_err(|e| KeystoreError::Io(e.to_string()))?;
        f.sync_all().map_err(|e| KeystoreError::Io(e.to_string()))?;
    }
    #[cfg(not(unix))]
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)
            .map_err(|e| KeystoreError::Io(e.to_string()))?;
        f.write_all(bytes)
            .map_err(|e| KeystoreError::Io(e.to_string()))?;
        f.sync_all().map_err(|e| KeystoreError::Io(e.to_string()))?;
    }
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        KeystoreError::Io(e.to_string())
    })
}

/// Process-memory-only zeroized keystore (for unit/E2E tests and ephemeral sessions).
#[derive(Default)]
pub struct MemoryKeystore {
    entries: RwLock<HashMap<String, MemoryKeyEntry>>,
}

struct MemoryKeyEntry {
    alg: NativeKeyAlgorithm,
    secret: Zeroizing<[u8; 32]>,
    public_key: NativePublicKeyWire,
    fingerprint_sha256: String,
    sign_count: u32,
}

impl MemoryKeystore {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }
}

impl NativeKeystore for MemoryKeystore {
    fn backend_name(&self) -> &'static str {
        "memory-ephemeral"
    }

    fn protection_level(&self) -> KeyProtectionLevel {
        KeyProtectionLevel::EphemeralMemory
    }

    fn generate_key(
        &self,
        key_alias: &str,
        alg: NativeKeyAlgorithm,
    ) -> Result<NativePublicKeyInfo, KeystoreError> {
        validate_key_alias(key_alias)?;
        let secret = generate_raw_secret(alg);
        let public_key = derive_public_key_wire(alg, &secret)?;
        let fingerprint_sha256 = public_key
            .sha256_fingerprint_hex()
            .map_err(|e| KeystoreError::Crypto(e.to_string()))?;

        let mut guard = self.entries.write().expect("memory keystore lock poisoned");
        if guard.contains_key(key_alias) {
            return Err(KeystoreError::AlreadyExists(key_alias.to_owned()));
        }
        guard.insert(
            key_alias.to_owned(),
            MemoryKeyEntry {
                alg,
                secret,
                public_key: public_key.clone(),
                fingerprint_sha256: fingerprint_sha256.clone(),
                sign_count: 0,
            },
        );

        Ok(NativePublicKeyInfo {
            key_alias: key_alias.to_owned(),
            algorithm: alg,
            public_key,
            fingerprint_sha256,
            sign_count: 0,
            backend: self.backend_name().to_owned(),
            protection_level: self.protection_level(),
        })
    }

    fn public_key(&self, key_alias: &str) -> Result<NativePublicKeyInfo, KeystoreError> {
        validate_key_alias(key_alias)?;
        let guard = self.entries.read().expect("memory keystore lock poisoned");
        let entry = guard
            .get(key_alias)
            .ok_or_else(|| KeystoreError::NotFound(key_alias.to_owned()))?;
        Ok(NativePublicKeyInfo {
            key_alias: key_alias.to_owned(),
            algorithm: entry.alg,
            public_key: entry.public_key.clone(),
            fingerprint_sha256: entry.fingerprint_sha256.clone(),
            sign_count: entry.sign_count,
            backend: self.backend_name().to_owned(),
            protection_level: self.protection_level(),
        })
    }

    fn sign_transcript(
        &self,
        key_alias: &str,
        transcript: &[u8],
    ) -> Result<SignedTranscript, KeystoreError> {
        validate_key_alias(key_alias)?;
        let mut guard = self.entries.write().expect("memory keystore lock poisoned");
        let entry = guard
            .get_mut(key_alias)
            .ok_or_else(|| KeystoreError::NotFound(key_alias.to_owned()))?;
        let signature_bytes = sign_raw_secret(entry.alg, &entry.secret, transcript)?;
        entry.sign_count = entry.sign_count.saturating_add(1);
        let signature_b64 = URL_SAFE_NO_PAD.encode(&signature_bytes);
        Ok(SignedTranscript {
            signature_bytes,
            signature_b64,
            sign_count: entry.sign_count,
            algorithm: entry.alg,
        })
    }

    fn delete_key(&self, key_alias: &str) -> Result<bool, KeystoreError> {
        validate_key_alias(key_alias)?;
        let mut guard = self.entries.write().expect("memory keystore lock poisoned");
        Ok(guard.remove(key_alias).is_some())
    }

    fn list_keys(&self) -> Result<Vec<String>, KeystoreError> {
        let guard = self.entries.read().expect("memory keystore lock poisoned");
        let mut keys: Vec<String> = guard.keys().cloned().collect();
        keys.sort();
        Ok(keys)
    }
}

/// Callback boundary allowing iOS Secure Enclave / Android StrongBox / external HSMs
/// to plug directly into `mlca-native-app` without exposing private key material to Rust.
pub trait ExternalHardwareSigner: Send + Sync {
    fn backend_label(&self) -> &'static str;
    fn generate_key(
        &self,
        key_alias: &str,
        alg: NativeKeyAlgorithm,
    ) -> Result<NativePublicKeyWire, String>;
    fn public_key(&self, key_alias: &str) -> Result<(NativePublicKeyWire, u32), String>;
    fn sign(&self, key_alias: &str, transcript: &[u8]) -> Result<(Vec<u8>, u32), String>;
    fn delete_key(&self, key_alias: &str) -> Result<bool, String>;
    fn list_keys(&self) -> Result<Vec<String>, String>;
}

/// `NativeKeystore` adapter delegating all operations to an `ExternalHardwareSigner`.
pub struct ExternalSignerKeystore {
    signer: Arc<dyn ExternalHardwareSigner>,
}

impl ExternalSignerKeystore {
    pub fn new(signer: Arc<dyn ExternalHardwareSigner>) -> Arc<Self> {
        Arc::new(Self { signer })
    }
}

impl NativeKeystore for ExternalSignerKeystore {
    fn backend_name(&self) -> &'static str {
        self.signer.backend_label()
    }

    fn protection_level(&self) -> KeyProtectionLevel {
        KeyProtectionLevel::ExternalHardwareSigner
    }

    fn generate_key(
        &self,
        key_alias: &str,
        alg: NativeKeyAlgorithm,
    ) -> Result<NativePublicKeyInfo, KeystoreError> {
        validate_key_alias(key_alias)?;
        let public_key = self
            .signer
            .generate_key(key_alias, alg)
            .map_err(KeystoreError::ExternalSignerFailed)?;
        let fingerprint_sha256 = public_key
            .sha256_fingerprint_hex()
            .map_err(|e| KeystoreError::Crypto(e.to_string()))?;
        Ok(NativePublicKeyInfo {
            key_alias: key_alias.to_owned(),
            algorithm: alg,
            public_key,
            fingerprint_sha256,
            sign_count: 0,
            backend: self.backend_name().to_owned(),
            protection_level: self.protection_level(),
        })
    }

    fn public_key(&self, key_alias: &str) -> Result<NativePublicKeyInfo, KeystoreError> {
        validate_key_alias(key_alias)?;
        let (public_key, sign_count) = self
            .signer
            .public_key(key_alias)
            .map_err(KeystoreError::ExternalSignerFailed)?;
        let fingerprint_sha256 = public_key
            .sha256_fingerprint_hex()
            .map_err(|e| KeystoreError::Crypto(e.to_string()))?;
        Ok(NativePublicKeyInfo {
            key_alias: key_alias.to_owned(),
            algorithm: public_key.algorithm(),
            public_key,
            fingerprint_sha256,
            sign_count,
            backend: self.backend_name().to_owned(),
            protection_level: self.protection_level(),
        })
    }

    fn sign_transcript(
        &self,
        key_alias: &str,
        transcript: &[u8],
    ) -> Result<SignedTranscript, KeystoreError> {
        validate_key_alias(key_alias)?;
        let (public_key, _) = self
            .signer
            .public_key(key_alias)
            .map_err(KeystoreError::ExternalSignerFailed)?;
        let (signature_bytes, sign_count) = self
            .signer
            .sign(key_alias, transcript)
            .map_err(KeystoreError::ExternalSignerFailed)?;
        let signature_b64 = URL_SAFE_NO_PAD.encode(&signature_bytes);
        Ok(SignedTranscript {
            signature_bytes,
            signature_b64,
            sign_count,
            algorithm: public_key.algorithm(),
        })
    }

    fn delete_key(&self, key_alias: &str) -> Result<bool, KeystoreError> {
        validate_key_alias(key_alias)?;
        self.signer
            .delete_key(key_alias)
            .map_err(KeystoreError::ExternalSignerFailed)
    }

    fn list_keys(&self) -> Result<Vec<String>, KeystoreError> {
        self.signer
            .list_keys()
            .map_err(KeystoreError::ExternalSignerFailed)
    }
}

/// Reports the active platform keystore backend & protection summary for `mlca-native keystore info`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeystorePlatformInfo {
    pub os: String,
    pub preferred_backend: String,
    pub os_keyring_available: bool,
    pub fallback_vault_available: bool,
    pub detail: String,
}

pub fn describe_platform_keystore() -> KeystorePlatformInfo {
    #[cfg(windows)]
    {
        KeystorePlatformInfo {
            os: "windows".into(),
            preferred_backend: "windows-dpapi".into(),
            os_keyring_available: true,
            fallback_vault_available: true,
            detail: "Windows DPAPI (CryptProtectData current-user scope) active; AES-256-GCM vault available as secondary backend".into(),
        }
    }
    #[cfg(target_os = "macos")]
    {
        let kc_ok = macos_keychain::is_macos_keychain_available();
        KeystorePlatformInfo {
            os: "macos".into(),
            preferred_backend: if kc_ok {
                "macos-keychain".into()
            } else {
                "encrypted-file-vault".into()
            },
            os_keyring_available: kc_ok,
            fallback_vault_available: true,
            detail: if kc_ok {
                "macOS Keychain (stdin-piped security -i, zero argv exposure) available".into()
            } else {
                "macOS Keychain tool unavailable; using AES-256-GCM + PBKDF2-600k encrypted local vault".into()
            },
        }
    }
    #[cfg(target_os = "linux")]
    {
        let ss_ok = linux_secret::is_secret_service_available();
        KeystorePlatformInfo {
            os: "linux".into(),
            preferred_backend: if ss_ok {
                "linux-secret-service".into()
            } else {
                "encrypted-file-vault".into()
            },
            os_keyring_available: ss_ok,
            fallback_vault_available: true,
            detail: if ss_ok {
                "Linux Freedesktop Secret Service (D-Bus secret-tool stdin pipe) available".into()
            } else {
                "No live D-Bus Secret Service session (headless/WSL2); using AES-256-GCM + PBKDF2-600k encrypted local vault (0600)".into()
            },
        }
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        KeystorePlatformInfo {
            os: std::env::consts::OS.into(),
            preferred_backend: "encrypted-file-vault".into(),
            os_keyring_available: false,
            fallback_vault_available: true,
            detail: "Using AES-256-GCM + PBKDF2-600k encrypted local vault (0600)".into(),
        }
    }
}

/// Opens the strongest non-interactive OS keystore if available without a passphrase,
/// or returns `None` when a passphrase-backed `EncryptedFileVaultKeystore` should be opened.
pub fn try_open_os_native_keystore(keys_dir: &Path) -> Result<Option<Arc<dyn NativeKeystore>>, KeystoreError> {
    #[cfg(windows)]
    {
        Ok(Some(windows_dpapi::WindowsDpapiKeystore::open(keys_dir)?))
    }
    #[cfg(target_os = "macos")]
    {
        if macos_keychain::is_macos_keychain_available() {
            Ok(Some(macos_keychain::MacOsKeychainKeystore::open(keys_dir)?))
        } else {
            Ok(None)
        }
    }
    #[cfg(target_os = "linux")]
    {
        if linux_secret::is_secret_service_available() {
            Ok(Some(linux_secret::LinuxSecretServiceKeystore::open(keys_dir)?))
        } else {
            Ok(None)
        }
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let _ = keys_dir;
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_keystore_generates_isolated_keys_and_increments_monotonic_counter() {
        let ks = MemoryKeystore::new();
        let k1 = ks.generate_key("host-alpha", NativeKeyAlgorithm::Es256).unwrap();
        let k2 = ks.generate_key("host-beta", NativeKeyAlgorithm::EdDsa).unwrap();
        assert_ne!(k1.fingerprint_sha256, k2.fingerprint_sha256);
        assert_eq!(k1.sign_count, 0);

        let s1 = ks.sign_transcript("host-alpha", b"tx-1").unwrap();
        let s2 = ks.sign_transcript("host-alpha", b"tx-2").unwrap();
        assert_eq!(s1.sign_count, 1);
        assert_eq!(s2.sign_count, 2);
        assert_eq!(ks.public_key("host-alpha").unwrap().sign_count, 2);

        // Path traversal / unsafe alias rejected
        assert!(matches!(
            ks.generate_key("../escape", NativeKeyAlgorithm::Es256),
            Err(KeystoreError::InvalidAlias(_))
        ));
    }
}
