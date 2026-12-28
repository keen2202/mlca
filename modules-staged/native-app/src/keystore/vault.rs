//! AEAD-Encrypted Local Key Vault (`AES-256-GCM` + `PBKDF2-HMAC-SHA256` 600,000 iterations).
//!
//! Designed for headless Linux servers and WSL2 where no D-Bus desktop keyring daemon is running:
//! - Private key scalars NEVER touch disk in plaintext.
//! - Each key file gets a fresh 32-byte random salt and 12-byte random GCM nonce.
//! - AAD binds `(version, key_alias, algorithm, public_key_fingerprint)` to prevent ciphertext swapping.
//! - Derived AES keys and decrypted private scalars live strictly inside `Zeroizing<[u8; 32]>`
//!   and are zeroized immediately after signing.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use mlca_protocol::{NativeKeyAlgorithm, NativePublicKeyWire};
use rand::RngCore;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::pbkdf2;
use serde::{Deserialize, Serialize};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

use super::{
    derive_public_key_wire, generate_raw_secret, sign_raw_secret, validate_key_alias,
    write_atomic_restricted, KeyProtectionLevel, KeystoreError, NativeKeystore,
    NativePublicKeyInfo, SignedTranscript,
};

/// OWASP-recommended PBKDF2-HMAC-SHA256 work factor for production passphrase-protected key vaults.
pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 600_000;
const MIN_PBKDF2_ITERATIONS: u32 = 10_000;
const KEY_FILE_EXT: &str = "mlcakey";

#[derive(Debug, Serialize, Deserialize)]
struct VaultKeyEnvelope {
    version: u32,
    key_alias: String,
    algorithm: NativeKeyAlgorithm,
    public_key: NativePublicKeyWire,
    fingerprint_sha256: String,
    sign_count: u32,
    kdf: String,
    kdf_iterations: u32,
    salt_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

/// Encrypted local file vault implementing `NativeKeystore`.
pub struct EncryptedFileVaultKeystore {
    dir: PathBuf,
    passphrase: Zeroizing<Vec<u8>>,
    iterations: u32,
    io_lock: Mutex<()>,
}

impl EncryptedFileVaultKeystore {
    /// Opens (or creates) an encrypted vault using production PBKDF2-HMAC-SHA256 (600,000 iterations).
    pub fn open(dir: &Path, passphrase: Zeroizing<String>) -> Result<Arc<Self>, KeystoreError> {
        Self::open_with_iterations(dir, passphrase, DEFAULT_PBKDF2_ITERATIONS)
    }

    /// Opens (or creates) an encrypted vault with a custom work factor (`>= 10_000`).
    pub fn open_with_iterations(
        dir: &Path,
        passphrase: Zeroizing<String>,
        iterations: u32,
    ) -> Result<Arc<Self>, KeystoreError> {
        if passphrase.is_empty() {
            return Err(KeystoreError::InvalidPassphrase);
        }
        let clamped = iterations.max(MIN_PBKDF2_ITERATIONS);
        std::fs::create_dir_all(dir).map_err(|e| KeystoreError::Io(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
        Ok(Arc::new(Self {
            dir: dir.to_path_buf(),
            passphrase: Zeroizing::new(passphrase.as_bytes().to_vec()),
            iterations: clamped,
            io_lock: Mutex::new(()),
        }))
    }

    fn key_path(&self, key_alias: &str) -> PathBuf {
        self.dir.join(format!("{key_alias}.{KEY_FILE_EXT}"))
    }

    fn load_envelope(&self, key_alias: &str) -> Result<VaultKeyEnvelope, KeystoreError> {
        let path = self.key_path(key_alias);
        if !path.exists() {
            return Err(KeystoreError::NotFound(key_alias.to_owned()));
        }
        let raw = std::fs::read_to_string(&path).map_err(|e| KeystoreError::Io(e.to_string()))?;
        serde_json::from_str(&raw).map_err(|e| KeystoreError::Crypto(format!("bad vault JSON: {e}")))
    }

    fn save_envelope(&self, env: &VaultKeyEnvelope) -> Result<(), KeystoreError> {
        let json = serde_json::to_vec_pretty(env)
            .map_err(|e| KeystoreError::Crypto(format!("serialize vault JSON: {e}")))?;
        write_atomic_restricted(&self.key_path(&env.key_alias), &json)
    }

    fn derive_aes_key(
        &self,
        salt: &[u8],
        iterations: u32,
    ) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
        let iter = NonZeroU32::new(iterations.max(MIN_PBKDF2_ITERATIONS))
            .ok_or_else(|| KeystoreError::Crypto("invalid PBKDF2 iterations".into()))?;
        let mut derived = Zeroizing::new([0u8; 32]);
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            iter,
            salt,
            &self.passphrase,
            &mut *derived,
        );
        Ok(derived)
    }
}

fn envelope_aad(key_alias: &str, alg: NativeKeyAlgorithm, fingerprint: &str) -> Vec<u8> {
    format!("mlca-vault-v1:{key_alias}:{}:{fingerprint}", alg.as_str()).into_bytes()
}

fn encrypt_scalar(
    aes_key_bytes: &[u8; 32],
    nonce_bytes: &[u8; 12],
    aad_bytes: &[u8],
    scalar: &[u8; 32],
) -> Result<Vec<u8>, KeystoreError> {
    let unbound = UnboundKey::new(&AES_256_GCM, aes_key_bytes)
        .map_err(|_| KeystoreError::Crypto("failed to initialize AES-256-GCM key".into()))?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(*nonce_bytes);
    let mut in_out = scalar.to_vec();
    key.seal_in_place_append_tag(nonce, Aad::from(aad_bytes), &mut in_out)
        .map_err(|_| KeystoreError::Crypto("AES-256-GCM encryption failed".into()))?;
    Ok(in_out)
}

fn decrypt_scalar(
    aes_key_bytes: &[u8; 32],
    nonce_bytes: &[u8; 12],
    aad_bytes: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
    let unbound = UnboundKey::new(&AES_256_GCM, aes_key_bytes)
        .map_err(|_| KeystoreError::Crypto("failed to initialize AES-256-GCM key".into()))?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(*nonce_bytes);
    let mut buf = Zeroizing::new(ciphertext.to_vec());
    let plain = key
        .open_in_place(nonce, Aad::from(aad_bytes), &mut buf)
        .map_err(|_| KeystoreError::InvalidPassphrase)?;
    if plain.len() != 32 {
        return Err(KeystoreError::Crypto("decrypted key length mismatch".into()));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(plain);
    Ok(out)
}

impl NativeKeystore for EncryptedFileVaultKeystore {
    fn backend_name(&self) -> &'static str {
        "encrypted-file-vault"
    }

    fn protection_level(&self) -> KeyProtectionLevel {
        KeyProtectionLevel::EncryptedLocalVault
    }

    fn generate_key(
        &self,
        key_alias: &str,
        alg: NativeKeyAlgorithm,
    ) -> Result<NativePublicKeyInfo, KeystoreError> {
        validate_key_alias(key_alias)?;
        let _guard = self.io_lock.lock().expect("vault lock poisoned");
        if self.key_path(key_alias).exists() {
            return Err(KeystoreError::AlreadyExists(key_alias.to_owned()));
        }

        let secret = generate_raw_secret(alg);
        let public_key = derive_public_key_wire(alg, &secret)?;
        let fingerprint_sha256 = public_key
            .sha256_fingerprint_hex()
            .map_err(|e| KeystoreError::Crypto(e.to_string()))?;

        let mut salt = [0u8; 32];
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        rand::rngs::OsRng.fill_bytes(&mut nonce);

        let aes_key = self.derive_aes_key(&salt, self.iterations)?;
        let aad = envelope_aad(key_alias, alg, &fingerprint_sha256);
        let ciphertext = encrypt_scalar(&aes_key, &nonce, &aad, &secret)?;

        let env = VaultKeyEnvelope {
            version: 1,
            key_alias: key_alias.to_owned(),
            algorithm: alg,
            public_key: public_key.clone(),
            fingerprint_sha256: fingerprint_sha256.clone(),
            sign_count: 0,
            kdf: "pbkdf2-hmac-sha256".into(),
            kdf_iterations: self.iterations,
            salt_b64: URL_SAFE_NO_PAD.encode(salt),
            nonce_b64: URL_SAFE_NO_PAD.encode(nonce),
            ciphertext_b64: URL_SAFE_NO_PAD.encode(ciphertext),
        };
        self.save_envelope(&env)?;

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
        let _guard = self.io_lock.lock().expect("vault lock poisoned");
        let env = self.load_envelope(key_alias)?;
        Ok(NativePublicKeyInfo {
            key_alias: env.key_alias,
            algorithm: env.algorithm,
            public_key: env.public_key,
            fingerprint_sha256: env.fingerprint_sha256,
            sign_count: env.sign_count,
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
        let _guard = self.io_lock.lock().expect("vault lock poisoned");
        let mut env = self.load_envelope(key_alias)?;
        if env.version != 1 || env.key_alias != key_alias {
            return Err(KeystoreError::Crypto("vault envelope metadata mismatch".into()));
        }

        let salt = URL_SAFE_NO_PAD
            .decode(env.salt_b64.as_bytes())
            .map_err(|_| KeystoreError::Crypto("invalid salt encoding".into()))?;
        let nonce_vec = URL_SAFE_NO_PAD
            .decode(env.nonce_b64.as_bytes())
            .map_err(|_| KeystoreError::Crypto("invalid nonce encoding".into()))?;
        if nonce_vec.len() != 12 {
            return Err(KeystoreError::Crypto("invalid GCM nonce length".into()));
        }
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&nonce_vec);
        let ciphertext = URL_SAFE_NO_PAD
            .decode(env.ciphertext_b64.as_bytes())
            .map_err(|_| KeystoreError::Crypto("invalid ciphertext encoding".into()))?;

        let aes_key = self.derive_aes_key(&salt, env.kdf_iterations)?;
        let aad = envelope_aad(&env.key_alias, env.algorithm, &env.fingerprint_sha256);
        let secret = decrypt_scalar(&aes_key, &nonce, &aad, &ciphertext)?;

        let signature_bytes = sign_raw_secret(env.algorithm, &secret, transcript)?;
        env.sign_count = env.sign_count.saturating_add(1);
        self.save_envelope(&env)?;

        let signature_b64 = URL_SAFE_NO_PAD.encode(&signature_bytes);
        Ok(SignedTranscript {
            signature_bytes,
            signature_b64,
            sign_count: env.sign_count,
            algorithm: env.algorithm,
        })
    }

    fn delete_key(&self, key_alias: &str) -> Result<bool, KeystoreError> {
        validate_key_alias(key_alias)?;
        let _guard = self.io_lock.lock().expect("vault lock poisoned");
        let path = self.key_path(key_alias);
        if !path.exists() {
            return Ok(false);
        }
        std::fs::remove_file(path).map_err(|e| KeystoreError::Io(e.to_string()))?;
        Ok(true)
    }

    fn list_keys(&self) -> Result<Vec<String>, KeystoreError> {
        let _guard = self.io_lock.lock().expect("vault lock poisoned");
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&self.dir).map_err(|e| KeystoreError::Io(e.to_string()))? {
            let entry = entry.map_err(|e| KeystoreError::Io(e.to_string()))?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some(KEY_FILE_EXT) {
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    out.push(stem.to_owned());
                }
            }
        }
        out.sort();
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn encrypted_vault_protects_key_at_rest_rejects_wrong_passphrase_and_persists_counter() {
        let dir = tempdir().unwrap();
        let vault = EncryptedFileVaultKeystore::open_with_iterations(
            dir.path(),
            Zeroizing::new("strong-test-passphrase".into()),
            MIN_PBKDF2_ITERATIONS,
        )
        .unwrap();

        let info = vault
            .generate_key("workstation-1", NativeKeyAlgorithm::Es256)
            .unwrap();
        assert_eq!(info.sign_count, 0);

        // Verify file permissions on Unix are strictly 0600 and passphrase never appears on disk
        let key_file = dir.path().join("workstation-1.mlcakey");
        let raw_on_disk = std::fs::read_to_string(&key_file).unwrap();
        assert!(!raw_on_disk.contains("strong-test-passphrase"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Signing increments and persists monotonic counter across reopen
        let sig1 = vault.sign_transcript("workstation-1", b"hello").unwrap();
        assert_eq!(sig1.sign_count, 1);

        let reopened = EncryptedFileVaultKeystore::open_with_iterations(
            dir.path(),
            Zeroizing::new("strong-test-passphrase".into()),
            MIN_PBKDF2_ITERATIONS,
        )
        .unwrap();
        assert_eq!(reopened.public_key("workstation-1").unwrap().sign_count, 1);
        let sig2 = reopened.sign_transcript("workstation-1", b"world").unwrap();
        assert_eq!(sig2.sign_count, 2);

        // Wrong passphrase MUST fail AEAD decryption cleanly
        let wrong = EncryptedFileVaultKeystore::open_with_iterations(
            dir.path(),
            Zeroizing::new("wrong-passphrase".into()),
            MIN_PBKDF2_ITERATIONS,
        )
        .unwrap();
        assert!(matches!(
            wrong.sign_transcript("workstation-1", b"evil"),
            Err(KeystoreError::InvalidPassphrase)
        ));
    }
}
