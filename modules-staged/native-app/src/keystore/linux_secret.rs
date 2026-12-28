//! Linux Freedesktop Secret Service Keystore Adapter (`secret-tool` over user D-Bus session).
//!
//! Security properties:
//! - Private key material is piped STRICTLY via child `stdin` (NEVER passed in argv or env).
//! - Local metadata file (`<alias>.meta.json`, mode `0o600`) stores ONLY public key & monotonic `sign_count`.
//! - Retrieved key bytes live in `Zeroizing` memory only for the single signing operation.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use mlca_protocol::{NativeKeyAlgorithm, NativePublicKeyWire};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

use super::{
    derive_public_key_wire, generate_raw_secret, sign_raw_secret, validate_key_alias,
    write_atomic_restricted, KeyProtectionLevel, KeystoreError, NativeKeystore,
    NativePublicKeyInfo, SignedTranscript,
};

const SECRET_SERVICE_ATTR: &str = "mlca-native-key";
const META_EXT: &str = "meta.json";

#[derive(Debug, Serialize, Deserialize)]
struct KeyMetaFile {
    version: u32,
    key_alias: String,
    algorithm: NativeKeyAlgorithm,
    public_key: NativePublicKeyWire,
    fingerprint_sha256: String,
    sign_count: u32,
}

/// Checks whether a live user D-Bus session and `secret-tool` binary are available on Linux.
pub fn is_secret_service_available() -> bool {
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
        return false;
    }
    Command::new("secret-tool")
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub struct LinuxSecretServiceKeystore {
    meta_dir: PathBuf,
    io_lock: Mutex<()>,
}

impl LinuxSecretServiceKeystore {
    pub fn open(meta_dir: &Path) -> Result<Arc<Self>, KeystoreError> {
        if !is_secret_service_available() {
            return Err(KeystoreError::BackendUnavailable(
                "Freedesktop Secret Service (D-Bus + secret-tool) is unavailable".into(),
            ));
        }
        std::fs::create_dir_all(meta_dir).map_err(|e| KeystoreError::Io(e.to_string()))?;
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(meta_dir, std::fs::Permissions::from_mode(0o700));
        Ok(Arc::new(Self {
            meta_dir: meta_dir.to_path_buf(),
            io_lock: Mutex::new(()),
        }))
    }

    fn meta_path(&self, key_alias: &str) -> PathBuf {
        self.meta_dir.join(format!("{key_alias}.{META_EXT}"))
    }

    fn load_meta(&self, key_alias: &str) -> Result<KeyMetaFile, KeystoreError> {
        let p = self.meta_path(key_alias);
        if !p.exists() {
            return Err(KeystoreError::NotFound(key_alias.to_owned()));
        }
        let raw = std::fs::read_to_string(&p).map_err(|e| KeystoreError::Io(e.to_string()))?;
        serde_json::from_str(&raw).map_err(|e| KeystoreError::Crypto(format!("bad meta JSON: {e}")))
    }

    fn save_meta(&self, meta: &KeyMetaFile) -> Result<(), KeystoreError> {
        let json = serde_json::to_vec_pretty(meta)
            .map_err(|e| KeystoreError::Crypto(format!("serialize meta JSON: {e}")))?;
        write_atomic_restricted(&self.meta_path(&meta.key_alias), &json)
    }

    fn store_secret(&self, key_alias: &str, secret: &[u8; 32]) -> Result<(), KeystoreError> {
        let encoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(secret));
        let mut child = Command::new("secret-tool")
            .args([
                "store",
                &format!("--label=MLCA Native Key ({key_alias})"),
                "service",
                SECRET_SERVICE_ATTR,
                "alias",
                key_alias,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| KeystoreError::BackendUnavailable(e.to_string()))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(encoded.as_bytes())
                .map_err(|e| KeystoreError::Io(e.to_string()))?;
        }
        let output = child
            .wait_with_output()
            .map_err(|e| KeystoreError::Io(e.to_string()))?;
        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr);
            return Err(KeystoreError::BackendUnavailable(format!(
                "secret-tool store failed: {}",
                err.trim()
            )));
        }
        Ok(())
    }

    fn lookup_secret(&self, key_alias: &str) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
        let output = Command::new("secret-tool")
            .args(["lookup", "service", SECRET_SERVICE_ATTR, "alias", key_alias])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| KeystoreError::BackendUnavailable(e.to_string()))?;
        if !output.status.success() {
            return Err(KeystoreError::NotFound(key_alias.to_owned()));
        }
        let stdout_str = Zeroizing::new(String::from_utf8_lossy(&output.stdout).trim().to_owned());
        let decoded = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(stdout_str.as_bytes())
                .map_err(|_| KeystoreError::Crypto("invalid base64 in secret-tool output".into()))?,
        );
        if decoded.len() != 32 {
            return Err(KeystoreError::Crypto(
                "unexpected secret length in Linux Secret Service".into(),
            ));
        }
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&decoded);
        Ok(out)
    }

    fn clear_secret(&self, key_alias: &str) {
        let _ = Command::new("secret-tool")
            .args(["clear", "service", SECRET_SERVICE_ATTR, "alias", key_alias])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

impl NativeKeystore for LinuxSecretServiceKeystore {
    fn backend_name(&self) -> &'static str {
        "linux-secret-service"
    }

    fn protection_level(&self) -> KeyProtectionLevel {
        KeyProtectionLevel::OsHardwareOrKeyring
    }

    fn generate_key(
        &self,
        key_alias: &str,
        alg: NativeKeyAlgorithm,
    ) -> Result<NativePublicKeyInfo, KeystoreError> {
        validate_key_alias(key_alias)?;
        let _guard = self.io_lock.lock().expect("secret-service lock poisoned");
        if self.meta_path(key_alias).exists() {
            return Err(KeystoreError::AlreadyExists(key_alias.to_owned()));
        }

        let secret = generate_raw_secret(alg);
        let public_key = derive_public_key_wire(alg, &secret)?;
        let fingerprint_sha256 = public_key
            .sha256_fingerprint_hex()
            .map_err(|e| KeystoreError::Crypto(e.to_string()))?;

        self.store_secret(key_alias, &secret)?;
        let meta = KeyMetaFile {
            version: 1,
            key_alias: key_alias.to_owned(),
            algorithm: alg,
            public_key: public_key.clone(),
            fingerprint_sha256: fingerprint_sha256.clone(),
            sign_count: 0,
        };
        if let Err(err) = self.save_meta(&meta) {
            self.clear_secret(key_alias);
            return Err(err);
        }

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
        let _guard = self.io_lock.lock().expect("secret-service lock poisoned");
        let meta = self.load_meta(key_alias)?;
        Ok(NativePublicKeyInfo {
            key_alias: meta.key_alias,
            algorithm: meta.algorithm,
            public_key: meta.public_key,
            fingerprint_sha256: meta.fingerprint_sha256,
            sign_count: meta.sign_count,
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
        let _guard = self.io_lock.lock().expect("secret-service lock poisoned");
        let mut meta = self.load_meta(key_alias)?;
        let secret = self.lookup_secret(key_alias)?;
        let signature_bytes = sign_raw_secret(meta.algorithm, &secret, transcript)?;
        meta.sign_count = meta.sign_count.saturating_add(1);
        self.save_meta(&meta)?;
        let signature_b64 = URL_SAFE_NO_PAD.encode(&signature_bytes);
        Ok(SignedTranscript {
            signature_bytes,
            signature_b64,
            sign_count: meta.sign_count,
            algorithm: meta.algorithm,
        })
    }

    fn delete_key(&self, key_alias: &str) -> Result<bool, KeystoreError> {
        validate_key_alias(key_alias)?;
        let _guard = self.io_lock.lock().expect("secret-service lock poisoned");
        self.clear_secret(key_alias);
        let p = self.meta_path(key_alias);
        if p.exists() {
            std::fs::remove_file(p).map_err(|e| KeystoreError::Io(e.to_string()))?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn list_keys(&self) -> Result<Vec<String>, KeystoreError> {
        let _guard = self.io_lock.lock().expect("secret-service lock poisoned");
        let mut out = Vec::new();
        for entry in
            std::fs::read_dir(&self.meta_dir).map_err(|e| KeystoreError::Io(e.to_string()))?
        {
            let entry = entry.map_err(|e| KeystoreError::Io(e.to_string()))?;
            let name = entry.file_name();
            if let Some(s) = name.to_str() {
                if let Some(stem) = s.strip_suffix(&format!(".{META_EXT}")) {
                    out.push(stem.to_owned());
                }
            }
        }
        out.sort();
        Ok(out)
    }
}
