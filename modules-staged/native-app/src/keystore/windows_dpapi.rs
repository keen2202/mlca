//! Windows DPAPI Keystore Adapter (`CryptProtectData` / `CryptUnprotectData`).
//!
//! Protects each per-host private scalar using Windows DPAPI bound strictly to the current
//! Windows user logon credentials (`CRYPTPROTECT_UI_FORBIDDEN`, no machine-wide flag) plus
//! domain-specific entropy. Plaintext scalars exist only in `Zeroizing<[u8; 32]>` during signing.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use mlca_protocol::{NativeKeyAlgorithm, NativePublicKeyWire};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};
use zeroize::Zeroizing;

use super::{
    derive_public_key_wire, generate_raw_secret, sign_raw_secret, validate_key_alias,
    write_atomic_restricted, KeyProtectionLevel, KeystoreError, NativeKeystore,
    NativePublicKeyInfo, SignedTranscript,
};

const DPAPI_ENTROPY: &[u8] = b"mlca-native-keystore-dpapi-v1";
const DPAPI_EXT: &str = "dpapi.json";

#[derive(Debug, Serialize, Deserialize)]
struct DpapiKeyEnvelope {
    version: u32,
    key_alias: String,
    algorithm: NativeKeyAlgorithm,
    public_key: NativePublicKeyWire,
    fingerprint_sha256: String,
    sign_count: u32,
    protected_blob_b64: String,
}

pub struct WindowsDpapiKeystore {
    dir: PathBuf,
    io_lock: Mutex<()>,
}

impl WindowsDpapiKeystore {
    pub fn open(dir: &Path) -> Result<Arc<Self>, KeystoreError> {
        std::fs::create_dir_all(dir).map_err(|e| KeystoreError::Io(e.to_string()))?;
        Ok(Arc::new(Self {
            dir: dir.to_path_buf(),
            io_lock: Mutex::new(()),
        }))
    }

    fn key_path(&self, key_alias: &str) -> PathBuf {
        self.dir.join(format!("{key_alias}.{DPAPI_EXT}"))
    }

    fn load_envelope(&self, key_alias: &str) -> Result<DpapiKeyEnvelope, KeystoreError> {
        let p = self.key_path(key_alias);
        if !p.exists() {
            return Err(KeystoreError::NotFound(key_alias.to_owned()));
        }
        let raw = std::fs::read_to_string(&p).map_err(|e| KeystoreError::Io(e.to_string()))?;
        serde_json::from_str(&raw)
            .map_err(|e| KeystoreError::Crypto(format!("bad DPAPI envelope JSON: {e}")))
    }

    fn save_envelope(&self, env: &DpapiKeyEnvelope) -> Result<(), KeystoreError> {
        let json = serde_json::to_vec_pretty(env)
            .map_err(|e| KeystoreError::Crypto(format!("serialize DPAPI envelope: {e}")))?;
        write_atomic_restricted(&self.key_path(&env.key_alias), &json)
    }
}

fn dpapi_protect(plain: &[u8; 32]) -> Result<Vec<u8>, KeystoreError> {
    let mut in_copy = Zeroizing::new(*plain);
    let mut entropy_copy = DPAPI_ENTROPY.to_vec();
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: in_copy.len() as u32,
        pbData: in_copy.as_mut_ptr(),
    };
    let entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: entropy_copy.len() as u32,
        pbData: entropy_copy.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    // SAFETY: valid input/entropy blobs and output struct for Win32 CryptProtectData.
    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            null(),
            &entropy_blob,
            null_mut(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        return Err(KeystoreError::Crypto(format!(
            "CryptProtectData failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: out_blob.pbData was allocated by CryptProtectData with cbData bytes; freed via LocalFree.
    let protected = unsafe {
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let vec = slice.to_vec();
        LocalFree(out_blob.pbData as *mut _);
        vec
    };
    Ok(protected)
}

fn dpapi_unprotect(protected: &[u8]) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
    let mut in_buf = protected.to_vec();
    let mut entropy_copy = DPAPI_ENTROPY.to_vec();
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: in_buf.len() as u32,
        pbData: in_buf.as_mut_ptr(),
    };
    let entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: entropy_copy.len() as u32,
        pbData: entropy_copy.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    // SAFETY: valid protected/entropy blobs and output struct for Win32 CryptUnprotectData.
    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            null_mut(),
            &entropy_blob,
            null_mut(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        return Err(KeystoreError::Crypto(format!(
            "CryptUnprotectData failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: out_blob.pbData has cbData bytes; wipe plaintext memory before LocalFree.
    let result = unsafe {
        let slice = std::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize);
        let res = if slice.len() == 32 {
            let mut arr = Zeroizing::new([0u8; 32]);
            arr.copy_from_slice(slice);
            Ok(arr)
        } else {
            Err(KeystoreError::Crypto("unexpected DPAPI plaintext length".into()))
        };
        for b in slice.iter_mut() {
            std::ptr::write_volatile(b, 0);
        }
        LocalFree(out_blob.pbData as *mut _);
        res
    };
    result
}

impl NativeKeystore for WindowsDpapiKeystore {
    fn backend_name(&self) -> &'static str {
        "windows-dpapi"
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
        let _guard = self.io_lock.lock().expect("dpapi lock poisoned");
        if self.key_path(key_alias).exists() {
            return Err(KeystoreError::AlreadyExists(key_alias.to_owned()));
        }

        let secret = generate_raw_secret(alg);
        let public_key = derive_public_key_wire(alg, &secret)?;
        let fingerprint_sha256 = public_key
            .sha256_fingerprint_hex()
            .map_err(|e| KeystoreError::Crypto(e.to_string()))?;
        let protected = dpapi_protect(&secret)?;

        let env = DpapiKeyEnvelope {
            version: 1,
            key_alias: key_alias.to_owned(),
            algorithm: alg,
            public_key: public_key.clone(),
            fingerprint_sha256: fingerprint_sha256.clone(),
            sign_count: 0,
            protected_blob_b64: URL_SAFE_NO_PAD.encode(protected),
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
        let _guard = self.io_lock.lock().expect("dpapi lock poisoned");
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
        let _guard = self.io_lock.lock().expect("dpapi lock poisoned");
        let mut env = self.load_envelope(key_alias)?;
        let blob = URL_SAFE_NO_PAD
            .decode(env.protected_blob_b64.as_bytes())
            .map_err(|_| KeystoreError::Crypto("invalid DPAPI base64".into()))?;
        let secret = dpapi_unprotect(&blob)?;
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
        let _guard = self.io_lock.lock().expect("dpapi lock poisoned");
        let p = self.key_path(key_alias);
        if !p.exists() {
            return Ok(false);
        }
        std::fs::remove_file(p).map_err(|e| KeystoreError::Io(e.to_string()))?;
        Ok(true)
    }

    fn list_keys(&self) -> Result<Vec<String>, KeystoreError> {
        let _guard = self.io_lock.lock().expect("dpapi lock poisoned");
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&self.dir).map_err(|e| KeystoreError::Io(e.to_string()))? {
            let entry = entry.map_err(|e| KeystoreError::Io(e.to_string()))?;
            let name = entry.file_name();
            if let Some(s) = name.to_str() {
                if let Some(stem) = s.strip_suffix(&format!(".{DPAPI_EXT}")) {
                    out.push(stem.to_owned());
                }
            }
        }
        out.sort();
        Ok(out)
    }
}
