//! Independent Native Client Authentication Protocol DTOs & Canonical PoP Transcripts
//! (`docs/02 §3.4`, `docs/06 §1`).
//!
//! Shared as the single source of truth between `mlca-authn-web` (daemon `/v1/native/*` routes)
//! and `modules-staged/native-app` (`mlca-native` client + C-ABI FFI SDK), ensuring zero drift
//! and zero server-crate dependencies in the client.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Domain prefix for all MLCA native Proof-of-Possession transcripts.
pub const NATIVE_POP_DOMAIN: &str = "mlca-native-v1";

/// Supported native hardware/keystore asymmetric signature algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NativeKeyAlgorithm {
    /// NIST P-256 ECDSA with SHA-256, ASN.1 DER signature encoding (default; matches Secure Enclave / StrongBox / CNG / TPM).
    #[serde(rename = "ES256")]
    Es256,
    /// Ed25519 signature (64-byte raw encoding, strictly verified).
    #[serde(rename = "EdDSA")]
    EdDsa,
}

impl NativeKeyAlgorithm {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::EdDsa => "EdDSA",
        }
    }
}

/// Wire representation of a native device public key (base64url without padding).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "alg")]
pub enum NativePublicKeyWire {
    #[serde(rename = "ES256")]
    Es256 { x: String, y: String },
    #[serde(rename = "EdDSA")]
    EdDsa { pubkey: String },
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum NativeKeyWireError {
    #[error("invalid base64url encoding in field '{0}'")]
    InvalidBase64(&'static str),
    #[error("field '{field}' must be exactly {expected} bytes, got {actual}")]
    InvalidLength {
        field: &'static str,
        expected: usize,
        actual: usize,
    },
}

/// Decoded fixed-size native public key coordinates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedNativePublicKey {
    Es256 { x: [u8; 32], y: [u8; 32] },
    EdDsa { pubkey: [u8; 32] },
}

impl NativePublicKeyWire {
    pub fn from_es256(x: &[u8; 32], y: &[u8; 32]) -> Self {
        Self::Es256 {
            x: URL_SAFE_NO_PAD.encode(x),
            y: URL_SAFE_NO_PAD.encode(y),
        }
    }

    pub fn from_eddsa(pubkey: &[u8; 32]) -> Self {
        Self::EdDsa {
            pubkey: URL_SAFE_NO_PAD.encode(pubkey),
        }
    }

    pub const fn algorithm(&self) -> NativeKeyAlgorithm {
        match self {
            Self::Es256 { .. } => NativeKeyAlgorithm::Es256,
            Self::EdDsa { .. } => NativeKeyAlgorithm::EdDsa,
        }
    }

    pub fn decode_fixed(&self) -> Result<DecodedNativePublicKey, NativeKeyWireError> {
        match self {
            Self::Es256 { x, y } => Ok(DecodedNativePublicKey::Es256 {
                x: decode_32("x", x)?,
                y: decode_32("y", y)?,
            }),
            Self::EdDsa { pubkey } => Ok(DecodedNativePublicKey::EdDsa {
                pubkey: decode_32("pubkey", pubkey)?,
            }),
        }
    }

    /// Canonical binary representation of the public key bound into pair transcripts & fingerprints:
    /// - ES256: `0x04 || x (32) || y (32)` (SEC1 uncompressed point, 65 bytes)
    /// - EdDSA: `pubkey (32)` (32 bytes)
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, NativeKeyWireError> {
        match self.decode_fixed()? {
            DecodedNativePublicKey::Es256 { x, y } => {
                let mut out = Vec::with_capacity(65);
                out.push(0x04);
                out.extend_from_slice(&x);
                out.extend_from_slice(&y);
                Ok(out)
            }
            DecodedNativePublicKey::EdDsa { pubkey } => Ok(pubkey.to_vec()),
        }
    }

    /// Base64url-no-pad encoding of `canonical_bytes()` for canonical transcript signing.
    pub fn canonical_b64(&self) -> Result<String, NativeKeyWireError> {
        Ok(URL_SAFE_NO_PAD.encode(self.canonical_bytes()?))
    }

    /// Deterministic lowercase hex SHA-256 fingerprint of the canonical public key.
    pub fn sha256_fingerprint_hex(&self) -> Result<String, NativeKeyWireError> {
        let bytes = self.canonical_bytes()?;
        let digest = Sha256::digest(&bytes);
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        Ok(hex)
    }
}

fn decode_32(field: &'static str, raw_b64: &str) -> Result<[u8; 32], NativeKeyWireError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(raw_b64.as_bytes())
        .map_err(|_| NativeKeyWireError::InvalidBase64(field))?;
    if bytes.len() != 32 {
        return Err(NativeKeyWireError::InvalidLength {
            field,
            expected: 32,
            actual: bytes.len(),
        });
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

/// Formats canonical host authority (`tailnet_fqdn:port`) used in all PoP transcripts.
pub fn format_server_authority(tailnet_fqdn: &str, listen_port: u16) -> String {
    format!("{tailnet_fqdn}:{listen_port}")
}

/// Builds the exact domain-separated Proof-of-Possession bytes for native device pairing:
/// `mlca-native-v1\npair\n{server_authority}\n{stable_node_id}\n{challenge_id}\n{challenge_b64}\n{alg}\n{pubkey_b64}`
pub fn build_native_pair_transcript(
    server_authority: &str,
    stable_node_id: &str,
    challenge_id: &str,
    challenge_b64: &str,
    public_key: &NativePublicKeyWire,
) -> Result<Vec<u8>, NativeKeyWireError> {
    let pub_b64 = public_key.canonical_b64()?;
    let alg = public_key.algorithm().as_str();
    Ok(format!(
        "{NATIVE_POP_DOMAIN}\npair\n{server_authority}\n{stable_node_id}\n{challenge_id}\n{challenge_b64}\n{alg}\n{pub_b64}"
    )
    .into_bytes())
}

/// Builds the exact domain-separated Proof-of-Possession bytes for native device login:
/// `mlca-native-v1\nlogin\n{server_authority}\n{stable_node_id}\n{device_id}\n{challenge_id}\n{challenge_b64}\n{sign_count}`
pub fn build_native_login_transcript(
    server_authority: &str,
    stable_node_id: &str,
    device_id: &str,
    challenge_id: &str,
    challenge_b64: &str,
    sign_count: u32,
) -> Vec<u8> {
    format!(
        "{NATIVE_POP_DOMAIN}\nlogin\n{server_authority}\n{stable_node_id}\n{device_id}\n{challenge_id}\n{challenge_b64}\n{sign_count}"
    )
    .into_bytes()
}

/// Builds the exact domain-separated Proof-of-Possession bytes for active native session renewal:
/// `mlca-native-v1\nrenew\n{server_authority}\n{stable_node_id}\n{device_id}\n{challenge_id}\n{challenge_b64}\n{sign_count}`
pub fn build_native_renew_transcript(
    server_authority: &str,
    stable_node_id: &str,
    device_id: &str,
    challenge_id: &str,
    challenge_b64: &str,
    sign_count: u32,
) -> Vec<u8> {
    format!(
        "{NATIVE_POP_DOMAIN}\nrenew\n{server_authority}\n{stable_node_id}\n{device_id}\n{challenge_id}\n{challenge_b64}\n{sign_count}"
    )
    .into_bytes()
}

// === REST Wire DTOs for `/v1/native/auth/*` ===

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeAuthStatusResponse {
    pub native_auth_enabled: bool,
    pub authenticated: bool,
    pub tailnet_fqdn: String,
    pub server_authority: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_expires_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativePairBeginRequest {
    pub pairing_code: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativePairBeginResponse {
    pub challenge_id: String,
    pub challenge: String,
    pub server_authority: String,
    pub bound_node_id: String,
    pub label: String,
    pub supported_algorithms: Vec<NativeKeyAlgorithm>,
    pub expires_in_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativePairFinishRequest {
    pub challenge_id: String,
    pub public_key: NativePublicKeyWire,
    pub keystore_backend: String,
    /// Base64url-no-pad signature over `build_native_pair_transcript(...)`.
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeAuthSessionResponse {
    pub authenticated: bool,
    pub device_id: String,
    pub label: String,
    pub access_token: String,
    pub session_expires_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeLoginBeginRequest {
    pub device_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeLoginBeginResponse {
    pub challenge_id: String,
    pub challenge: String,
    pub server_authority: String,
    pub bound_node_id: String,
    pub device_id: String,
    pub algorithm: NativeKeyAlgorithm,
    pub min_sign_count: u32,
    pub expires_in_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeLoginFinishRequest {
    pub challenge_id: String,
    pub device_id: String,
    pub sign_count: u32,
    /// Base64url-no-pad signature over `build_native_login_transcript(...)`.
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeRenewBeginResponse {
    pub challenge_id: String,
    pub challenge: String,
    pub server_authority: String,
    pub bound_node_id: String,
    pub device_id: String,
    pub algorithm: NativeKeyAlgorithm,
    pub min_sign_count: u32,
    pub expires_in_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeRenewFinishRequest {
    pub challenge_id: String,
    pub sign_count: u32,
    /// Base64url-no-pad signature over `build_native_renew_transcript(...)`.
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeRenewFinishResponse {
    pub renewed: bool,
    pub device_id: String,
    pub session_expires_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeWsTicketResponse {
    pub ws_ticket: String,
    pub ttl_secs: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_transcripts_are_domain_separated_and_deterministic() {
        let es256 = NativePublicKeyWire::from_es256(&[1u8; 32], &[2u8; 32]);
        let t_pair = build_native_pair_transcript(
            "host.ts.net:8443",
            "node-a",
            "ch-1",
            "nonce-1",
            &es256,
        )
        .unwrap();
        let t_login = build_native_login_transcript(
            "host.ts.net:8443",
            "node-a",
            "dev-1",
            "ch-1",
            "nonce-1",
            1,
        );
        let t_renew = build_native_renew_transcript(
            "host.ts.net:8443",
            "node-a",
            "dev-1",
            "ch-1",
            "nonce-1",
            1,
        );
        assert_ne!(t_pair, t_login);
        assert_ne!(t_login, t_renew);
        assert!(std::str::from_utf8(&t_login).unwrap().contains("\nlogin\n"));
        assert!(std::str::from_utf8(&t_renew).unwrap().contains("\nrenew\n"));
        assert_eq!(es256.sha256_fingerprint_hex().unwrap().len(), 64);
    }

    #[test]
    fn rejects_invalid_public_key_lengths_and_base64() {
        let bad_b64 = NativePublicKeyWire::EdDsa {
            pubkey: "***not-base64***".into(),
        };
        assert_eq!(
            bad_b64.decode_fixed(),
            Err(NativeKeyWireError::InvalidBase64("pubkey"))
        );

        let short_key = NativePublicKeyWire::Es256 {
            x: URL_SAFE_NO_PAD.encode([0u8; 16]),
            y: URL_SAFE_NO_PAD.encode([0u8; 32]),
        };
        assert_eq!(
            short_key.decode_fixed(),
            Err(NativeKeyWireError::InvalidLength {
                field: "x",
                expected: 32,
                actual: 16,
            })
        );
    }
}
