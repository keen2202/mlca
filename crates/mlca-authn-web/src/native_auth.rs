//! Independent Stage 3 Native Client Cryptographic Proof-of-Possession Authentication Service
//! (`docs/02 §3.4`).
//!
//! Physically separated from browser WebAuthn / `__Host-mlca_sid` Cookie flows:
//! - Uses canonical domain-separated transcripts (`mlca-protocol::native_auth`) bound to
//!   `(ceremony, tailnet_fqdn:port, stable_node_id, challenge_id, challenge_b64, ...)`.
//! - Supports `ES256` (NIST P-256 ASN.1 DER, default for Secure Enclave / StrongBox / CNG / TPM)
//!   and `EdDSA` (Ed25519 strict verification).
//! - Burns every pending challenge atomically upon first verification attempt (anti-replay & anti-oracle).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use mlca_authz::{
    DeviceAuthKind, NativeDeviceRegistration, SessionIdHash, TrustedDevice, WebAuthnPublicKey,
};
use mlca_protocol::{
    build_native_login_transcript, build_native_pair_transcript, build_native_renew_transcript,
    DecodedNativePublicKey, NativeKeyAlgorithm, NativeLoginBeginResponse, NativeLoginFinishRequest,
    NativePairBeginResponse, NativePairFinishRequest, NativePublicKeyWire,
    NativeRenewBeginResponse, NativeRenewFinishRequest,
};
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{DerSignature, VerifyingKey as P256VerifyingKey};
use p256::EncodedPoint;
use rand::RngCore;
use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use uuid::Uuid;

const MAX_PENDING_CHALLENGES: usize = 256;
const MAX_KEYSTORE_BACKEND_LEN: usize = 64;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum NativeAuthError {
    #[error("challenge not found or already consumed")]
    UnknownChallenge,
    #[error("challenge expired")]
    ChallengeExpired,
    #[error("challenge ceremony purpose mismatch")]
    CeremonyMismatch,
    #[error("tailscale node identity mismatch for challenge")]
    NodeMismatch,
    #[error("device identity mismatch for challenge")]
    DeviceMismatch,
    #[error("session identity mismatch for renewal challenge")]
    SessionMismatch,
    #[error("device is not a registered native keystore device")]
    NotNativeDevice,
    #[error("sign_count must strictly increase (received {received}, stored {stored})")]
    SignCountRollback { received: u32, stored: u32 },
    #[error("invalid keystore_backend identifier")]
    InvalidKeystoreBackend,
    #[error("invalid public key encoding: {0}")]
    InvalidPublicKey(String),
    #[error("invalid signature encoding")]
    InvalidSignatureEncoding,
    #[error("cryptographic signature verification failed")]
    InvalidSignature,
}

#[derive(Debug, Clone)]
enum ChallengeKind {
    Pair {
        pairing_id: String,
    },
    Login {
        device_id: String,
    },
    Renew {
        device_id: String,
        sid_hash: SessionIdHash,
    },
}

#[derive(Debug, Clone)]
struct PendingNativeChallenge {
    kind: ChallengeKind,
    challenge_b64: String,
    bound_node_id: String,
    expires_at_ms: u64,
}

#[derive(Debug, Clone)]
pub struct VerifiedNativePair {
    pub pairing_id: String,
    pub registration: NativeDeviceRegistration,
}

#[derive(Debug, Clone)]
pub struct VerifiedNativeAssertion {
    pub device_id: String,
    pub sign_count: u32,
}

/// Server-side verifier for Stage 3 independent native client PoP authentication ceremonies.
pub struct NativeAuthService {
    server_authority: String,
    challenge_ttl_secs: u64,
    pending: RwLock<HashMap<String, PendingNativeChallenge>>,
}

impl NativeAuthService {
    pub fn new(server_authority: String, challenge_ttl_secs: u64) -> Self {
        Self {
            server_authority,
            challenge_ttl_secs,
            pending: RwLock::new(HashMap::new()),
        }
    }

    pub fn server_authority(&self) -> &str {
        &self.server_authority
    }

    /// Starts a single-use native pairing challenge bound to `(pairing_id, bound_node_id)`.
    pub fn begin_pair(
        &self,
        pairing_id: String,
        label: String,
        bound_node_id: String,
    ) -> NativePairBeginResponse {
        self.begin_pair_at(pairing_id, label, bound_node_id, now_unix_ms())
    }

    pub fn begin_pair_at(
        &self,
        pairing_id: String,
        label: String,
        bound_node_id: String,
        now_ms: u64,
    ) -> NativePairBeginResponse {
        let (challenge_id, challenge) = self.insert_challenge(
            ChallengeKind::Pair { pairing_id },
            bound_node_id.clone(),
            now_ms,
        );
        NativePairBeginResponse {
            challenge_id,
            challenge,
            server_authority: self.server_authority.clone(),
            bound_node_id,
            label,
            supported_algorithms: vec![NativeKeyAlgorithm::Es256, NativeKeyAlgorithm::EdDsa],
            expires_in_secs: self.challenge_ttl_secs,
        }
    }

    /// Atomically burns the pairing challenge and verifies the native keystore PoP signature.
    pub fn verify_pair(
        &self,
        req: &NativePairFinishRequest,
        peer_node_id: &str,
    ) -> Result<VerifiedNativePair, NativeAuthError> {
        self.verify_pair_at(req, peer_node_id, now_unix_ms())
    }

    pub fn verify_pair_at(
        &self,
        req: &NativePairFinishRequest,
        peer_node_id: &str,
        now_ms: u64,
    ) -> Result<VerifiedNativePair, NativeAuthError> {
        let pending = self.take_challenge(&req.challenge_id, now_ms)?;
        let pairing_id = match pending.kind {
            ChallengeKind::Pair { pairing_id } => pairing_id,
            _ => return Err(NativeAuthError::CeremonyMismatch),
        };
        if pending.bound_node_id != peer_node_id {
            return Err(NativeAuthError::NodeMismatch);
        }
        validate_keystore_backend(&req.keystore_backend)?;

        let public_key = decode_and_validate_public_key(&req.public_key)?;
        let transcript = build_native_pair_transcript(
            &self.server_authority,
            peer_node_id,
            &req.challenge_id,
            &pending.challenge_b64,
            &req.public_key,
        )
        .map_err(|e| NativeAuthError::InvalidPublicKey(e.to_string()))?;

        let sig_bytes = URL_SAFE_NO_PAD
            .decode(req.signature.as_bytes())
            .map_err(|_| NativeAuthError::InvalidSignatureEncoding)?;
        verify_signature(&public_key, &transcript, &sig_bytes)?;

        Ok(VerifiedNativePair {
            pairing_id,
            registration: NativeDeviceRegistration {
                public_key,
                keystore_backend: req.keystore_backend.clone(),
                sign_count: 0,
                bound_tailscale_node_id: peer_node_id.to_owned(),
            },
        })
    }

    /// Starts a single-use login challenge bound to an existing `NativeKey` device & Tailscale node.
    pub fn begin_login(
        &self,
        device: &TrustedDevice,
        bound_node_id: String,
    ) -> Result<NativeLoginBeginResponse, NativeAuthError> {
        self.begin_login_at(device, bound_node_id, now_unix_ms())
    }

    pub fn begin_login_at(
        &self,
        device: &TrustedDevice,
        bound_node_id: String,
        now_ms: u64,
    ) -> Result<NativeLoginBeginResponse, NativeAuthError> {
        if device.auth_kind != DeviceAuthKind::NativeKey {
            return Err(NativeAuthError::NotNativeDevice);
        }
        if device.bound_tailscale_node_id != bound_node_id {
            return Err(NativeAuthError::NodeMismatch);
        }
        let (challenge_id, challenge) = self.insert_challenge(
            ChallengeKind::Login {
                device_id: device.device_id.clone(),
            },
            bound_node_id.clone(),
            now_ms,
        );
        Ok(NativeLoginBeginResponse {
            challenge_id,
            challenge,
            server_authority: self.server_authority.clone(),
            bound_node_id,
            device_id: device.device_id.clone(),
            algorithm: key_algorithm(&device.public_key),
            min_sign_count: device.sign_count.saturating_add(1),
            expires_in_secs: self.challenge_ttl_secs,
        })
    }

    /// Atomically burns the login challenge and verifies PoP signature + strictly increasing `sign_count`.
    pub fn verify_login(
        &self,
        req: &NativeLoginFinishRequest,
        peer_node_id: &str,
        device: &TrustedDevice,
    ) -> Result<VerifiedNativeAssertion, NativeAuthError> {
        self.verify_login_at(req, peer_node_id, device, now_unix_ms())
    }

    pub fn verify_login_at(
        &self,
        req: &NativeLoginFinishRequest,
        peer_node_id: &str,
        device: &TrustedDevice,
        now_ms: u64,
    ) -> Result<VerifiedNativeAssertion, NativeAuthError> {
        let pending = self.take_challenge(&req.challenge_id, now_ms)?;
        let expected_device_id = match pending.kind {
            ChallengeKind::Login { device_id } => device_id,
            _ => return Err(NativeAuthError::CeremonyMismatch),
        };
        if expected_device_id != req.device_id || device.device_id != expected_device_id {
            return Err(NativeAuthError::DeviceMismatch);
        }
        if device.auth_kind != DeviceAuthKind::NativeKey {
            return Err(NativeAuthError::NotNativeDevice);
        }
        if pending.bound_node_id != peer_node_id || device.bound_tailscale_node_id != peer_node_id {
            return Err(NativeAuthError::NodeMismatch);
        }
        if req.sign_count <= device.sign_count {
            return Err(NativeAuthError::SignCountRollback {
                received: req.sign_count,
                stored: device.sign_count,
            });
        }

        let transcript = build_native_login_transcript(
            &self.server_authority,
            peer_node_id,
            &device.device_id,
            &req.challenge_id,
            &pending.challenge_b64,
            req.sign_count,
        );
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(req.signature.as_bytes())
            .map_err(|_| NativeAuthError::InvalidSignatureEncoding)?;
        verify_signature(&device.public_key, &transcript, &sig_bytes)?;

        Ok(VerifiedNativeAssertion {
            device_id: device.device_id.clone(),
            sign_count: req.sign_count,
        })
    }

    /// Starts a single-use session-renewal challenge bound to `(device_id, sid_hash, bound_node_id)`.
    pub fn begin_renew(
        &self,
        device: &TrustedDevice,
        sid_hash: SessionIdHash,
        bound_node_id: String,
    ) -> Result<NativeRenewBeginResponse, NativeAuthError> {
        self.begin_renew_at(device, sid_hash, bound_node_id, now_unix_ms())
    }

    pub fn begin_renew_at(
        &self,
        device: &TrustedDevice,
        sid_hash: SessionIdHash,
        bound_node_id: String,
        now_ms: u64,
    ) -> Result<NativeRenewBeginResponse, NativeAuthError> {
        if device.auth_kind != DeviceAuthKind::NativeKey {
            return Err(NativeAuthError::NotNativeDevice);
        }
        if device.bound_tailscale_node_id != bound_node_id {
            return Err(NativeAuthError::NodeMismatch);
        }
        let (challenge_id, challenge) = self.insert_challenge(
            ChallengeKind::Renew {
                device_id: device.device_id.clone(),
                sid_hash,
            },
            bound_node_id.clone(),
            now_ms,
        );
        Ok(NativeRenewBeginResponse {
            challenge_id,
            challenge,
            server_authority: self.server_authority.clone(),
            bound_node_id,
            device_id: device.device_id.clone(),
            algorithm: key_algorithm(&device.public_key),
            min_sign_count: device.sign_count.saturating_add(1),
            expires_in_secs: self.challenge_ttl_secs,
        })
    }

    /// Atomically burns the renewal challenge and verifies PoP signature + session ownership + monotonic `sign_count`.
    pub fn verify_renew(
        &self,
        req: &NativeRenewFinishRequest,
        peer_node_id: &str,
        expected_sid_hash: SessionIdHash,
        device: &TrustedDevice,
    ) -> Result<VerifiedNativeAssertion, NativeAuthError> {
        self.verify_renew_at(req, peer_node_id, expected_sid_hash, device, now_unix_ms())
    }

    pub fn verify_renew_at(
        &self,
        req: &NativeRenewFinishRequest,
        peer_node_id: &str,
        expected_sid_hash: SessionIdHash,
        device: &TrustedDevice,
        now_ms: u64,
    ) -> Result<VerifiedNativeAssertion, NativeAuthError> {
        let pending = self.take_challenge(&req.challenge_id, now_ms)?;
        let (expected_device_id, bound_sid_hash) = match pending.kind {
            ChallengeKind::Renew {
                device_id,
                sid_hash,
            } => (device_id, sid_hash),
            _ => return Err(NativeAuthError::CeremonyMismatch),
        };
        if bound_sid_hash != expected_sid_hash {
            return Err(NativeAuthError::SessionMismatch);
        }
        if expected_device_id != device.device_id {
            return Err(NativeAuthError::DeviceMismatch);
        }
        if device.auth_kind != DeviceAuthKind::NativeKey {
            return Err(NativeAuthError::NotNativeDevice);
        }
        if pending.bound_node_id != peer_node_id || device.bound_tailscale_node_id != peer_node_id {
            return Err(NativeAuthError::NodeMismatch);
        }
        if req.sign_count <= device.sign_count {
            return Err(NativeAuthError::SignCountRollback {
                received: req.sign_count,
                stored: device.sign_count,
            });
        }

        let transcript = build_native_renew_transcript(
            &self.server_authority,
            peer_node_id,
            &device.device_id,
            &req.challenge_id,
            &pending.challenge_b64,
            req.sign_count,
        );
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(req.signature.as_bytes())
            .map_err(|_| NativeAuthError::InvalidSignatureEncoding)?;
        verify_signature(&device.public_key, &transcript, &sig_bytes)?;

        Ok(VerifiedNativeAssertion {
            device_id: device.device_id.clone(),
            sign_count: req.sign_count,
        })
    }

    fn insert_challenge(
        &self,
        kind: ChallengeKind,
        bound_node_id: String,
        now_ms: u64,
    ) -> (String, String) {
        let challenge_id = Uuid::new_v4().to_string();
        let mut nonce = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let challenge_b64 = URL_SAFE_NO_PAD.encode(nonce);
        let expires_at_ms = now_ms.saturating_add(self.challenge_ttl_secs.saturating_mul(1000));

        let mut guard = self.pending.write().expect("native challenge lock poisoned");
        guard.retain(|_, ch| now_ms < ch.expires_at_ms);
        if guard.len() >= MAX_PENDING_CHALLENGES {
            if let Some(oldest) = guard
                .iter()
                .min_by_key(|(_, ch)| ch.expires_at_ms)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest);
            }
        }
        guard.insert(
            challenge_id.clone(),
            PendingNativeChallenge {
                kind,
                challenge_b64: challenge_b64.clone(),
                bound_node_id,
                expires_at_ms,
            },
        );
        (challenge_id, challenge_b64)
    }

    fn take_challenge(
        &self,
        challenge_id: &str,
        now_ms: u64,
    ) -> Result<PendingNativeChallenge, NativeAuthError> {
        let mut guard = self.pending.write().expect("native challenge lock poisoned");
        let Some(entry) = guard.remove(challenge_id) else {
            return Err(NativeAuthError::UnknownChallenge);
        };
        if now_ms >= entry.expires_at_ms {
            return Err(NativeAuthError::ChallengeExpired);
        }
        Ok(entry)
    }
}

fn validate_keystore_backend(raw: &str) -> Result<(), NativeAuthError> {
    if raw.is_empty()
        || raw.len() > MAX_KEYSTORE_BACKEND_LEN
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(NativeAuthError::InvalidKeystoreBackend);
    }
    Ok(())
}

fn key_algorithm(pk: &WebAuthnPublicKey) -> NativeKeyAlgorithm {
    match pk {
        WebAuthnPublicKey::Es256 { .. } => NativeKeyAlgorithm::Es256,
        WebAuthnPublicKey::EdDsa { .. } => NativeKeyAlgorithm::EdDsa,
    }
}

fn decode_and_validate_public_key(
    wire: &NativePublicKeyWire,
) -> Result<WebAuthnPublicKey, NativeAuthError> {
    let decoded = wire
        .decode_fixed()
        .map_err(|e| NativeAuthError::InvalidPublicKey(e.to_string()))?;
    match decoded {
        DecodedNativePublicKey::Es256 { x, y } => {
            let pt = EncodedPoint::from_affine_coordinates(&x.into(), &y.into(), false);
            P256VerifyingKey::from_encoded_point(&pt)
                .map_err(|e| NativeAuthError::InvalidPublicKey(format!("invalid P-256 point: {e}")))?;
            Ok(WebAuthnPublicKey::Es256 { x, y })
        }
        DecodedNativePublicKey::EdDsa { pubkey } => {
            EdVerifyingKey::from_bytes(&pubkey)
                .map_err(|e| NativeAuthError::InvalidPublicKey(format!("invalid Ed25519 key: {e}")))?;
            Ok(WebAuthnPublicKey::EdDsa { pubkey })
        }
    }
}

fn verify_signature(
    pk: &WebAuthnPublicKey,
    transcript: &[u8],
    sig_bytes: &[u8],
) -> Result<(), NativeAuthError> {
    match pk {
        WebAuthnPublicKey::Es256 { x, y } => {
            let pt = EncodedPoint::from_affine_coordinates(&(*x).into(), &(*y).into(), false);
            let vk = P256VerifyingKey::from_encoded_point(&pt)
                .map_err(|_| NativeAuthError::InvalidSignature)?;
            let sig = DerSignature::from_bytes(sig_bytes)
                .map_err(|_| NativeAuthError::InvalidSignatureEncoding)?;
            vk.verify(transcript, &sig)
                .map_err(|_| NativeAuthError::InvalidSignature)
        }
        WebAuthnPublicKey::EdDsa { pubkey } => {
            let vk = EdVerifyingKey::from_bytes(pubkey)
                .map_err(|_| NativeAuthError::InvalidSignature)?;
            let sig = EdSignature::from_slice(sig_bytes)
                .map_err(|_| NativeAuthError::InvalidSignatureEncoding)?;
            vk.verify_strict(transcript, &sig)
                .map_err(|_| NativeAuthError::InvalidSignature)
        }
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer as _;
    use mlca_protocol::WorkspacePerm;

    fn sign_es256(sk: &p256::ecdsa::SigningKey, msg: &[u8]) -> String {
        let sig: DerSignature = sk.sign(msg);
        URL_SAFE_NO_PAD.encode(sig.as_bytes())
    }

    fn es256_wire(sk: &p256::ecdsa::SigningKey) -> NativePublicKeyWire {
        let pt = sk.verifying_key().to_encoded_point(false);
        let mut x = [0u8; 32];
        let mut y = [0u8; 32];
        x.copy_from_slice(&pt.x().unwrap()[..]);
        y.copy_from_slice(&pt.y().unwrap()[..]);
        NativePublicKeyWire::from_es256(&x, &y)
    }

    #[test]
    fn native_es256_and_eddsa_pair_login_renew_and_ceremony_isolation() {
        let svc = NativeAuthService::new("host.ts.net:8443".into(), 60);

        // 1. ES256 full pair -> login -> renew
        let sk_p256 = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
        let pk_wire = es256_wire(&sk_p256);
        let pair_ch = svc.begin_pair("pair-1".into(), "Laptop".into(), "node-1".into());
        let pair_tx = build_native_pair_transcript(
            &pair_ch.server_authority,
            "node-1",
            &pair_ch.challenge_id,
            &pair_ch.challenge,
            &pk_wire,
        )
        .unwrap();
        let verified = svc
            .verify_pair(
                &NativePairFinishRequest {
                    challenge_id: pair_ch.challenge_id.clone(),
                    public_key: pk_wire,
                    keystore_backend: "encrypted-file-vault".into(),
                    signature: sign_es256(&sk_p256, &pair_tx),
                },
                "node-1",
            )
            .unwrap();
        assert_eq!(verified.pairing_id, "pair-1");
        assert_eq!(verified.registration.sign_count, 0);

        let mut dev = TrustedDevice {
            device_id: "dev-nat-1".into(),
            label: "Laptop".into(),
            auth_kind: DeviceAuthKind::NativeKey,
            keystore_backend: Some("encrypted-file-vault".into()),
            cred_id: Vec::new(),
            public_key: verified.registration.public_key,
            sign_count: 0,
            bound_tailscale_node_id: "node-1".into(),
            allowed_workspaces: vec!["mlca-main".into()],
            perms: vec![WorkspacePerm::View, WorkspacePerm::Write],
            created_at_unix_ms: 1,
        };

        // Login succeeds with sign_count = 1
        let login_ch = svc.begin_login(&dev, "node-1".into()).unwrap();
        assert_eq!(login_ch.min_sign_count, 1);
        let login_tx = build_native_login_transcript(
            &login_ch.server_authority,
            "node-1",
            &dev.device_id,
            &login_ch.challenge_id,
            &login_ch.challenge,
            1,
        );
        let login_ok = svc
            .verify_login(
                &NativeLoginFinishRequest {
                    challenge_id: login_ch.challenge_id.clone(),
                    device_id: dev.device_id.clone(),
                    sign_count: 1,
                    signature: sign_es256(&sk_p256, &login_tx),
                },
                "node-1",
                &dev,
            )
            .unwrap();
        assert_eq!(login_ok.sign_count, 1);
        dev.sign_count = 1;

        // Replaying the same login challenge MUST fail
        assert_eq!(
            svc.verify_login(
                &NativeLoginFinishRequest {
                    challenge_id: login_ch.challenge_id,
                    device_id: dev.device_id.clone(),
                    sign_count: 2,
                    signature: sign_es256(&sk_p256, &login_tx),
                },
                "node-1",
                &dev,
            )
            .unwrap_err(),
            NativeAuthError::UnknownChallenge
        );

        // Using a login challenge on verify_renew MUST fail with CeremonyMismatch
        let sid_hash = SessionIdHash::from_raw_token("mlca_nat_session_1");
        let login_ch2 = svc.begin_login(&dev, "node-1".into()).unwrap();
        let fake_renew_tx = build_native_renew_transcript(
            &login_ch2.server_authority,
            "node-1",
            &dev.device_id,
            &login_ch2.challenge_id,
            &login_ch2.challenge,
            2,
        );
        assert_eq!(
            svc.verify_renew(
                &NativeRenewFinishRequest {
                    challenge_id: login_ch2.challenge_id,
                    sign_count: 2,
                    signature: sign_es256(&sk_p256, &fake_renew_tx),
                },
                "node-1",
                sid_hash,
                &dev,
            )
            .unwrap_err(),
            NativeAuthError::CeremonyMismatch
        );

        // Renew succeeds with sign_count = 2 and matching sid_hash
        let renew_ch = svc.begin_renew(&dev, sid_hash, "node-1".into()).unwrap();
        let renew_tx = build_native_renew_transcript(
            &renew_ch.server_authority,
            "node-1",
            &dev.device_id,
            &renew_ch.challenge_id,
            &renew_ch.challenge,
            2,
        );
        let renew_ok = svc
            .verify_renew(
                &NativeRenewFinishRequest {
                    challenge_id: renew_ch.challenge_id,
                    sign_count: 2,
                    signature: sign_es256(&sk_p256, &renew_tx),
                },
                "node-1",
                sid_hash,
                &dev,
            )
            .unwrap();
        assert_eq!(renew_ok.sign_count, 2);

        // 2. EdDSA pairing roundtrip
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        let sk_ed = ed25519_dalek::SigningKey::from_bytes(&seed);
        let ed_wire = NativePublicKeyWire::from_eddsa(&sk_ed.verifying_key().to_bytes());
        let ed_ch = svc.begin_pair("pair-ed".into(), "Phone".into(), "node-2".into());
        let ed_tx = build_native_pair_transcript(
            &ed_ch.server_authority,
            "node-2",
            &ed_ch.challenge_id,
            &ed_ch.challenge,
            &ed_wire,
        )
        .unwrap();
        let ed_sig = URL_SAFE_NO_PAD.encode(sk_ed.sign(&ed_tx).to_bytes());
        assert!(svc
            .verify_pair(
                &NativePairFinishRequest {
                    challenge_id: ed_ch.challenge_id,
                    public_key: ed_wire,
                    keystore_backend: "memory-ephemeral".into(),
                    signature: ed_sig,
                },
                "node-2",
            )
            .is_ok());
    }
}
