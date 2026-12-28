use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ciborium::Value as CborValue;
use ed25519_dalek::{Signature as EdSignature, Verifier as _, VerifyingKey as EdVerifyingKey};
use mlca_authz::{DeviceRegistration, TrustedDevice, WebAuthnPublicKey};
use p256::ecdsa::{DerSignature, VerifyingKey as P256VerifyingKey};
use p256::EncodedPoint;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use thiserror::Error;
use uuid::Uuid;

const CHALLENGE_TTL_MS: u64 = 60_000;
const MAX_PENDING_CHALLENGES: usize = 256;
const FLAG_USER_PRESENT: u8 = 0x01;
const FLAG_USER_VERIFIED: u8 = 0x04;
const FLAG_ATTESTED_CRED_DATA: u8 = 0x40;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WebAuthnError {
    #[error("challenge not found or already consumed")]
    UnknownChallenge,
    #[error("challenge expired")]
    ChallengeExpired,
    #[error("tailscale node mismatch for challenge")]
    NodeMismatch,
    #[error("invalid base64url field '{0}'")]
    InvalidBase64(&'static str),
    #[error("invalid clientDataJSON: {0}")]
    InvalidClientData(String),
    #[error("clientData origin mismatch: expected '{expected}', got '{actual}'")]
    OriginMismatch { expected: String, actual: String },
    #[error("cross-origin WebAuthn ceremonies are rejected")]
    CrossOriginRejected,
    #[error("clientData challenge mismatch")]
    ChallengeMismatch,
    #[error("invalid attestationObject CBOR: {0}")]
    InvalidAttestationCbor(String),
    #[error("invalid authenticatorData: {0}")]
    InvalidAuthData(String),
    #[error("rpIdHash mismatch against tailnet_fqdn")]
    RpIdHashMismatch,
    #[error("user presence (UP) flag not set")]
    UserNotPresent,
    #[error("user verification (UV) flag not set")]
    UserNotVerified,
    #[error("unsupported or invalid COSE public key (only ES256/-7 and EdDSA/-8 supported): {0}")]
    InvalidCoseKey(String),
    #[error("cryptographic signature verification failed")]
    InvalidSignature,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationChallenge {
    pub challenge_id: String,
    pub public_key: CreationPublicKeyOptions,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreationPublicKeyOptions {
    pub rp: RpEntity,
    pub user: UserEntity,
    pub challenge: String,
    pub pub_key_cred_params: Vec<PubKeyCredParam>,
    pub timeout: u64,
    pub attestation: &'static str,
    pub authenticator_selection: AuthenticatorSelection,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RpEntity {
    pub id: String,
    pub name: &'static str,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserEntity {
    pub id: String,
    pub name: String,
    pub display_name: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PubKeyCredParam {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub alg: i32,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticatorSelection {
    pub resident_key: &'static str,
    pub user_verification: &'static str,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticationChallenge {
    pub challenge_id: String,
    pub public_key: RequestPublicKeyOptions,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestPublicKeyOptions {
    pub challenge: String,
    pub rp_id: String,
    pub timeout: u64,
    pub user_verification: &'static str,
    pub allow_credentials: Vec<AllowCredentialDescriptor>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AllowCredentialDescriptor {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub id: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationFinishPayload {
    pub challenge_id: String,
    pub credential: RegistrationCredentialJson,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationCredentialJson {
    pub id: String,
    pub raw_id: String,
    pub response: RegistrationResponseJson,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationResponseJson {
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    pub attestation_object: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticationFinishPayload {
    pub challenge_id: String,
    pub credential: AuthenticationCredentialJson,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticationCredentialJson {
    pub id: String,
    pub raw_id: String,
    pub response: AuthenticationResponseJson,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticationResponseJson {
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    pub authenticator_data: String,
    pub signature: String,
}

#[derive(Debug, Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(rename = "crossOrigin", default)]
    cross_origin: Option<bool>,
}

#[derive(Debug, Clone)]
struct PendingRegistration {
    pairing_id: String,
    challenge_b64: String,
    bound_node_id: String,
    expires_at_ms: u64,
}

#[derive(Debug, Clone)]
struct PendingAuthentication {
    challenge_b64: String,
    bound_node_id: String,
    /// If Some, this challenge is specifically for `/v1/auth/reassert` of that device.
    reassert_device_id: Option<String>,
    expires_at_ms: u64,
}

/// Verified registration result ready for `UnifiedAuthRegistry::complete_pairing`.
#[derive(Debug, Clone)]
pub struct VerifiedRegistration {
    pub pairing_id: String,
    pub registration: DeviceRegistration,
}

/// Verified authentication result ready for `UnifiedAuthRegistry::complete_login` or `reassert`.
#[derive(Debug, Clone)]
pub struct VerifiedAssertion {
    pub cred_id: Vec<u8>,
    pub sign_count: u32,
    pub reassert_device_id: Option<String>,
}

/// Standards-compliant WebAuthn RP bound to `tailnet_fqdn` supporting ES256 (-7) and EdDSA (-8).
#[derive(Debug)]
pub struct WebAuthnService {
    rp_id: String,
    rp_id_hash: [u8; 32],
    expected_origin: String,
    reg_challenges: RwLock<HashMap<String, PendingRegistration>>,
    auth_challenges: RwLock<HashMap<String, PendingAuthentication>>,
}

impl WebAuthnService {
    pub fn new(tailnet_fqdn: String, expected_origin: String) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(tailnet_fqdn.as_bytes());
        let digest = hasher.finalize();
        let mut rp_id_hash = [0u8; 32];
        rp_id_hash.copy_from_slice(&digest);
        Self {
            rp_id: tailnet_fqdn,
            rp_id_hash,
            expected_origin,
            reg_challenges: RwLock::new(HashMap::new()),
            auth_challenges: RwLock::new(HashMap::new()),
        }
    }

    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    pub fn expected_origin(&self) -> &str {
        &self.expected_origin
    }

    pub fn begin_registration(
        &self,
        pairing_id: String,
        label: String,
        bound_node_id: String,
    ) -> RegistrationChallenge {
        let challenge_id = Uuid::new_v4().to_string();
        let mut challenge_bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut challenge_bytes);
        let challenge_b64 = URL_SAFE_NO_PAD.encode(challenge_bytes);

        let mut user_handle = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut user_handle);

        let now = now_unix_ms();
        {
            let mut map = self.reg_challenges.write().expect("reg_challenges poisoned");
            map.retain(|_, v| now < v.expires_at_ms);
            while map.len() >= MAX_PENDING_CHALLENGES {
                if let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, v)| v.expires_at_ms)
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest_key);
                } else {
                    break;
                }
            }
            map.insert(
                challenge_id.clone(),
                PendingRegistration {
                    pairing_id,
                    challenge_b64: challenge_b64.clone(),
                    bound_node_id,
                    expires_at_ms: now.saturating_add(CHALLENGE_TTL_MS),
                },
            );
        }

        RegistrationChallenge {
            challenge_id,
            public_key: CreationPublicKeyOptions {
                rp: RpEntity {
                    id: self.rp_id.clone(),
                    name: "MLCA",
                },
                user: UserEntity {
                    id: URL_SAFE_NO_PAD.encode(user_handle),
                    name: label.clone(),
                    display_name: label,
                },
                challenge: challenge_b64,
                pub_key_cred_params: vec![
                    PubKeyCredParam {
                        kind: "public-key",
                        alg: -7, // ES256 (ECDSA P-256 + SHA-256)
                    },
                    PubKeyCredParam {
                        kind: "public-key",
                        alg: -8, // EdDSA (Ed25519)
                    },
                ],
                timeout: CHALLENGE_TTL_MS,
                attestation: "none",
                authenticator_selection: AuthenticatorSelection {
                    resident_key: "preferred",
                    user_verification: "required",
                },
            },
        }
    }

    pub fn verify_registration(
        &self,
        payload: &RegistrationFinishPayload,
        peer_stable_node_id: &str,
    ) -> Result<VerifiedRegistration, WebAuthnError> {
        let pending = {
            let mut map = self.reg_challenges.write().expect("reg_challenges poisoned");
            map.remove(&payload.challenge_id)
                .ok_or(WebAuthnError::UnknownChallenge)?
        };
        if now_unix_ms() >= pending.expires_at_ms {
            return Err(WebAuthnError::ChallengeExpired);
        }
        if pending.bound_node_id != peer_stable_node_id {
            return Err(WebAuthnError::NodeMismatch);
        }

        // 1. Verify clientDataJSON
        let client_data_bytes = decode_b64url(&payload.credential.response.client_data_json)
            .ok_or(WebAuthnError::InvalidBase64("clientDataJSON"))?;
        let client_data: ClientData = serde_json::from_slice(&client_data_bytes)
            .map_err(|e| WebAuthnError::InvalidClientData(e.to_string()))?;
        if client_data.kind != "webauthn.create" {
            return Err(WebAuthnError::InvalidClientData(format!(
                "expected type webauthn.create, got {}",
                client_data.kind
            )));
        }
        if client_data.cross_origin == Some(true) {
            return Err(WebAuthnError::CrossOriginRejected);
        }
        if client_data.origin != self.expected_origin {
            return Err(WebAuthnError::OriginMismatch {
                expected: self.expected_origin.clone(),
                actual: client_data.origin,
            });
        }
        if !bool::from(
            client_data
                .challenge
                .as_bytes()
                .ct_eq(pending.challenge_b64.as_bytes()),
        ) {
            return Err(WebAuthnError::ChallengeMismatch);
        }

        // 2. Parse attestationObject CBOR -> authData
        let att_obj_bytes = decode_b64url(&payload.credential.response.attestation_object)
            .ok_or(WebAuthnError::InvalidBase64("attestationObject"))?;
        let att_cbor: CborValue = ciborium::from_reader(att_obj_bytes.as_slice())
            .map_err(|e| WebAuthnError::InvalidAttestationCbor(e.to_string()))?;
        let auth_data = extract_auth_data_from_attestation(&att_cbor)?;

        // 3. Parse authenticatorData + AttestedCredentialData
        if auth_data.len() < 37 + 16 + 2 {
            return Err(WebAuthnError::InvalidAuthData("authData too short".into()));
        }
        if !bool::from(auth_data[0..32].ct_eq(&self.rp_id_hash)) {
            return Err(WebAuthnError::RpIdHashMismatch);
        }
        let flags = auth_data[32];
        verify_user_flags(flags)?;
        if (flags & FLAG_ATTESTED_CRED_DATA) == 0 {
            return Err(WebAuthnError::InvalidAuthData(
                "missing AT (attestedCredentialData) flag".into(),
            ));
        }
        let sign_count = u32::from_be_bytes([
            auth_data[33],
            auth_data[34],
            auth_data[35],
            auth_data[36],
        ]);
        // Skip 16-byte AAGUID at 37..53
        let cred_id_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
        if cred_id_len == 0 || auth_data.len() < 55 + cred_id_len {
            return Err(WebAuthnError::InvalidAuthData(
                "invalid credentialId length".into(),
            ));
        }
        let cred_id = auth_data[55..55 + cred_id_len].to_vec();

        // Cross-check rawId matches attested credentialId
        let raw_id_bytes = decode_b64url(&payload.credential.raw_id)
            .ok_or(WebAuthnError::InvalidBase64("rawId"))?;
        if raw_id_bytes != cred_id {
            return Err(WebAuthnError::InvalidAuthData(
                "credential rawId does not match attested credentialId".into(),
            ));
        }

        // 4. Parse COSE_Key (ES256 or EdDSA)
        let cose_slice = &auth_data[55 + cred_id_len..];
        let cose_cbor: CborValue = ciborium::from_reader(cose_slice)
            .map_err(|e| WebAuthnError::InvalidCoseKey(e.to_string()))?;
        let public_key = parse_cose_public_key(&cose_cbor)?;

        Ok(VerifiedRegistration {
            pairing_id: pending.pairing_id,
            registration: DeviceRegistration {
                cred_id,
                public_key,
                sign_count,
                bound_tailscale_node_id: peer_stable_node_id.to_owned(),
            },
        })
    }

    pub fn begin_authentication(
        &self,
        bound_node_id: String,
        allow_cred_ids: Vec<Vec<u8>>,
        reassert_device_id: Option<String>,
    ) -> AuthenticationChallenge {
        let challenge_id = Uuid::new_v4().to_string();
        let mut challenge_bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut challenge_bytes);
        let challenge_b64 = URL_SAFE_NO_PAD.encode(challenge_bytes);

        let now = now_unix_ms();
        {
            let mut map = self
                .auth_challenges
                .write()
                .expect("auth_challenges poisoned");
            map.retain(|_, v| now < v.expires_at_ms);
            while map.len() >= MAX_PENDING_CHALLENGES {
                if let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, v)| v.expires_at_ms)
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest_key);
                } else {
                    break;
                }
            }
            map.insert(
                challenge_id.clone(),
                PendingAuthentication {
                    challenge_b64: challenge_b64.clone(),
                    bound_node_id,
                    reassert_device_id,
                    expires_at_ms: now.saturating_add(CHALLENGE_TTL_MS),
                },
            );
        }

        AuthenticationChallenge {
            challenge_id,
            public_key: RequestPublicKeyOptions {
                challenge: challenge_b64,
                rp_id: self.rp_id.clone(),
                timeout: CHALLENGE_TTL_MS,
                user_verification: "required",
                allow_credentials: allow_cred_ids
                    .into_iter()
                    .map(|id| AllowCredentialDescriptor {
                        kind: "public-key",
                        id: URL_SAFE_NO_PAD.encode(id),
                    })
                    .collect(),
            },
        }
    }

    pub fn verify_authentication<F>(
        &self,
        payload: &AuthenticationFinishPayload,
        peer_stable_node_id: &str,
        lookup_device: F,
    ) -> Result<(TrustedDevice, VerifiedAssertion), WebAuthnError>
    where
        F: FnOnce(&[u8]) -> Option<TrustedDevice>,
    {
        let pending = {
            let mut map = self
                .auth_challenges
                .write()
                .expect("auth_challenges poisoned");
            map.remove(&payload.challenge_id)
                .ok_or(WebAuthnError::UnknownChallenge)?
        };
        if now_unix_ms() >= pending.expires_at_ms {
            return Err(WebAuthnError::ChallengeExpired);
        }
        if pending.bound_node_id != peer_stable_node_id {
            return Err(WebAuthnError::NodeMismatch);
        }

        let cred_id = decode_b64url(&payload.credential.raw_id)
            .ok_or(WebAuthnError::InvalidBase64("rawId"))?;
        let device = lookup_device(&cred_id).ok_or(WebAuthnError::InvalidSignature)?;
        if device.bound_tailscale_node_id != peer_stable_node_id {
            return Err(WebAuthnError::NodeMismatch);
        }
        if let Some(ref expected_dev_id) = pending.reassert_device_id {
            if expected_dev_id != &device.device_id {
                return Err(WebAuthnError::InvalidSignature);
            }
        }

        let client_data_bytes = decode_b64url(&payload.credential.response.client_data_json)
            .ok_or(WebAuthnError::InvalidBase64("clientDataJSON"))?;
        let client_data: ClientData = serde_json::from_slice(&client_data_bytes)
            .map_err(|e| WebAuthnError::InvalidClientData(e.to_string()))?;
        if client_data.kind != "webauthn.get" {
            return Err(WebAuthnError::InvalidClientData(format!(
                "expected type webauthn.get, got {}",
                client_data.kind
            )));
        }
        if client_data.cross_origin == Some(true) {
            return Err(WebAuthnError::CrossOriginRejected);
        }
        if client_data.origin != self.expected_origin {
            return Err(WebAuthnError::OriginMismatch {
                expected: self.expected_origin.clone(),
                actual: client_data.origin,
            });
        }
        if !bool::from(
            client_data
                .challenge
                .as_bytes()
                .ct_eq(pending.challenge_b64.as_bytes()),
        ) {
            return Err(WebAuthnError::ChallengeMismatch);
        }

        let auth_data = decode_b64url(&payload.credential.response.authenticator_data)
            .ok_or(WebAuthnError::InvalidBase64("authenticatorData"))?;
        if auth_data.len() < 37 {
            return Err(WebAuthnError::InvalidAuthData("authData < 37 bytes".into()));
        }
        if !bool::from(auth_data[0..32].ct_eq(&self.rp_id_hash)) {
            return Err(WebAuthnError::RpIdHashMismatch);
        }
        verify_user_flags(auth_data[32])?;
        let sign_count = u32::from_be_bytes([
            auth_data[33],
            auth_data[34],
            auth_data[35],
            auth_data[36],
        ]);

        let sig_bytes = decode_b64url(&payload.credential.response.signature)
            .ok_or(WebAuthnError::InvalidBase64("signature"))?;

        // Signed message per WebAuthn spec = authenticatorData || SHA256(clientDataJSON)
        let client_data_hash = Sha256::digest(&client_data_bytes);
        let mut signed_msg = Vec::with_capacity(auth_data.len() + 32);
        signed_msg.extend_from_slice(&auth_data);
        signed_msg.extend_from_slice(&client_data_hash);

        verify_signature(&device.public_key, &signed_msg, &sig_bytes)?;

        Ok((
            device,
            VerifiedAssertion {
                cred_id,
                sign_count,
                reassert_device_id: pending.reassert_device_id,
            },
        ))
    }
}

fn verify_user_flags(flags: u8) -> Result<(), WebAuthnError> {
    if (flags & FLAG_USER_PRESENT) == 0 {
        return Err(WebAuthnError::UserNotPresent);
    }
    if (flags & FLAG_USER_VERIFIED) == 0 {
        return Err(WebAuthnError::UserNotVerified);
    }
    Ok(())
}

fn extract_auth_data_from_attestation(cbor: &CborValue) -> Result<Vec<u8>, WebAuthnError> {
    let entries = match cbor {
        CborValue::Map(m) => m,
        _ => {
            return Err(WebAuthnError::InvalidAttestationCbor(
                "attestationObject is not a CBOR map".into(),
            ))
        }
    };
    for (k, v) in entries {
        if matches!(k, CborValue::Text(s) if s == "authData") {
            if let CborValue::Bytes(bytes) = v {
                return Ok(bytes.clone());
            }
        }
    }
    Err(WebAuthnError::InvalidAttestationCbor(
        "missing authData byte string".into(),
    ))
}

fn parse_cose_public_key(cbor: &CborValue) -> Result<WebAuthnPublicKey, WebAuthnError> {
    let entries = match cbor {
        CborValue::Map(m) => m,
        _ => return Err(WebAuthnError::InvalidCoseKey("COSE_Key is not a map".into())),
    };

    let get_int = |label: i128| -> Option<i128> {
        entries.iter().find_map(|(k, v)| match (k, v) {
            (CborValue::Integer(ki), CborValue::Integer(vi)) if i128::from(*ki) == label => {
                Some(i128::from(*vi))
            }
            _ => None,
        })
    };
    let get_bytes = |label: i128| -> Option<&[u8]> {
        entries.iter().find_map(|(k, v)| match (k, v) {
            (CborValue::Integer(ki), CborValue::Bytes(b)) if i128::from(*ki) == label => {
                Some(b.as_slice())
            }
            _ => None,
        })
    };

    let kty = get_int(1).ok_or_else(|| WebAuthnError::InvalidCoseKey("missing kty (1)".into()))?;
    let alg = get_int(3).ok_or_else(|| WebAuthnError::InvalidCoseKey("missing alg (3)".into()))?;
    let crv = get_int(-1).ok_or_else(|| WebAuthnError::InvalidCoseKey("missing crv (-1)".into()))?;

    match (kty, alg, crv) {
        // ES256: kty=2 (EC2), alg=-7 (ES256), crv=1 (P-256)
        (2, -7, 1) => {
            let x_slice = get_bytes(-2)
                .ok_or_else(|| WebAuthnError::InvalidCoseKey("missing EC x (-2)".into()))?;
            let y_slice = get_bytes(-3)
                .ok_or_else(|| WebAuthnError::InvalidCoseKey("missing EC y (-3)".into()))?;
            if x_slice.len() != 32 || y_slice.len() != 32 {
                return Err(WebAuthnError::InvalidCoseKey(
                    "P-256 x/y coordinates must be 32 bytes each".into(),
                ));
            }
            let mut x = [0u8; 32];
            let mut y = [0u8; 32];
            x.copy_from_slice(x_slice);
            y.copy_from_slice(y_slice);

            // Validate point is actually on the P-256 curve.
            let encoded = EncodedPoint::from_affine_coordinates(&x.into(), &y.into(), false);
            P256VerifyingKey::from_encoded_point(&encoded)
                .map_err(|e| WebAuthnError::InvalidCoseKey(format!("invalid P-256 point: {e}")))?;

            Ok(WebAuthnPublicKey::Es256 { x, y })
        }
        // EdDSA: kty=1 (OKP), alg=-8 (EdDSA), crv=6 (Ed25519)
        (1, -8, 6) => {
            let x_slice = get_bytes(-2)
                .ok_or_else(|| WebAuthnError::InvalidCoseKey("missing OKP x (-2)".into()))?;
            if x_slice.len() != 32 {
                return Err(WebAuthnError::InvalidCoseKey(
                    "Ed25519 pubkey must be 32 bytes".into(),
                ));
            }
            let mut pubkey = [0u8; 32];
            pubkey.copy_from_slice(x_slice);
            EdVerifyingKey::from_bytes(&pubkey)
                .map_err(|e| WebAuthnError::InvalidCoseKey(format!("invalid Ed25519 key: {e}")))?;
            Ok(WebAuthnPublicKey::EdDsa { pubkey })
        }
        _ => Err(WebAuthnError::InvalidCoseKey(format!(
            "unsupported (kty={kty}, alg={alg}, crv={crv})"
        ))),
    }
}

fn verify_signature(
    public_key: &WebAuthnPublicKey,
    signed_msg: &[u8],
    sig_bytes: &[u8],
) -> Result<(), WebAuthnError> {
    match public_key {
        WebAuthnPublicKey::Es256 { x, y } => {
            use p256::ecdsa::signature::Verifier;
            let encoded = EncodedPoint::from_affine_coordinates(x.into(), y.into(), false);
            let vk = P256VerifyingKey::from_encoded_point(&encoded)
                .map_err(|_| WebAuthnError::InvalidSignature)?;
            let der_sig =
                DerSignature::from_bytes(sig_bytes).map_err(|_| WebAuthnError::InvalidSignature)?;
            vk.verify(signed_msg, &der_sig)
                .map_err(|_| WebAuthnError::InvalidSignature)
        }
        WebAuthnPublicKey::EdDsa { pubkey } => {
            let vk =
                EdVerifyingKey::from_bytes(pubkey).map_err(|_| WebAuthnError::InvalidSignature)?;
            let sig =
                EdSignature::from_slice(sig_bytes).map_err(|_| WebAuthnError::InvalidSignature)?;
            vk.verify(signed_msg, &sig)
                .map_err(|_| WebAuthnError::InvalidSignature)
        }
    }
}

fn decode_b64url(s: &str) -> Option<Vec<u8>> {
    // Tolerate optional '=' padding from some WebAuthn shims while preferring unpadded base64url.
    let trimmed = s.trim_end_matches('=');
    URL_SAFE_NO_PAD.decode(trimmed.as_bytes()).ok()
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

// === Test-only Software WebAuthn Authenticator (ES256 + EdDSA) ===

#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SoftwareKeyAlgorithm {
    Es256,
    EdDsa,
}

#[cfg(any(test, feature = "test-support"))]
pub struct SoftwareAuthenticator {
    cred_id: Vec<u8>,
    rp_id: String,
    origin: String,
    sign_count: u32,
    key: SoftwareSigningKey,
}

#[cfg(any(test, feature = "test-support"))]
enum SoftwareSigningKey {
    Es256(p256::ecdsa::SigningKey),
    EdDsa(ed25519_dalek::SigningKey),
}

#[cfg(any(test, feature = "test-support"))]
impl SoftwareAuthenticator {
    pub fn generate(
        alg: SoftwareKeyAlgorithm,
        rp_id: impl Into<String>,
        origin: impl Into<String>,
    ) -> Self {
        let mut cred_id = vec![0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut cred_id);
        let key = match alg {
            SoftwareKeyAlgorithm::Es256 => {
                SoftwareSigningKey::Es256(p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng))
            }
            SoftwareKeyAlgorithm::EdDsa => {
                let mut sk_bytes = [0u8; 32];
                rand::rngs::OsRng.fill_bytes(&mut sk_bytes);
                SoftwareSigningKey::EdDsa(ed25519_dalek::SigningKey::from_bytes(&sk_bytes))
            }
        };
        Self {
            cred_id,
            rp_id: rp_id.into(),
            origin: origin.into(),
            sign_count: 0,
            key,
        }
    }

    pub fn cred_id(&self) -> &[u8] {
        &self.cred_id
    }

    pub fn make_registration_json(
        &mut self,
        challenge_id: &str,
        challenge_b64: &str,
    ) -> serde_json::Value {
        self.make_registration_json_with_flags(
            challenge_id,
            challenge_b64,
            FLAG_USER_PRESENT | FLAG_USER_VERIFIED | FLAG_ATTESTED_CRED_DATA,
        )
    }

    pub fn make_registration_json_with_flags(
        &mut self,
        challenge_id: &str,
        challenge_b64: &str,
        flags: u8,
    ) -> serde_json::Value {
        self.sign_count += 1;
        let client_data_json = serde_json::json!({
            "type": "webauthn.create",
            "challenge": challenge_b64,
            "origin": self.origin,
            "crossOrigin": false
        })
        .to_string();

        let rp_id_hash = Sha256::digest(self.rp_id.as_bytes());
        let cose_key_cbor = match &self.key {
            SoftwareSigningKey::Es256(sk) => {
                let point = sk.verifying_key().to_encoded_point(false);
                let x = point.x().unwrap().to_vec();
                let y = point.y().unwrap().to_vec();
                CborValue::Map(vec![
                    (CborValue::Integer(1.into()), CborValue::Integer(2.into())),
                    (CborValue::Integer(3.into()), CborValue::Integer((-7).into())),
                    (CborValue::Integer((-1).into()), CborValue::Integer(1.into())),
                    (CborValue::Integer((-2).into()), CborValue::Bytes(x)),
                    (CborValue::Integer((-3).into()), CborValue::Bytes(y)),
                ])
            }
            SoftwareSigningKey::EdDsa(sk) => {
                let pk = sk.verifying_key().to_bytes().to_vec();
                CborValue::Map(vec![
                    (CborValue::Integer(1.into()), CborValue::Integer(1.into())),
                    (CborValue::Integer(3.into()), CborValue::Integer((-8).into())),
                    (CborValue::Integer((-1).into()), CborValue::Integer(6.into())),
                    (CborValue::Integer((-2).into()), CborValue::Bytes(pk)),
                ])
            }
        };
        let mut cose_bytes = Vec::new();
        ciborium::into_writer(&cose_key_cbor, &mut cose_bytes).unwrap();

        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&rp_id_hash);
        auth_data.push(flags);
        auth_data.extend_from_slice(&self.sign_count.to_be_bytes());
        auth_data.extend_from_slice(&[0u8; 16]); // AAGUID
        auth_data.extend_from_slice(&(self.cred_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(&self.cred_id);
        auth_data.extend_from_slice(&cose_bytes);

        let att_obj = CborValue::Map(vec![
            (
                CborValue::Text("fmt".into()),
                CborValue::Text("none".into()),
            ),
            (
                CborValue::Text("attStmt".into()),
                CborValue::Map(Vec::new()),
            ),
            (
                CborValue::Text("authData".into()),
                CborValue::Bytes(auth_data),
            ),
        ]);
        let mut att_bytes = Vec::new();
        ciborium::into_writer(&att_obj, &mut att_bytes).unwrap();

        let cred_b64 = URL_SAFE_NO_PAD.encode(&self.cred_id);
        serde_json::json!({
            "challengeId": challenge_id,
            "credential": {
                "id": cred_b64,
                "rawId": cred_b64,
                "type": "public-key",
                "response": {
                    "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data_json.as_bytes()),
                    "attestationObject": URL_SAFE_NO_PAD.encode(&att_bytes),
                }
            }
        })
    }

    pub fn make_assertion_json(
        &mut self,
        challenge_id: &str,
        challenge_b64: &str,
    ) -> serde_json::Value {
        self.make_assertion_json_with_flags(
            challenge_id,
            challenge_b64,
            FLAG_USER_PRESENT | FLAG_USER_VERIFIED,
        )
    }

    pub fn make_assertion_json_with_flags(
        &mut self,
        challenge_id: &str,
        challenge_b64: &str,
        flags: u8,
    ) -> serde_json::Value {
        self.sign_count += 1;
        let client_data_json = serde_json::json!({
            "type": "webauthn.get",
            "challenge": challenge_b64,
            "origin": self.origin,
            "crossOrigin": false
        })
        .to_string();

        let rp_id_hash = Sha256::digest(self.rp_id.as_bytes());
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(&rp_id_hash);
        auth_data.push(flags);
        auth_data.extend_from_slice(&self.sign_count.to_be_bytes());

        let client_data_hash = Sha256::digest(client_data_json.as_bytes());
        let mut signed_msg = Vec::with_capacity(auth_data.len() + 32);
        signed_msg.extend_from_slice(&auth_data);
        signed_msg.extend_from_slice(&client_data_hash);

        let sig_bytes: Vec<u8> = match &self.key {
            SoftwareSigningKey::Es256(sk) => {
                use p256::ecdsa::signature::Signer;
                let sig: DerSignature = sk.sign(&signed_msg);
                sig.as_bytes().to_vec()
            }
            SoftwareSigningKey::EdDsa(sk) => {
                use ed25519_dalek::Signer;
                sk.sign(&signed_msg).to_bytes().to_vec()
            }
        };

        let cred_b64 = URL_SAFE_NO_PAD.encode(&self.cred_id);
        serde_json::json!({
            "challengeId": challenge_id,
            "credential": {
                "id": cred_b64,
                "rawId": cred_b64,
                "type": "public-key",
                "response": {
                    "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data_json.as_bytes()),
                    "authenticatorData": URL_SAFE_NO_PAD.encode(&auth_data),
                    "signature": URL_SAFE_NO_PAD.encode(&sig_bytes),
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mlca_protocol::WorkspacePerm;

    fn run_roundtrip(alg: SoftwareKeyAlgorithm) {
        let svc = WebAuthnService::new(
            "host.tailnet.ts.net".into(),
            "https://host.tailnet.ts.net:8443".into(),
        );
        let mut auth = SoftwareAuthenticator::generate(
            alg,
            "host.tailnet.ts.net",
            "https://host.tailnet.ts.net:8443",
        );

        let reg_ch = svc.begin_registration("pair-1".into(), "iPhone".into(), "node-1".into());
        let reg_json = auth.make_registration_json(&reg_ch.challenge_id, &reg_ch.public_key.challenge);
        let reg_payload: RegistrationFinishPayload = serde_json::from_value(reg_json).unwrap();
        let verified_reg = svc.verify_registration(&reg_payload, "node-1").unwrap();

        let device = TrustedDevice {
            device_id: "dev-1".into(),
            label: "iPhone".into(),
            auth_kind: mlca_authz::DeviceAuthKind::WebAuthn,
            keystore_backend: None,
            cred_id: verified_reg.registration.cred_id.clone(),
            public_key: verified_reg.registration.public_key.clone(),
            sign_count: verified_reg.registration.sign_count,
            bound_tailscale_node_id: "node-1".into(),
            allowed_workspaces: vec!["mlca-main".into()],
            perms: vec![WorkspacePerm::View, WorkspacePerm::Write],
            created_at_unix_ms: 1,
        };

        let auth_ch = svc.begin_authentication("node-1".into(), vec![device.cred_id.clone()], None);
        let assert_json = auth.make_assertion_json(&auth_ch.challenge_id, &auth_ch.public_key.challenge);
        let assert_payload: AuthenticationFinishPayload = serde_json::from_value(assert_json).unwrap();
        let (matched, verified_assert) = svc
            .verify_authentication(&assert_payload, "node-1", |cid| {
                if cid == device.cred_id.as_slice() {
                    Some(device.clone())
                } else {
                    None
                }
            })
            .unwrap();
        assert_eq!(matched.device_id, "dev-1");
        assert!(verified_assert.sign_count > device.sign_count);
    }

    #[test]
    fn webauthn_es256_and_eddsa_full_roundtrip() {
        run_roundtrip(SoftwareKeyAlgorithm::Es256);
        run_roundtrip(SoftwareKeyAlgorithm::EdDsa);
    }

    #[test]
    fn rejects_origin_mismatch() {
        let svc = WebAuthnService::new(
            "host.tailnet.ts.net".into(),
            "https://host.tailnet.ts.net:8443".into(),
        );
        let mut evil_auth = SoftwareAuthenticator::generate(
            SoftwareKeyAlgorithm::Es256,
            "host.tailnet.ts.net",
            "https://evil.example.com",
        );
        let reg_ch = svc.begin_registration("pair-1".into(), "Evil".into(), "node-1".into());
        let reg_json =
            evil_auth.make_registration_json(&reg_ch.challenge_id, &reg_ch.public_key.challenge);
        let reg_payload: RegistrationFinishPayload = serde_json::from_value(reg_json).unwrap();
        assert!(matches!(
            svc.verify_registration(&reg_payload, "node-1"),
            Err(WebAuthnError::OriginMismatch { .. })
        ));
    }

    #[test]
    fn rejects_missing_uv_flag_on_registration_login_and_reassert() {
        let svc = WebAuthnService::new(
            "host.tailnet.ts.net".into(),
            "https://host.tailnet.ts.net:8443".into(),
        );
        let mut auth = SoftwareAuthenticator::generate(
            SoftwareKeyAlgorithm::Es256,
            "host.tailnet.ts.net",
            "https://host.tailnet.ts.net:8443",
        );

        // 1. Registration with UP=1, AT=1, UV=0 MUST be rejected with UserNotVerified.
        let reg_ch_bad = svc.begin_registration("pair-1".into(), "iPhone".into(), "node-1".into());
        let reg_json_no_uv = auth.make_registration_json_with_flags(
            &reg_ch_bad.challenge_id,
            &reg_ch_bad.public_key.challenge,
            FLAG_USER_PRESENT | FLAG_ATTESTED_CRED_DATA,
        );
        let reg_payload_no_uv: RegistrationFinishPayload =
            serde_json::from_value(reg_json_no_uv).unwrap();
        assert_eq!(
            svc.verify_registration(&reg_payload_no_uv, "node-1").unwrap_err(),
            WebAuthnError::UserNotVerified
        );

        // Complete valid registration (UP=1, UV=1, AT=1) to test login and reassert.
        let reg_ch = svc.begin_registration("pair-1".into(), "iPhone".into(), "node-1".into());
        let reg_json = auth.make_registration_json(&reg_ch.challenge_id, &reg_ch.public_key.challenge);
        let reg_payload: RegistrationFinishPayload = serde_json::from_value(reg_json).unwrap();
        let verified_reg = svc.verify_registration(&reg_payload, "node-1").unwrap();

        let device = TrustedDevice {
            device_id: "dev-1".into(),
            label: "iPhone".into(),
            auth_kind: mlca_authz::DeviceAuthKind::WebAuthn,
            keystore_backend: None,
            cred_id: verified_reg.registration.cred_id.clone(),
            public_key: verified_reg.registration.public_key.clone(),
            sign_count: verified_reg.registration.sign_count,
            bound_tailscale_node_id: "node-1".into(),
            allowed_workspaces: vec!["mlca-main".into()],
            perms: vec![WorkspacePerm::View, WorkspacePerm::Write],
            created_at_unix_ms: 1,
        };

        // 2. Login assertion with UP=1, UV=0 MUST be rejected with UserNotVerified.
        let login_ch = svc.begin_authentication("node-1".into(), vec![device.cred_id.clone()], None);
        let login_no_uv = auth.make_assertion_json_with_flags(
            &login_ch.challenge_id,
            &login_ch.public_key.challenge,
            FLAG_USER_PRESENT,
        );
        let login_payload: AuthenticationFinishPayload = serde_json::from_value(login_no_uv).unwrap();
        assert_eq!(
            svc.verify_authentication(&login_payload, "node-1", |cid| {
                (cid == device.cred_id.as_slice()).then(|| device.clone())
            })
            .unwrap_err(),
            WebAuthnError::UserNotVerified
        );

        // 3. Reassert assertion with UP=1, UV=0 MUST be rejected with UserNotVerified.
        let reassert_ch = svc.begin_authentication(
            "node-1".into(),
            vec![device.cred_id.clone()],
            Some(device.device_id.clone()),
        );
        let reassert_no_uv = auth.make_assertion_json_with_flags(
            &reassert_ch.challenge_id,
            &reassert_ch.public_key.challenge,
            FLAG_USER_PRESENT,
        );
        let reassert_payload: AuthenticationFinishPayload =
            serde_json::from_value(reassert_no_uv).unwrap();
        assert_eq!(
            svc.verify_authentication(&reassert_payload, "node-1", |cid| {
                (cid == device.cred_id.as_slice()).then(|| device.clone())
            })
            .unwrap_err(),
            WebAuthnError::UserNotVerified
        );

        // 4. Missing UP flag (even with UV=1) MUST still be rejected with UserNotPresent.
        let no_up_ch = svc.begin_authentication("node-1".into(), vec![device.cred_id.clone()], None);
        let no_up_json = auth.make_assertion_json_with_flags(
            &no_up_ch.challenge_id,
            &no_up_ch.public_key.challenge,
            FLAG_USER_VERIFIED,
        );
        let no_up_payload: AuthenticationFinishPayload = serde_json::from_value(no_up_json).unwrap();
        assert_eq!(
            svc.verify_authentication(&no_up_payload, "node-1", |cid| {
                (cid == device.cred_id.as_slice()).then(|| device.clone())
            })
            .unwrap_err(),
            WebAuthnError::UserNotPresent
        );
    }

    #[test]
    fn rejects_cross_origin_registration_and_authentication() {
        let svc = WebAuthnService::new(
            "host.tailnet.ts.net".into(),
            "https://host.tailnet.ts.net:8443".into(),
        );
        let mut auth = SoftwareAuthenticator::generate(
            SoftwareKeyAlgorithm::EdDsa,
            "host.tailnet.ts.net",
            "https://host.tailnet.ts.net:8443",
        );

        // Tamper clientDataJSON to set crossOrigin=true on registration
        let reg_ch = svc.begin_registration("pair-1".into(), "iPhone".into(), "node-1".into());
        let mut reg_json =
            auth.make_registration_json(&reg_ch.challenge_id, &reg_ch.public_key.challenge);
        let cross_cd = serde_json::json!({
            "type": "webauthn.create",
            "challenge": reg_ch.public_key.challenge,
            "origin": "https://host.tailnet.ts.net:8443",
            "crossOrigin": true
        })
        .to_string();
        reg_json["credential"]["response"]["clientDataJSON"] =
            serde_json::Value::String(URL_SAFE_NO_PAD.encode(cross_cd.as_bytes()));
        let reg_payload: RegistrationFinishPayload = serde_json::from_value(reg_json).unwrap();
        assert_eq!(
            svc.verify_registration(&reg_payload, "node-1").unwrap_err(),
            WebAuthnError::CrossOriginRejected
        );

        // Register cleanly first, then verify crossOrigin=true is rejected on authentication
        let reg_ch2 = svc.begin_registration("pair-2".into(), "iPhone".into(), "node-1".into());
        let reg_json2 =
            auth.make_registration_json(&reg_ch2.challenge_id, &reg_ch2.public_key.challenge);
        let reg_payload2: RegistrationFinishPayload = serde_json::from_value(reg_json2).unwrap();
        let verified_reg = svc.verify_registration(&reg_payload2, "node-1").unwrap();
        let device = TrustedDevice {
            device_id: "dev-1".into(),
            label: "iPhone".into(),
            auth_kind: mlca_authz::DeviceAuthKind::WebAuthn,
            keystore_backend: None,
            cred_id: verified_reg.registration.cred_id.clone(),
            public_key: verified_reg.registration.public_key.clone(),
            sign_count: verified_reg.registration.sign_count,
            bound_tailscale_node_id: "node-1".into(),
            allowed_workspaces: vec!["mlca-main".into()],
            perms: vec![WorkspacePerm::View],
            created_at_unix_ms: 1,
        };

        let auth_ch = svc.begin_authentication("node-1".into(), vec![device.cred_id.clone()], None);
        let mut assert_json =
            auth.make_assertion_json(&auth_ch.challenge_id, &auth_ch.public_key.challenge);
        let cross_auth_cd = serde_json::json!({
            "type": "webauthn.get",
            "challenge": auth_ch.public_key.challenge,
            "origin": "https://host.tailnet.ts.net:8443",
            "crossOrigin": true
        })
        .to_string();
        assert_json["credential"]["response"]["clientDataJSON"] =
            serde_json::Value::String(URL_SAFE_NO_PAD.encode(cross_auth_cd.as_bytes()));
        let assert_payload: AuthenticationFinishPayload =
            serde_json::from_value(assert_json).unwrap();
        assert_eq!(
            svc.verify_authentication(&assert_payload, "node-1", |cid| {
                (cid == device.cred_id.as_slice()).then(|| device.clone())
            })
            .unwrap_err(),
            WebAuthnError::CrossOriginRejected
        );
    }
}
