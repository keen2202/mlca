//! Independent Native HTTPS Auth Client (`/v1/native/auth/*`, `docs/02 §3.4`).
//!
//! Strictly enforces native protocol separation:
//! - Never sends browser `Origin` or `Cookie` headers; never stores cookies.
//! - Always sends `X-MLCA-Native-Client: mlca-native/1` over verified trusted TLS.
//! - Returns memory-only `Zeroizing<String>` bearer tokens that are never persisted to disk.

use mlca_protocol::{
    build_native_login_transcript, build_native_pair_transcript, build_native_renew_transcript,
    NativeAuthSessionResponse, NativeAuthStatusResponse, NativeKeyAlgorithm,
    NativeLoginBeginRequest, NativeLoginBeginResponse, NativeLoginFinishRequest,
    NativePairBeginRequest, NativePairBeginResponse, NativePairFinishRequest,
    NativeRenewBeginResponse, NativeRenewFinishRequest, NativeRenewFinishResponse,
    NativeWsTicketResponse, NATIVE_CLIENT_HEADER_NAME, NATIVE_CLIENT_HEADER_VALUE,
};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::hosts::HostProfile;
use crate::keystore::{KeystoreError, NativeKeystore};
use crate::tls::{NativeTlsConfig, NativeTlsError};

const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_AUTH_HTTP_RESPONSE_BYTES: usize = 512 * 1024;

#[derive(Debug, Error)]
pub enum NativeAuthClientError {
    #[error("TLS transport error: {0}")]
    Tls(#[from] NativeTlsError),
    #[error("keystore error: {0}")]
    Keystore(#[from] KeystoreError),
    #[error("HTTP I/O error: {0}")]
    Io(String),
    #[error("malformed HTTP response from daemon: {0}")]
    MalformedHttp(String),
    #[error("daemon returned HTTP {status}: {message}")]
    HttpStatus { status: u16, message: String },
    #[error("JSON encode/decode error: {0}")]
    Json(String),
    #[error("protocol verification failed: {0}")]
    Protocol(String),
}

/// Stateless HTTPS client for `/v1/native/auth/*` against a single Tailnet host.
#[derive(Debug, Clone)]
pub struct NativeAuthClient {
    fqdn: String,
    port: u16,
    connect_override: Option<SocketAddr>,
    tls: NativeTlsConfig,
}

impl NativeAuthClient {
    pub fn new(
        fqdn: String,
        port: u16,
        connect_override: Option<SocketAddr>,
        tls: NativeTlsConfig,
    ) -> Self {
        Self {
            fqdn,
            port,
            connect_override,
            tls,
        }
    }

    pub fn from_profile(profile: &HostProfile, tls: NativeTlsConfig) -> Self {
        Self::new(
            profile.fqdn.clone(),
            profile.port,
            profile.connect_override,
            tls,
        )
    }

    pub fn authority(&self) -> String {
        format!("{}:{}", self.fqdn, self.port)
    }

    /// Queries `GET /v1/native/auth/status` (optional Bearer token).
    pub async fn status(
        &self,
        bearer_token: Option<&str>,
    ) -> Result<NativeAuthStatusResponse, NativeAuthClientError> {
        self.request_json::<(), NativeAuthStatusResponse>(
            "GET",
            "/v1/native/auth/status",
            bearer_token,
            None,
        )
        .await
    }

    /// Executes full native keystore pairing (`/v1/native/auth/pair/{begin,finish}`):
    /// 1. Validates pairing code and receives challenge + server authority + Layer 0 node ID.
    /// 2. Generates an isolated per-host keypair inside `keystore`.
    /// 3. Signs canonical `mlca-native-v1\npair\n...` transcript.
    /// 4. Submits public key + PoP signature; deletes key cleanly if pairing fails.
    pub async fn pair(
        &self,
        alias: &str,
        pairing_code: &str,
        alg: NativeKeyAlgorithm,
        keystore: &dyn NativeKeystore,
    ) -> Result<(HostProfile, Zeroizing<String>, NativeAuthSessionResponse), NativeAuthClientError>
    {
        let begin: NativePairBeginResponse = self
            .request_json(
                "POST",
                "/v1/native/auth/pair/begin",
                None,
                Some(&NativePairBeginRequest {
                    pairing_code: pairing_code.to_owned(),
                }),
            )
            .await?;

        if begin.server_authority != self.authority() {
            return Err(NativeAuthClientError::Protocol(format!(
                "daemon authority '{}' does not match expected '{}'",
                begin.server_authority,
                self.authority()
            )));
        }

        let key_alias = format!(
            "mlca-{}-{}",
            sanitize_key_fragment(alias),
            &uuid::Uuid::new_v4().to_string()[..8]
        );
        let pub_info = keystore.generate_key(&key_alias, alg)?;

        let transcript = match build_native_pair_transcript(
            &begin.server_authority,
            &begin.bound_node_id,
            &begin.challenge_id,
            &begin.challenge,
            &pub_info.public_key,
        ) {
            Ok(tx) => tx,
            Err(e) => {
                let _ = keystore.delete_key(&key_alias);
                return Err(NativeAuthClientError::Protocol(e.to_string()));
            }
        };

        let signed = match keystore.sign_transcript(&key_alias, &transcript) {
            Ok(s) => s,
            Err(e) => {
                let _ = keystore.delete_key(&key_alias);
                return Err(NativeAuthClientError::Keystore(e));
            }
        };

        let finish_req = NativePairFinishRequest {
            challenge_id: begin.challenge_id,
            public_key: pub_info.public_key,
            keystore_backend: keystore.backend_name().to_owned(),
            signature: signed.signature_b64,
        };
        let finish_res: Result<NativeAuthSessionResponse, NativeAuthClientError> = self
            .request_json("POST", "/v1/native/auth/pair/finish", None, Some(&finish_req))
            .await;

        let resp = match finish_res {
            Ok(r) => r,
            Err(err) => {
                let _ = keystore.delete_key(&key_alias);
                return Err(err);
            }
        };

        let token = Zeroizing::new(resp.access_token.clone());
        let profile = HostProfile {
            alias: alias.to_owned(),
            fqdn: self.fqdn.clone(),
            port: self.port,
            device_id: resp.device_id.clone(),
            label: resp.label.clone(),
            key_alias,
            algorithm: alg,
            keystore_backend: keystore.backend_name().to_owned(),
            paired_at_unix_ms: now_unix_ms(),
            connect_override: self.connect_override,
        };
        Ok((profile, token, resp))
    }

    /// Authenticates an already-paired `HostProfile` via keystore PoP (`/v1/native/auth/login/{begin,finish}`).
    pub async fn login(
        &self,
        profile: &HostProfile,
        keystore: &dyn NativeKeystore,
    ) -> Result<(Zeroizing<String>, NativeAuthSessionResponse), NativeAuthClientError> {
        let begin: NativeLoginBeginResponse = self
            .request_json(
                "POST",
                "/v1/native/auth/login/begin",
                None,
                Some(&NativeLoginBeginRequest {
                    device_id: profile.device_id.clone(),
                }),
            )
            .await?;

        if begin.server_authority != self.authority() {
            return Err(NativeAuthClientError::Protocol(format!(
                "daemon authority '{}' does not match expected '{}'",
                begin.server_authority,
                self.authority()
            )));
        }

        // Advance keystore counter ahead of transcript generation so the signed counter matches what keystore returns.
        let current_pub = keystore.public_key(&profile.key_alias)?;
        let expected_counter = current_pub.sign_count.saturating_add(1);
        if expected_counter < begin.min_sign_count {
            return Err(NativeAuthClientError::Protocol(format!(
                "local keystore counter ({expected_counter}) is behind server min_sign_count ({}); re-pair device",
                begin.min_sign_count
            )));
        }

        let transcript = build_native_login_transcript(
            &begin.server_authority,
            &begin.bound_node_id,
            &profile.device_id,
            &begin.challenge_id,
            &begin.challenge,
            expected_counter,
        );
        let signed = keystore.sign_transcript(&profile.key_alias, &transcript)?;
        if signed.sign_count != expected_counter {
            return Err(NativeAuthClientError::Protocol(
                "concurrent keystore counter change during login signing".into(),
            ));
        }

        let resp: NativeAuthSessionResponse = self
            .request_json(
                "POST",
                "/v1/native/auth/login/finish",
                None,
                Some(&NativeLoginFinishRequest {
                    challenge_id: begin.challenge_id,
                    device_id: profile.device_id.clone(),
                    sign_count: signed.sign_count,
                    signature: signed.signature_b64,
                }),
            )
            .await?;

        let token = Zeroizing::new(resp.access_token.clone());
        Ok((token, resp))
    }

    /// Renews an active `NativeBearer` session in place via keystore PoP (`/v1/native/auth/renew/{begin,finish}`),
    /// extending all active native WebSockets bound to that session without dropping connections.
    pub async fn renew(
        &self,
        profile: &HostProfile,
        bearer_token: &str,
        keystore: &dyn NativeKeystore,
    ) -> Result<NativeRenewFinishResponse, NativeAuthClientError> {
        let begin: NativeRenewBeginResponse = self
            .request_json::<(), NativeRenewBeginResponse>(
                "POST",
                "/v1/native/auth/renew/begin",
                Some(bearer_token),
                None,
            )
            .await?;

        if begin.server_authority != self.authority() {
            return Err(NativeAuthClientError::Protocol(
                "daemon authority mismatch during renewal".into(),
            ));
        }

        let current_pub = keystore.public_key(&profile.key_alias)?;
        let expected_counter = current_pub.sign_count.saturating_add(1);
        let transcript = build_native_renew_transcript(
            &begin.server_authority,
            &begin.bound_node_id,
            &profile.device_id,
            &begin.challenge_id,
            &begin.challenge,
            expected_counter,
        );
        let signed = keystore.sign_transcript(&profile.key_alias, &transcript)?;

        self.request_json(
            "POST",
            "/v1/native/auth/renew/finish",
            Some(bearer_token),
            Some(&NativeRenewFinishRequest {
                challenge_id: begin.challenge_id,
                sign_count: signed.sign_count,
                signature: signed.signature_b64,
            }),
        )
        .await
    }

    /// Logs out the current `NativeBearer` session (disconnects active native WebSockets with `4403`).
    pub async fn logout(&self, bearer_token: &str) -> Result<(), NativeAuthClientError> {
        let _: serde_json::Value = self
            .request_json::<(), serde_json::Value>(
                "POST",
                "/v1/native/auth/logout",
                Some(bearer_token),
                None,
            )
            .await?;
        Ok(())
    }

    /// Mints a 15-second single-use `ws_ticket` bound to the active `NativeBearer` session.
    pub async fn issue_ws_ticket(
        &self,
        bearer_token: &str,
    ) -> Result<NativeWsTicketResponse, NativeAuthClientError> {
        self.request_json::<(), NativeWsTicketResponse>(
            "POST",
            "/v1/native/auth/ws-ticket",
            Some(bearer_token),
            None,
        )
        .await
    }

    async fn request_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        bearer_token: Option<&str>,
        body: Option<&Req>,
    ) -> Result<Resp, NativeAuthClientError> {
        let body_bytes = match body {
            Some(b) => serde_json::to_vec(b)
                .map_err(|e| NativeAuthClientError::Json(e.to_string()))?,
            None => Vec::new(),
        };

        let mut tls = self
            .tls
            .connect_tls(&self.fqdn, self.port, self.connect_override)
            .await?;

        let mut raw_req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}:{}\r\n{NATIVE_CLIENT_HEADER_NAME}: {NATIVE_CLIENT_HEADER_VALUE}\r\nAccept: application/json\r\nConnection: close\r\n",
            self.fqdn, self.port
        );
        if let Some(tok) = bearer_token {
            raw_req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        if !body_bytes.is_empty() {
            raw_req.push_str("Content-Type: application/json\r\n");
            raw_req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
        } else if method == "POST" {
            raw_req.push_str("Content-Length: 0\r\n");
        }
        raw_req.push_str("\r\n");

        tokio::time::timeout(HTTP_IO_TIMEOUT, async {
            tls.write_all(raw_req.as_bytes()).await?;
            if !body_bytes.is_empty() {
                tls.write_all(&body_bytes).await?;
            }
            tls.flush().await
        })
        .await
        .map_err(|_| NativeAuthClientError::Io("HTTP request write timed out".into()))?
        .map_err(|e| NativeAuthClientError::Io(e.to_string()))?;

        let mut raw_resp = Vec::new();
        tokio::time::timeout(HTTP_IO_TIMEOUT, async {
            let mut chunk = [0u8; 8192];
            loop {
                let n = tls.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                if raw_resp.len().saturating_add(n) > MAX_AUTH_HTTP_RESPONSE_BYTES {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "HTTP response exceeded maximum allowed size",
                    ));
                }
                raw_resp.extend_from_slice(&chunk[..n]);
            }
            Ok::<(), std::io::Error>(())
        })
        .await
        .map_err(|_| NativeAuthClientError::Io("HTTP response read timed out".into()))?
        .map_err(|e| NativeAuthClientError::Io(e.to_string()))?;

        let (status, is_chunked, has_set_cookie, body_slice) = parse_http1_response(&raw_resp)?;
        if has_set_cookie {
            return Err(NativeAuthClientError::Protocol(
                "server unexpectedly emitted Set-Cookie on /v1/native/* surface".into(),
            ));
        }
        let decoded_body = if is_chunked {
            decode_chunked_body(body_slice)?
        } else {
            body_slice.to_vec()
        };

        if !(200..300).contains(&status) {
            let msg = serde_json::from_slice::<serde_json::Value>(&decoded_body)
                .ok()
                .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(ToOwned::to_owned))
                .unwrap_or_else(|| String::from_utf8_lossy(&decoded_body).trim().to_owned());
            return Err(NativeAuthClientError::HttpStatus {
                status,
                message: msg,
            });
        }

        serde_json::from_slice(&decoded_body)
            .map_err(|e| NativeAuthClientError::Json(e.to_string()))
    }
}

fn parse_http1_response(raw: &[u8]) -> Result<(u16, bool, bool, &[u8]), NativeAuthClientError> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| NativeAuthClientError::MalformedHttp("missing CRLF header delimiter".into()))?;
    let head_str = std::str::from_utf8(&raw[..sep])
        .map_err(|_| NativeAuthClientError::MalformedHttp("non-UTF8 HTTP headers".into()))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| NativeAuthClientError::MalformedHttp("missing HTTP status line".into()))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| NativeAuthClientError::MalformedHttp(format!("bad status line '{status_line}'")))?;

    let mut is_chunked = false;
    let mut has_set_cookie = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if key.eq_ignore_ascii_case("set-cookie") {
                has_set_cookie = true;
            }
        }
    }
    Ok((status, is_chunked, has_set_cookie, &raw[sep + 4..]))
}

fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>, NativeAuthClientError> {
    let mut out = Vec::new();
    loop {
        let crlf = input
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| NativeAuthClientError::MalformedHttp("truncated chunk header".into()))?;
        let size_line = std::str::from_utf8(&input[..crlf])
            .map_err(|_| NativeAuthClientError::MalformedHttp("non-UTF8 chunk size".into()))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| NativeAuthClientError::MalformedHttp(format!("bad chunk size '{size_hex}'")))?;
        input = &input[crlf + 2..];
        if size == 0 {
            break;
        }
        if input.len() < size + 2 {
            return Err(NativeAuthClientError::MalformedHttp("truncated chunk payload".into()));
        }
        out.extend_from_slice(&input[..size]);
        if &input[size..size + 2] != b"\r\n" {
            return Err(NativeAuthClientError::MalformedHttp("missing chunk CRLF trailer".into()));
        }
        input = &input[size + 2..];
    }
    Ok(out)
}

fn sanitize_key_fragment(alias: &str) -> String {
    let cleaned: String = alias
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(40)
        .collect();
    if cleaned.is_empty() {
        "host".into()
    } else {
        cleaned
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

    #[test]
    fn parses_content_length_and_chunked_http1_responses() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n7\r\n{\"ok\":t\r\n5\r\nrue}\n\r\n0\r\n\r\n";
        let (status, chunked, set_cookie, body) = parse_http1_response(raw).unwrap();
        assert_eq!(status, 200);
        assert!(chunked);
        assert!(!set_cookie);
        let decoded = decode_chunked_body(body).unwrap();
        assert_eq!(decoded, b"{\"ok\":true}\n");
    }
}
