#![deny(warnings)]
#![forbid(unsafe_code)]

//! Stage 3 Gate-1 Built-In Module: Status-Only Notification (`docs/05 §4`).
//!
//! Security & Data-Minimization Guarantees:
//! 1. **Crate-level & Type-level Isolation**: This crate has ZERO dependency on `mlca-pty` or
//!    `mlca-authz`. Its public notification entry points accept ONLY
//!    `(session_id: u32, tool_family: ToolFamily, new_status: AbstractStatus)`, making it
//!    physically impossible to access or leak workspace paths, directory names, terminal output,
//!    approval prompt summaries, host private IPs, Tailnet FQDNs, or OS usernames.
//! 2. **Cold Zero-Overhead Default**: When `extensions.status_only_notification = false`, the
//!    daemon does not instantiate this module, allocates zero channels/TLS connectors, and spawns
//!    zero background tasks (`docs/05 §3.1`).
//! 3. **Strict HTTPS Transport**: Outbound webhook/Ntfy POST requests require `https://` verified
//!    against a `rustls::RootCertStore` with bounded 5-second connect/request timeouts.

use mlca_protocol::{AttentionHint, SessionState, ToolFamily};
use rustls::pki_types::ServerName;
use rustls::RootCertStore;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;
use tracing::warn;

const NOTIFY_QUEUE_CAPACITY: usize = 128;
const HTTPS_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Closed abstract session status enum (`docs/05 §4.1`).
/// Contains zero free-form string variants so terminal text or paths can never be smuggled in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AbstractStatus {
    Starting,
    Active,
    Quiet,
    MaybeAttention,
    Exited,
}

impl AbstractStatus {
    /// Derives the abstract notification status strictly from closed protocol enums.
    pub const fn from_session_enums(state: SessionState, hint: AttentionHint) -> Self {
        match state {
            SessionState::Starting => Self::Starting,
            SessionState::Active => Self::Active,
            SessionState::Quiet => match hint {
                AttentionHint::MaybeWaitingInput => Self::MaybeAttention,
                AttentionHint::None => Self::Quiet,
            },
            SessionState::Exited => Self::Exited,
        }
    }

    pub const fn zh_label(self) -> &'static str {
        match self {
            Self::Starting => "启动中",
            Self::Active => "运行输出中",
            Self::Quiet => "静默空闲",
            Self::MaybeAttention => "可能待查看",
            Self::Exited => "已退出",
        }
    }

    /// Actionable terminal transitions pushed to external gateways (`MaybeAttention` and `Exited`)
    /// so keystroke-by-keystroke `Active <-> Quiet` oscillation never floods push endpoints.
    pub const fn should_dispatch_push(self) -> bool {
        matches!(self, Self::MaybeAttention | Self::Exited)
    }
}

/// Compliant JSON notification payload matching `docs/05 §4.3` verbatim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusNotificationPayload {
    pub title: String,
    pub body: String,
    pub timestamp: u64,
}

/// Pure deterministic payload builder taking strictly closed primitive/enum types (`docs/05 §4.1`).
pub fn build_status_payload(
    session_id: u32,
    tool_family: ToolFamily,
    new_status: AbstractStatus,
    timestamp_secs: u64,
) -> StatusNotificationPayload {
    StatusNotificationPayload {
        title: "MLCA 状态提醒".to_owned(),
        body: format!(
            "托管会话 #{session_id} ({}) 状态变更为：{}",
            tool_family.as_str(),
            new_status.zh_label()
        ),
        timestamp: timestamp_secs,
    }
}

#[derive(Debug, Error)]
pub enum NotifyError {
    #[error("invalid HTTPS notification URL: {0}")]
    InvalidUrl(String),
    #[error("TLS configuration error: {0}")]
    TlsConfig(String),
    #[error("notification HTTPS delivery failed: {0}")]
    Delivery(String),
}

#[derive(Debug, Clone)]
struct ParsedHttpsTarget {
    connect_host: String,
    port: u16,
    host_header: String,
    sni_host: String,
    path_and_query: String,
}

impl ParsedHttpsTarget {
    fn parse(raw_url: &str) -> Result<Self, NotifyError> {
        let trimmed = raw_url.trim();
        if trimmed.is_empty()
            || trimmed != raw_url
            || raw_url.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(NotifyError::InvalidUrl(
                "URL must not contain whitespace or control characters".into(),
            ));
        }
        let Some(rest) = raw_url.strip_prefix("https://") else {
            return Err(NotifyError::InvalidUrl(
                "only strict 'https://' endpoints are allowed".into(),
            ));
        };
        let (authority, path_and_query) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].to_owned()),
            None => (rest, "/".to_owned()),
        };
        if authority.is_empty() || authority.contains('@') {
            return Err(NotifyError::InvalidUrl(
                "missing host or forbidden embedded credentials".into(),
            ));
        }

        let (connect_host, sni_host, port) = if let Some(after_bracket) = authority.strip_prefix('[')
        {
            let Some(end_bracket) = after_bracket.find(']') else {
                return Err(NotifyError::InvalidUrl("unclosed IPv6 bracket".into()));
            };
            let ipv6 = &after_bracket[..end_bracket];
            let tail = &after_bracket[end_bracket + 1..];
            let port = if tail.is_empty() {
                443
            } else if let Some(p_str) = tail.strip_prefix(':') {
                p_str
                    .parse::<u16>()
                    .ok()
                    .filter(|&p| p > 0)
                    .ok_or_else(|| NotifyError::InvalidUrl("invalid port".into()))?
            } else {
                return Err(NotifyError::InvalidUrl("invalid authority suffix".into()));
            };
            (ipv6.to_owned(), ipv6.to_owned(), port)
        } else if let Some((h, p_str)) = authority.rsplit_once(':') {
            if h.is_empty() {
                return Err(NotifyError::InvalidUrl("empty host".into()));
            }
            let port = p_str
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .ok_or_else(|| NotifyError::InvalidUrl("invalid port".into()))?;
            (h.to_owned(), h.to_owned(), port)
        } else {
            (authority.to_owned(), authority.to_owned(), 443)
        };

        // Verify SNI / IP ServerName validity upfront.
        ServerName::try_from(sni_host.clone())
            .map_err(|_| NotifyError::InvalidUrl(format!("invalid TLS host '{sni_host}'")))?;

        Ok(Self {
            connect_host,
            port,
            host_header: authority.to_owned(),
            sni_host,
            path_and_query,
        })
    }
}

/// HTTPS client delivering strictly minimal `StatusNotificationPayload` JSON over TLS.
#[derive(Clone)]
pub struct StatusOnlyHttpsClient {
    target: ParsedHttpsTarget,
    connector: TlsConnector,
}

impl StatusOnlyHttpsClient {
    pub fn new(webhook_url: &str, root_store: Arc<RootCertStore>) -> Result<Self, NotifyError> {
        let target = ParsedHttpsTarget::parse(webhook_url)?;
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let client_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| NotifyError::TlsConfig(e.to_string()))?
            .with_root_certificates((*root_store).clone())
            .with_no_client_auth();
        Ok(Self {
            target,
            connector: TlsConnector::from(Arc::new(client_cfg)),
        })
    }

    pub async fn post_status(
        &self,
        session_id: u32,
        tool_family: ToolFamily,
        new_status: AbstractStatus,
    ) -> Result<StatusNotificationPayload, NotifyError> {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let payload = build_status_payload(session_id, tool_family, new_status, now_secs);
        let body_json = serde_json::to_string(&payload)
            .map_err(|e| NotifyError::Delivery(format!("json serialize failed: {e}")))?;

        let sni = ServerName::try_from(self.target.sni_host.clone())
            .map_err(|_| NotifyError::InvalidUrl("invalid TLS ServerName".into()))?;

        let addr_pair = (self.target.connect_host.as_str(), self.target.port);
        let tcp = tokio::time::timeout(HTTPS_IO_TIMEOUT, TcpStream::connect(addr_pair))
            .await
            .map_err(|_| NotifyError::Delivery("HTTPS TCP connect timed out".into()))?
            .map_err(|e| NotifyError::Delivery(format!("HTTPS TCP connect error: {e}")))?;

        let mut tls = tokio::time::timeout(HTTPS_IO_TIMEOUT, self.connector.connect(sni, tcp))
            .await
            .map_err(|_| NotifyError::Delivery("HTTPS TLS handshake timed out".into()))?
            .map_err(|e| NotifyError::Delivery(format!("HTTPS TLS handshake error: {e}")))?;

        let req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\nUser-Agent: mlca-notify-status-only/0.1\r\n\r\n{}",
            self.target.path_and_query,
            self.target.host_header,
            body_json.len(),
            body_json
        );

        tokio::time::timeout(HTTPS_IO_TIMEOUT, async {
            tls.write_all(req.as_bytes()).await?;
            tls.flush().await
        })
        .await
        .map_err(|_| NotifyError::Delivery("HTTPS write timed out".into()))?
        .map_err(|e| NotifyError::Delivery(format!("HTTPS write error: {e}")))?;

        let mut resp_head = vec![0u8; 512];
        let n = tokio::time::timeout(HTTPS_IO_TIMEOUT, tls.read(&mut resp_head))
            .await
            .map_err(|_| NotifyError::Delivery("HTTPS response timed out".into()))?
            .map_err(|e| NotifyError::Delivery(format!("HTTPS response read error: {e}")))?;

        let status_line = String::from_utf8_lossy(&resp_head[..n]);
        let first_line = status_line.lines().next().unwrap_or("");
        let code = first_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        if !(200..300).contains(&code) {
            return Err(NotifyError::Delivery(format!(
                "webhook returned non-2xx HTTP status ({first_line})"
            )));
        }

        Ok(payload)
    }
}

#[derive(Debug, Clone, Copy)]
struct QueuedTransition {
    session_id: u32,
    tool_family: ToolFamily,
    new_status: AbstractStatus,
}

/// Non-blocking status-only notification dispatcher spawned ONLY when
/// `extensions.status_only_notification = true`.
pub struct StatusNotifierHandle {
    tx: mpsc::Sender<QueuedTransition>,
    worker: tokio::task::JoinHandle<()>,
}

impl StatusNotifierHandle {
    pub fn spawn(webhook_url: &str, root_store: Arc<RootCertStore>) -> Result<Self, NotifyError> {
        let client = StatusOnlyHttpsClient::new(webhook_url, root_store)?;
        let (tx, mut rx) = mpsc::channel::<QueuedTransition>(NOTIFY_QUEUE_CAPACITY);

        let worker = tokio::spawn(async move {
            let mut last_seen: HashMap<u32, AbstractStatus> = HashMap::new();
            while let Some(ev) = rx.recv().await {
                let prev = last_seen.insert(ev.session_id, ev.new_status);
                if ev.new_status == AbstractStatus::Exited {
                    last_seen.remove(&ev.session_id);
                }
                if prev == Some(ev.new_status) || !ev.new_status.should_dispatch_push() {
                    continue;
                }
                if let Err(err) = client
                    .post_status(ev.session_id, ev.tool_family, ev.new_status)
                    .await
                {
                    warn!(
                        session_id = ev.session_id,
                        error = %err,
                        "status-only notification delivery failed"
                    );
                }
            }
        });

        Ok(Self { tx, worker })
    }

    /// Enqueues a status transition without ever blocking PTY readers or WebSocket loops.
    /// Type signature physically prevents passing workspace paths or terminal text (`docs/05 §4.1`).
    pub fn notify_transition(
        &self,
        session_id: u32,
        tool_family: ToolFamily,
        new_status: AbstractStatus,
    ) {
        let _ = self.tx.try_send(QueuedTransition {
            session_id,
            tool_family,
            new_status,
        });
    }

    pub fn abort(&self) {
        self.worker.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, KeyPair, KeyUsagePurpose,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    #[test]
    fn matches_docs_05_section_4_3_payload_verbatim() {
        let p = build_status_payload(
            2,
            ToolFamily::Codex,
            AbstractStatus::MaybeAttention,
            1_796_659_200,
        );
        let json = serde_json::to_value(&p).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "title": "MLCA 状态提醒",
                "body": "托管会话 #2 (codex) 状态变更为：可能待查看",
                "timestamp": 1796659200u64
            })
        );
    }

    #[test]
    fn enforces_all_four_data_minimization_red_lines_and_https_only() {
        // Red lines (`docs/05 §4.2`): across every possible (ToolFamily, AbstractStatus) combination,
        // serialized JSON can NEVER contain filesystem paths (`/` or `\`), terminal prompts, or host FQDNs/IPs.
        let families = [
            ToolFamily::Codex,
            ToolFamily::ClaudeCode,
            ToolFamily::Antigravity,
            ToolFamily::Dsh,
            ToolFamily::Custom,
        ];
        let statuses = [
            AbstractStatus::Starting,
            AbstractStatus::Active,
            AbstractStatus::Quiet,
            AbstractStatus::MaybeAttention,
            AbstractStatus::Exited,
        ];

        for fam in families {
            for st in statuses {
                let p = build_status_payload(42, fam, st, 1_700_000_000);
                let serialized = serde_json::to_string(&p).unwrap();
                assert!(!serialized.contains('/'), "leaked slash in {serialized}");
                assert!(!serialized.contains('\\'), "leaked backslash in {serialized}");
                assert!(!serialized.contains(".ts.net"));
                assert!(!serialized.contains("100."));
                assert!(!serialized.contains("workspace"));
            }
        }

        // Plaintext HTTP or credential-bearing URLs MUST be rejected.
        let empty_roots = Arc::new(RootCertStore::empty());
        assert!(StatusOnlyHttpsClient::new("http://127.0.0.1:9000/hook", empty_roots.clone()).is_err());
        assert!(
            StatusOnlyHttpsClient::new("https://user:secret@notify.example.com/hook", empty_roots)
                .is_err()
        );
    }

    #[tokio::test]
    async fn delivers_deduplicated_status_over_real_tls_https() {
        let mut ca_params = CertificateParams::default();
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, "Notify Test Root CA");
        ca_params.distinguished_name = ca_dn;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let mut leaf_params = CertificateParams::new(vec!["localhost".into()]).unwrap();
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca_cert.der().to_vec()))
            .unwrap();
        let root_store = Arc::new(roots);

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(leaf_cert.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let (got_tx, mut got_rx) = mpsc::unbounded_channel::<StatusNotificationPayload>();
        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acc = acceptor.clone();
                let tx = got_tx.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acc.accept(tcp).await {
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 1024];
                        loop {
                            let Ok(n) = tls.read(&mut chunk).await else {
                                break;
                            };
                            if n == 0 {
                                break;
                            }
                            buf.extend_from_slice(&chunk[..n]);
                            if let Some(sep) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                let head = String::from_utf8_lossy(&buf[..sep]);
                                let cl = head
                                    .lines()
                                    .find_map(|l| {
                                        let (k, v) = l.split_once(':')?;
                                        if k.trim().eq_ignore_ascii_case("content-length") {
                                            v.trim().parse::<usize>().ok()
                                        } else {
                                            None
                                        }
                                    })
                                    .unwrap_or(0);
                                if buf.len() >= sep + 4 + cl {
                                    let body = &buf[sep + 4..sep + 4 + cl];
                                    if let Ok(parsed) =
                                        serde_json::from_slice::<StatusNotificationPayload>(body)
                                    {
                                        let _ = tx.send(parsed);
                                    }
                                    let _ = tls
                                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                                        .await;
                                    let _ = tls.shutdown().await;
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        let handle = StatusNotifierHandle::spawn(
            &format!("https://localhost:{port}/ntfy/mlca"),
            root_store,
        )
        .unwrap();

        // Non-actionable Active/Quiet oscillation -> 0 pushes; duplicate MaybeAttention -> 1 push; Exited -> 1 push.
        handle.notify_transition(7, ToolFamily::Antigravity, AbstractStatus::Active);
        handle.notify_transition(7, ToolFamily::Antigravity, AbstractStatus::Quiet);
        handle.notify_transition(7, ToolFamily::Antigravity, AbstractStatus::MaybeAttention);
        handle.notify_transition(7, ToolFamily::Antigravity, AbstractStatus::MaybeAttention);
        handle.notify_transition(7, ToolFamily::Antigravity, AbstractStatus::Exited);

        let p1 = tokio::time::timeout(Duration::from_secs(3), got_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(p1.title, "MLCA 状态提醒");
        assert_eq!(
            p1.body,
            "托管会话 #7 (antigravity) 状态变更为：可能待查看"
        );

        let p2 = tokio::time::timeout(Duration::from_secs(3), got_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(p2.body, "托管会话 #7 (antigravity) 状态变更为：已退出");

        // Confirm no third duplicate notification arrives.
        assert!(
            tokio::time::timeout(Duration::from_millis(150), got_rx.recv())
                .await
                .is_err()
        );

        handle.abort();
        srv_task.abort();
    }
}
