use serde::Deserialize;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const LOCALAPI_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(any(test, feature = "test-support"))]
use std::collections::HashMap;
#[cfg(any(test, feature = "test-support"))]
use std::sync::RwLock;

/// Identity returned by local `tailscaled` LocalAPI `WhoIs(peer_addr)` (`docs/02 §2.1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WhoIsIdentity {
    pub stable_node_id: String,
    pub user_id: String,
    pub login_name: String,
}

/// Host Tailscale status used to resolve default allowed user and Exit Node warnings (`docs/02 §6`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailscaleStatus {
    pub self_user_id: String,
    pub self_login_name: String,
    pub exit_node_active: bool,
    pub exit_node_id: Option<String>,
}

#[derive(Debug, Error)]
pub enum TailscaleError {
    #[error("tailscaled LocalAPI unreachable: {0}")]
    Unreachable(String),
    #[error("tailscaled WhoIs failed for peer {peer}: {reason}")]
    WhoIsFailed { peer: SocketAddr, reason: String },
    #[error("invalid tailscaled LocalAPI response: {0}")]
    InvalidResponse(String),
    #[error("no Tailscale private interface IP found (100.64.0.0/10 or fd7a:115c:a1e0::/48)")]
    NoTailscaleInterface,
    #[error("failed to enumerate host network interfaces: {0}")]
    InterfaceEnum(String),
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Abstraction over local `tailscaled` LocalAPI (`WhoIs` & `Status`).
pub trait TailscaleClient: Send + Sync {
    fn whois(&self, peer_addr: SocketAddr) -> BoxFuture<'_, Result<WhoIsIdentity, TailscaleError>>;
    fn status(&self) -> BoxFuture<'_, Result<TailscaleStatus, TailscaleError>>;
}

/// Returns true iff `ip` belongs to Tailscale's CGNAT IPv4 range (`100.64.0.0/10`)
/// or Tailscale's ULA IPv6 prefix (`fd7a:115c:a1e0::/48`) (`docs/02 §2.1`).
pub fn is_tailscale_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            octets[0] == 100 && (octets[1] & 0xC0) == 64
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            segs[0] == 0xfd7a && segs[1] == 0x115c && segs[2] == 0xa1e0
        }
    }
}

/// Enumerate host Tailscale private interface addresses ONLY.
/// Never returns `0.0.0.0`, `::`, loopback, or physical LAN interfaces (`docs/02 §2.1`).
pub fn enumerate_tailscale_bind_addrs(port: u16) -> Result<Vec<SocketAddr>, TailscaleError> {
    let ifaces = if_addrs::get_if_addrs()
        .map_err(|e| TailscaleError::InterfaceEnum(e.to_string()))?;
    let mut addrs: Vec<SocketAddr> = Vec::new();
    for iface in ifaces {
        let ip = iface.ip();
        if is_tailscale_ip(ip) {
            let addr = SocketAddr::new(ip, port);
            if !addrs.contains(&addr) {
                addrs.push(addr);
            }
        }
    }
    if addrs.is_empty() {
        return Err(TailscaleError::NoTailscaleInterface);
    }
    Ok(addrs)
}

/// Production `tailscaled` LocalAPI client:
/// - Unix/Linux/macOS: `/var/run/tailscale/tailscaled.sock`
/// - Windows: `\\.\pipe\ProtectedPrefix\Administrators\Tailscale\tailscaled`
#[derive(Debug, Clone)]
pub struct LocalTailscaledClient {
    endpoint: String,
}

impl Default for LocalTailscaledClient {
    fn default() -> Self {
        #[cfg(unix)]
        let endpoint = "/var/run/tailscale/tailscaled.sock".to_owned();
        #[cfg(windows)]
        let endpoint =
            r"\\.\pipe\ProtectedPrefix\Administrators\Tailscale\tailscaled".to_owned();
        Self { endpoint }
    }
}

impl LocalTailscaledClient {
    pub fn with_endpoint(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
        }
    }

    async fn localapi_get(&self, path: &str) -> Result<Vec<u8>, TailscaleError> {
        tokio::time::timeout(LOCALAPI_TIMEOUT, async {
            #[cfg(unix)]
            {
                let connect_target = if self.endpoint == "/var/run/tailscale/tailscaled.sock"
                    && !std::path::Path::new(&self.endpoint).exists()
                    && std::path::Path::new("/run/tailscale/tailscaled.sock").exists()
                {
                    "/run/tailscale/tailscaled.sock"
                } else {
                    self.endpoint.as_str()
                };
                let stream = tokio::net::UnixStream::connect(connect_target)
                    .await
                    .map_err(|e| TailscaleError::Unreachable(format!("{connect_target}: {e}")))?;
                http_get_over_stream(stream, path).await
            }
            #[cfg(windows)]
            {
                let stream = tokio::net::windows::named_pipe::ClientOptions::new()
                    .open(&self.endpoint)
                    .map_err(|e| TailscaleError::Unreachable(format!("{}: {e}", self.endpoint)))?;
                http_get_over_stream(stream, path).await
            }
        })
        .await
        .map_err(|_| TailscaleError::Unreachable("tailscaled LocalAPI request timed out".into()))?
    }
}

async fn http_get_over_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    path: &str,
) -> Result<Vec<u8>, TailscaleError> {
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: local-tailscaled.sock\r\nConnection: close\r\nAccept: application/json\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| TailscaleError::Unreachable(e.to_string()))?;
    stream
        .flush()
        .await
        .map_err(|e| TailscaleError::Unreachable(e.to_string()))?;

    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .await
        .map_err(|e| TailscaleError::InvalidResponse(e.to_string()))?;

    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| TailscaleError::InvalidResponse("missing HTTP header terminator".into()))?;
    let header_text = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| TailscaleError::InvalidResponse("non-UTF8 HTTP headers".into()))?;
    let mut lines = header_text.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| TailscaleError::InvalidResponse("empty HTTP response".into()))?;
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| {
            TailscaleError::InvalidResponse(format!("malformed status line: {status_line}"))
        })?;

    let is_chunked = lines.any(|l| {
        let lower = l.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });

    let body_slice = &raw[header_end + 4..];
    let body = if is_chunked {
        decode_chunked_body(body_slice)?
    } else {
        body_slice.to_vec()
    };

    if status_code != 200 {
        let msg = String::from_utf8_lossy(&body).into_owned();
        return Err(TailscaleError::InvalidResponse(format!(
            "HTTP {status_code}: {msg}"
        )));
    }
    Ok(body)
}

fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>, TailscaleError> {
    let mut out = Vec::new();
    loop {
        let crlf = input
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| TailscaleError::InvalidResponse("truncated chunk header".into()))?;
        let size_str = std::str::from_utf8(&input[..crlf])
            .map_err(|_| TailscaleError::InvalidResponse("invalid chunk size UTF-8".into()))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(size_str, 16)
            .map_err(|_| TailscaleError::InvalidResponse(format!("bad chunk size: {size_str}")))?;
        input = &input[crlf + 2..];
        if chunk_len == 0 {
            break;
        }
        if input.len() < chunk_len + 2 {
            return Err(TailscaleError::InvalidResponse("truncated chunk data".into()));
        }
        out.extend_from_slice(&input[..chunk_len]);
        input = &input[chunk_len + 2..];
    }
    Ok(out)
}

#[derive(Debug, Deserialize)]
struct WhoIsApiResponse {
    #[serde(rename = "Node")]
    node: WhoIsApiNode,
    #[serde(rename = "UserProfile")]
    user_profile: WhoIsApiUserProfile,
}

#[derive(Debug, Deserialize)]
struct WhoIsApiNode {
    #[serde(rename = "StableID")]
    stable_id: String,
}

#[derive(Debug, Deserialize)]
struct WhoIsApiUserProfile {
    #[serde(rename = "ID")]
    id: serde_json::Value,
    #[serde(rename = "LoginName")]
    login_name: String,
}

#[derive(Debug, Deserialize)]
struct StatusApiResponse {
    #[serde(rename = "Self")]
    self_node: Option<StatusSelfNode>,
    #[serde(rename = "User")]
    users: Option<std::collections::HashMap<String, WhoIsApiUserProfile>>,
    #[serde(rename = "ExitNodeStatus")]
    exit_node_status: Option<StatusExitNode>,
}

#[derive(Debug, Deserialize)]
struct StatusSelfNode {
    #[serde(rename = "UserID")]
    user_id: serde_json::Value,
}

#[derive(Debug, Deserialize)]
struct StatusExitNode {
    #[serde(rename = "ID", default)]
    id: String,
    #[serde(rename = "Online", default)]
    _online: bool,
}

/// Formats `/localapi/v0/whois?addr=...` with RFC-3986 percent-encoding so IPv6 Tailscale
/// addresses (`[fd7a:115c:a1e0::1]:port`) are accepted cleanly by Go's HTTP parser.
pub(crate) fn format_whois_path(peer_addr: SocketAddr) -> String {
    let raw = peer_addr.to_string();
    let mut encoded = String::with_capacity(raw.len() + 16);
    for b in raw.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(b as char);
            }
            other => {
                encoded.push_str(&format!("%{other:02X}"));
            }
        }
    }
    format!("/localapi/v0/whois?addr={encoded}")
}

impl TailscaleClient for LocalTailscaledClient {
    fn whois(&self, peer_addr: SocketAddr) -> BoxFuture<'_, Result<WhoIsIdentity, TailscaleError>> {
        Box::pin(async move {
            let path = format_whois_path(peer_addr);
            let body = self.localapi_get(&path).await.map_err(|e| {
                TailscaleError::WhoIsFailed {
                    peer: peer_addr,
                    reason: e.to_string(),
                }
            })?;
            let parsed: WhoIsApiResponse = serde_json::from_slice(&body)
                .map_err(|e| TailscaleError::InvalidResponse(e.to_string()))?;
            if parsed.node.stable_id.trim().is_empty() {
                return Err(TailscaleError::InvalidResponse(
                    "missing Node.StableID in WhoIs response".into(),
                ));
            }
            Ok(WhoIsIdentity {
                stable_node_id: parsed.node.stable_id,
                user_id: json_id_to_string(&parsed.user_profile.id),
                login_name: parsed.user_profile.login_name,
            })
        })
    }

    fn status(&self) -> BoxFuture<'_, Result<TailscaleStatus, TailscaleError>> {
        Box::pin(async move {
            let body = self.localapi_get("/localapi/v0/status").await?;
            let parsed: StatusApiResponse = serde_json::from_slice(&body)
                .map_err(|e| TailscaleError::InvalidResponse(e.to_string()))?;

            let self_user_id = parsed
                .self_node
                .as_ref()
                .map(|n| json_id_to_string(&n.user_id))
                .unwrap_or_default();

            let self_login_name = parsed
                .users
                .as_ref()
                .and_then(|u| u.get(&self_user_id))
                .map(|p| p.login_name.clone())
                .unwrap_or_default();

            let (exit_node_active, exit_node_id) = match parsed.exit_node_status {
                Some(en) if !en.id.is_empty() => (true, Some(en.id)),
                _ => (false, None),
            };

            Ok(TailscaleStatus {
                self_user_id,
                self_login_name,
                exit_node_active,
                exit_node_id,
            })
        })
    }
}

fn json_id_to_string(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

/// Test-only controllable `TailscaleClient` for automated integration testing without real tailnet.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug)]
pub struct MockTailscaleClient {
    status: RwLock<TailscaleStatus>,
    default_identity: RwLock<Option<WhoIsIdentity>>,
    by_peer: RwLock<HashMap<SocketAddr, WhoIsIdentity>>,
    by_ip: RwLock<HashMap<IpAddr, WhoIsIdentity>>,
}

#[cfg(any(test, feature = "test-support"))]
impl MockTailscaleClient {
    pub fn new(self_user_id: impl Into<String>, self_login_name: impl Into<String>) -> Self {
        let uid = self_user_id.into();
        let login = self_login_name.into();
        Self {
            status: RwLock::new(TailscaleStatus {
                self_user_id: uid,
                self_login_name: login,
                exit_node_active: false,
                exit_node_id: None,
            }),
            default_identity: RwLock::new(None),
            by_peer: RwLock::new(HashMap::new()),
            by_ip: RwLock::new(HashMap::new()),
        }
    }

    pub fn set_default_identity(&self, identity: WhoIsIdentity) {
        *self.default_identity.write().unwrap() = Some(identity);
    }

    pub fn set_peer_identity(&self, peer: SocketAddr, identity: WhoIsIdentity) {
        self.by_peer.write().unwrap().insert(peer, identity);
    }

    pub fn set_ip_identity(&self, ip: IpAddr, identity: WhoIsIdentity) {
        self.by_ip.write().unwrap().insert(ip, identity);
    }

    pub fn set_exit_node_active(&self, active: bool, id: Option<String>) {
        let mut s = self.status.write().unwrap();
        s.exit_node_active = active;
        s.exit_node_id = id;
    }
}

#[cfg(any(test, feature = "test-support"))]
impl TailscaleClient for MockTailscaleClient {
    fn whois(&self, peer_addr: SocketAddr) -> BoxFuture<'_, Result<WhoIsIdentity, TailscaleError>> {
        let res = self
            .by_peer
            .read()
            .unwrap()
            .get(&peer_addr)
            .cloned()
            .or_else(|| self.by_ip.read().unwrap().get(&peer_addr.ip()).cloned())
            .or_else(|| self.default_identity.read().unwrap().clone())
            .ok_or_else(|| TailscaleError::WhoIsFailed {
                peer: peer_addr,
                reason: "unknown peer in MockTailscaleClient".into(),
            });
        Box::pin(async move { res })
    }

    fn status(&self) -> BoxFuture<'_, Result<TailscaleStatus, TailscaleError>> {
        let st = self.status.read().unwrap().clone();
        Box::pin(async move { Ok(st) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn tailscale_ip_range_checks() {
        assert!(is_tailscale_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(is_tailscale_ip(IpAddr::V4(Ipv4Addr::new(100, 127, 255, 254))));
        assert!(!is_tailscale_ip(IpAddr::V4(Ipv4Addr::new(100, 63, 255, 255))));
        assert!(!is_tailscale_ip(IpAddr::V4(Ipv4Addr::new(100, 128, 0, 1))));
        assert!(!is_tailscale_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))));
        assert!(!is_tailscale_ip(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))));
        assert!(!is_tailscale_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));

        assert!(is_tailscale_ip(IpAddr::V6(
            "fd7a:115c:a1e0::1".parse::<Ipv6Addr>().unwrap()
        )));
        assert!(!is_tailscale_ip(IpAddr::V6(
            "fd7a:115c:a1e1::1".parse::<Ipv6Addr>().unwrap()
        )));
        assert!(!is_tailscale_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!is_tailscale_ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
    }

    #[test]
    fn whois_path_percent_encodes_ipv6_and_ipv4() {
        let v4: SocketAddr = "100.64.1.2:12345".parse().unwrap();
        assert_eq!(
            format_whois_path(v4),
            "/localapi/v0/whois?addr=100.64.1.2%3A12345"
        );
        let v6: SocketAddr = "[fd7a:115c:a1e0::1]:54321".parse().unwrap();
        assert_eq!(
            format_whois_path(v6),
            "/localapi/v0/whois?addr=%5Bfd7a%3A115c%3Aa1e0%3A%3A1%5D%3A54321"
        );
    }
}
