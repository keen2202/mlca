#![deny(warnings)]
#![forbid(unsafe_code)]

//! Stage 3 Gate-2A Built-In Module: Separate-Origin Official DSH Web Bridge (`docs/04 §4.1`, `docs/05 §2`).
//!
//! Security & Isolation Guarantees:
//! 1. **Separate Web Origin Enforcement (`docs/04 §4.1.3`)**: Refuses to run on the same port as
//!    the MLCA login/control surface (`listen_port != mlca_listen_port`), giving DSH Web a distinct
//!    browser Origin (`https://<tailnet_fqdn>:<dsh_port>`).
//! 2. **RFC 6265 Cookie Scrubbing**: Because browsers share host-only cookies across ports on the
//!    same hostname, this bridge strips any `__Host-mlca_*` / `mlca_*` cookie pairs from incoming
//!    `Cookie` headers before forwarding upstream, and blocks upstream `Set-Cookie` headers from
//!    setting `__Host-mlca_*` / `mlca_*` cookies — while preserving all DSH cookies intact.
//! 3. **Upstream Auth & Content Integrity (`docs/04 §4.1.2`)**: Never injects upstream credentials,
//!    never strips upstream `401`/`403` challenges, never modifies HTML/JS/CSS, restricts upstream
//!    strictly to host loopback (`127.0.0.1` / `::1`), and enforces Layer 0 Tailnet + `WhoIs`.

use axum_body_compat::FullBytesBody;
use http::header::{COOKIE, SET_COOKIE, UPGRADE};
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use mlca_authn_web::{enumerate_tailscale_bind_addrs, TailscaleClient, WhoIsIdentity};
use mlca_protocol::SESSION_COOKIE_NAME;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tracing::{info, warn};

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const HTTP1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);

mod axum_body_compat {
    use hyper::body::{Bytes, Frame};
    use std::convert::Infallible;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    /// Minimal zero-dependency `hyper::body::Body` wrapper over `Vec<u8>`.
    pub struct FullBytesBody(Option<Bytes>);

    impl FullBytesBody {
        pub fn from_vec(v: Vec<u8>) -> Self {
            if v.is_empty() {
                Self(None)
            } else {
                Self(Some(Bytes::from(v)))
            }
        }
    }

    impl hyper::body::Body for FullBytesBody {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            Poll::Ready(self.0.take().map(|b| Ok(Frame::data(b))))
        }

        fn is_end_stream(&self) -> bool {
            self.0.is_none()
        }
    }
}

#[derive(Debug, Error)]
pub enum DshBridgeError {
    #[error("DSH Web listen_port ({0}) must differ from MLCA control listen_port to enforce Separate Web Origin")]
    SameOriginForbidden(u16),
    #[error("DSH Web listen_port must be > 0")]
    InvalidListenPort,
    #[error("DSH Web upstream '{0}' must be a strict loopback address (127.0.0.1 or ::1)")]
    NonLoopbackUpstream(SocketAddr),
    #[error("failed to bind DSH Web Tailnet listener: {0}")]
    Bind(String),
}

/// Configuration & shared Layer 0 state for the isolated DSH Web HTTPS forwarder.
pub struct DshWebBridge {
    dsh_listen_port: u16,
    upstream_addr: SocketAddr,
    allowed_tailscale_users: Vec<String>,
    tailscale: Arc<dyn TailscaleClient>,
}

/// Active running tasks for the separate-origin DSH Web bridge (aborted cleanly on Drop).
pub struct DshWebBridgeHandle {
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for DshWebBridgeHandle {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl DshWebBridge {
    pub fn new(
        mlca_listen_port: u16,
        dsh_listen_port: u16,
        upstream_addr: SocketAddr,
        allowed_tailscale_users: Vec<String>,
        tailscale: Arc<dyn TailscaleClient>,
    ) -> Result<Arc<Self>, DshBridgeError> {
        if dsh_listen_port == 0 {
            return Err(DshBridgeError::InvalidListenPort);
        }
        if dsh_listen_port == mlca_listen_port {
            return Err(DshBridgeError::SameOriginForbidden(dsh_listen_port));
        }
        if !upstream_addr.ip().is_loopback() || upstream_addr.port() == 0 {
            return Err(DshBridgeError::NonLoopbackUpstream(upstream_addr));
        }
        if upstream_addr.port() == dsh_listen_port {
            return Err(DshBridgeError::SameOriginForbidden(dsh_listen_port));
        }

        Ok(Arc::new(Self {
            dsh_listen_port,
            upstream_addr,
            allowed_tailscale_users,
            tailscale,
        }))
    }

    /// Binds strictly to host Tailscale private interfaces (`100.64.0.0/10` / `fd7a:115c:a1e0::/48`)
    /// on the separate DSH Web port (`docs/02 §2.1`, `docs/04 §4.1.3`).
    pub async fn spawn_on_tailnet(
        self: &Arc<Self>,
        acceptor: TlsAcceptor,
    ) -> Result<DshWebBridgeHandle, DshBridgeError> {
        let addrs = enumerate_tailscale_bind_addrs(self.dsh_listen_port)
            .map_err(|e| DshBridgeError::Bind(e.to_string()))?;
        let mut tasks = Vec::with_capacity(addrs.len());
        for addr in addrs {
            let listener = TcpListener::bind(addr)
                .await
                .map_err(|e| DshBridgeError::Bind(format!("{addr}: {e}")))?;
            info!(
                listen_addr = %addr,
                upstream = %self.upstream_addr,
                "DSH official Web bridge listening on separate Tailnet HTTPS Origin"
            );
            tasks.push(self.spawn_on_listener_task(listener, acceptor.clone()));
        }
        Ok(DshWebBridgeHandle { tasks })
    }

    /// Runs the TLS + Layer 0 `WhoIs` + Cookie-isolated forwarder on an explicit `TcpListener`.
    pub fn spawn_on_listener(
        self: &Arc<Self>,
        listener: TcpListener,
        acceptor: TlsAcceptor,
    ) -> DshWebBridgeHandle {
        let task = self.spawn_on_listener_task(listener, acceptor);
        DshWebBridgeHandle { tasks: vec![task] }
    }

    fn spawn_on_listener_task(
        self: &Arc<Self>,
        listener: TcpListener,
        acceptor: TlsAcceptor,
    ) -> tokio::task::JoinHandle<()> {
        let bridge = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                let Ok((tcp, peer_addr)) = listener.accept().await else {
                    continue;
                };
                let acc = acceptor.clone();
                let br = Arc::clone(&bridge);
                tokio::spawn(async move {
                    let Ok(Ok(tls)) =
                        tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acc.accept(tcp)).await
                    else {
                        return;
                    };
                    let io = TokioIo::new(tls);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let br = Arc::clone(&br);
                        async move { br.handle_http_request(peer_addr, req).await }
                    });
                    let mut builder = AutoConnBuilder::new(TokioExecutor::new());
                    builder
                        .http1()
                        .timer(TokioTimer::new())
                        .header_read_timeout(HTTP1_HEADER_READ_TIMEOUT);
                    let _ = builder.serve_connection_with_upgrades(io, svc).await;
                });
            }
        })
    }

    async fn check_layer0_whois(&self, peer_addr: SocketAddr) -> Result<WhoIsIdentity, StatusCode> {
        let identity = self
            .tailscale
            .whois(peer_addr)
            .await
            .map_err(|_| StatusCode::FORBIDDEN)?;

        if !self.allowed_tailscale_users.is_empty() {
            let ok = self.allowed_tailscale_users.iter().any(|u| {
                u == &identity.user_id || u.eq_ignore_ascii_case(&identity.login_name)
            });
            if !ok {
                return Err(StatusCode::FORBIDDEN);
            }
            return Ok(identity);
        }

        let st = self
            .tailscale
            .status()
            .await
            .map_err(|_| StatusCode::FORBIDDEN)?;
        let same_user = (!st.self_user_id.is_empty() && st.self_user_id == identity.user_id)
            || (!st.self_login_name.is_empty()
                && st.self_login_name.eq_ignore_ascii_case(&identity.login_name));
        if same_user {
            Ok(identity)
        } else {
            Err(StatusCode::FORBIDDEN)
        }
    }

    async fn handle_http_request(
        &self,
        peer_addr: SocketAddr,
        mut req: Request<Incoming>,
    ) -> Result<Response<FullBytesBody>, std::convert::Infallible> {
        // 1. Mandatory Layer 0 Tailscale `WhoIs` gate BEFORE touching local DSH upstream!
        if let Err(code) = self.check_layer0_whois(peer_addr).await {
            return Ok(plain_status_response(
                code,
                b"Forbidden by MLCA Layer 0 Tailscale WhoIs\n",
            ));
        }

        // 2. Scrub any MLCA cookies (`__Host-mlca_sid`, `mlca_*`) while preserving DSH cookies!
        scrub_mlca_cookies_from_request(req.headers_mut());

        let is_upgrade = req.headers().contains_key(UPGRADE);
        let client_upgrade = if is_upgrade {
            Some(hyper::upgrade::on(&mut req))
        } else {
            None
        };

        // Collect bounded request body (<= 16 MiB) for safe forwarding.
        let (parts, incoming_body) = req.into_parts();
        let req_bytes = match collect_incoming_bounded(incoming_body, 16 * 1024 * 1024).await {
            Ok(b) => b,
            Err(code) => return Ok(plain_status_response(code, b"Request body error\n")),
        };

        // 3. Connect strictly to local loopback DSH Web upstream (`127.0.0.1` / `::1`).
        let upstream_tcp = match tokio::time::timeout(
            UPSTREAM_CONNECT_TIMEOUT,
            TcpStream::connect(self.upstream_addr),
        )
        .await
        {
            Ok(Ok(s)) => s,
            _ => {
                return Ok(plain_status_response(
                    StatusCode::BAD_GATEWAY,
                    b"DSH official Web loopback upstream unavailable\n",
                ))
            }
        };

        let (mut sender, conn) =
            match hyper::client::conn::http1::handshake(TokioIo::new(upstream_tcp)).await {
                Ok(pair) => pair,
                Err(_) => {
                    return Ok(plain_status_response(
                        StatusCode::BAD_GATEWAY,
                        b"DSH upstream HTTP handshake failed\n",
                    ))
                }
            };
        tokio::spawn(async move {
            if let Err(err) = conn.with_upgrades().await {
                let msg = err.to_string();
                if !msg.contains("connection closed") {
                    warn!(error = %msg, "DSH upstream connection closed with error");
                }
            }
        });

        let path_and_query = parts
            .uri
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/");
        let mut upstream_req_builder = Request::builder()
            .method(parts.method)
            .uri(path_and_query)
            .version(http::Version::HTTP_11);

        if let Some(hdrs) = upstream_req_builder.headers_mut() {
            for (name, val) in &parts.headers {
                hdrs.append(name.clone(), val.clone());
            }
        }
        let upstream_req = match upstream_req_builder.body(FullBytesBody::from_vec(req_bytes)) {
            Ok(r) => r,
            Err(_) => {
                return Ok(plain_status_response(
                    StatusCode::BAD_REQUEST,
                    b"Invalid request\n",
                ))
            }
        };

        let mut upstream_resp = match sender.send_request(upstream_req).await {
            Ok(r) => r,
            Err(_) => {
                return Ok(plain_status_response(
                    StatusCode::BAD_GATEWAY,
                    b"DSH upstream request failed\n",
                ))
            }
        };

        // 4. Prevent upstream from shadowing/clobbering MLCA `__Host-mlca_*` cookies!
        scrub_mlca_set_cookies_from_response(upstream_resp.headers_mut());

        // 5. Transparent WebSocket (`101 Switching Protocols`) bidirectional tunnel when DSH upgrades!
        if upstream_resp.status() == StatusCode::SWITCHING_PROTOCOLS {
            if let Some(client_on_upgrade) = client_upgrade {
                let upstream_on_upgrade = hyper::upgrade::on(&mut upstream_resp);
                tokio::spawn(async move {
                    if let (Ok(c_io), Ok(u_io)) =
                        tokio::join!(client_on_upgrade, upstream_on_upgrade)
                    {
                        let mut c = TokioIo::new(c_io);
                        let mut u = TokioIo::new(u_io);
                        let _ = tokio::io::copy_bidirectional(&mut c, &mut u).await;
                    }
                });
                let (resp_parts, _) = upstream_resp.into_parts();
                return Ok(Response::from_parts(
                    resp_parts,
                    FullBytesBody::from_vec(Vec::new()),
                ));
            }
        }

        // 6. Forward upstream status, headers, and body byte-for-byte without tampering (`docs/04 §4.1.2`).
        let (resp_parts, resp_body) = upstream_resp.into_parts();
        let resp_bytes = match collect_incoming_bounded(resp_body, 32 * 1024 * 1024).await {
            Ok(b) => b,
            Err(code) => return Ok(plain_status_response(code, b"Upstream body too large\n")),
        };
        Ok(Response::from_parts(
            resp_parts,
            FullBytesBody::from_vec(resp_bytes),
        ))
    }
}

async fn collect_incoming_bounded(mut body: Incoming, max_bytes: usize) -> Result<Vec<u8>, StatusCode> {
    use hyper::body::Body;
    use std::future::poll_fn;
    use std::pin::Pin;

    let mut out = Vec::new();
    while let Some(frame_res) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        let frame = frame_res.map_err(|_| StatusCode::BAD_GATEWAY)?;
        if let Ok(data) = frame.into_data() {
            if out.len().saturating_add(data.len()) > max_bytes {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(out)
}

fn plain_status_response(code: StatusCode, msg: &[u8]) -> Response<FullBytesBody> {
    Response::builder()
        .status(code)
        .header("Content-Type", "text/plain; charset=utf-8")
        .header("Cache-Control", "no-store")
        .body(FullBytesBody::from_vec(msg.to_vec()))
        .unwrap()
}

fn is_mlca_cookie_name(raw_name: &str) -> bool {
    let trimmed = raw_name.trim();
    let lower = trimmed.to_ascii_lowercase();
    trimmed == SESSION_COOKIE_NAME
        || lower.starts_with("__host-mlca_")
        || lower.starts_with("mlca_")
}

/// Removes MLCA session cookies (`__Host-mlca_sid`, `mlca_*`) from `Cookie` headers while
/// leaving all DSH upstream cookies untouched.
pub fn scrub_mlca_cookies_from_request(headers: &mut HeaderMap) {
    let existing: Vec<String> = headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(ToOwned::to_owned))
        .collect();
    headers.remove(COOKIE);
    if existing.is_empty() {
        return;
    }

    let mut kept_pairs = Vec::new();
    for raw_hdr in existing {
        for part in raw_hdr.split(';') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let name = trimmed.split('=').next().unwrap_or("").trim();
            if !is_mlca_cookie_name(name) {
                kept_pairs.push(trimmed.to_owned());
            }
        }
    }

    if !kept_pairs.is_empty() {
        if let Ok(val) = HeaderValue::from_str(&kept_pairs.join("; ")) {
            headers.insert(COOKIE, val);
        }
    }
}

/// Removes any upstream `Set-Cookie` header attempting to overwrite `__Host-mlca_*` / `mlca_*`.
pub fn scrub_mlca_set_cookies_from_response(headers: &mut HeaderMap) {
    let values: Vec<HeaderValue> = headers.get_all(SET_COOKIE).iter().cloned().collect();
    if values.is_empty() {
        return;
    }
    headers.remove(SET_COOKIE);
    for val in values {
        let should_drop = val
            .to_str()
            .ok()
            .and_then(|s| s.split(';').next())
            .and_then(|pair| pair.split('=').next())
            .map(is_mlca_cookie_name)
            .unwrap_or(false);
        if !should_drop {
            headers.append(SET_COOKIE, val);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mlca_authn_web::MockTailscaleClient;

    #[test]
    fn rejects_same_port_origin_and_non_loopback_upstream() {
        let ts = Arc::new(MockTailscaleClient::new("u1", "dev@example.com"));
        let loop_up: SocketAddr = "127.0.0.1:3000".parse().unwrap();

        // Same port as MLCA control surface -> Forbidden!
        assert!(matches!(
            DshWebBridge::new(8443, 8443, loop_up, vec![], ts.clone()),
            Err(DshBridgeError::SameOriginForbidden(8443))
        ));

        // Non-loopback LAN upstream -> Forbidden!
        let lan_up: SocketAddr = "192.168.1.20:3000".parse().unwrap();
        assert!(matches!(
            DshWebBridge::new(8443, 9443, lan_up, vec![], ts.clone()),
            Err(DshBridgeError::NonLoopbackUpstream(_))
        ));

        // Separate port + loopback upstream -> Allowed!
        assert!(DshWebBridge::new(8443, 9443, loop_up, vec![], ts).is_ok());
    }

    #[test]
    fn scrubs_mlca_cookies_while_preserving_dsh_upstream_auth_cookies() {
        let mut req_headers = HeaderMap::new();
        req_headers.insert(
            COOKIE,
            HeaderValue::from_static(
                "__Host-mlca_sid=TOP_SECRET_MLCA_TOKEN; dsh_auth=upstream-jwt-123; mlca_tmp=x; theme=dark",
            ),
        );
        scrub_mlca_cookies_from_request(&mut req_headers);
        assert_eq!(
            req_headers.get(COOKIE).unwrap().to_str().unwrap(),
            "dsh_auth=upstream-jwt-123; theme=dark"
        );

        // If ONLY MLCA cookies were present, Cookie header is removed completely.
        let mut only_mlca = HeaderMap::new();
        only_mlca.insert(
            COOKIE,
            HeaderValue::from_static("__Host-mlca_sid=SECRET_ONLY"),
        );
        scrub_mlca_cookies_from_request(&mut only_mlca);
        assert!(only_mlca.get(COOKIE).is_none());

        // Upstream Set-Cookie attempting to shadow `__Host-mlca_sid` is stripped while DSH Set-Cookie stays.
        let mut resp_headers = HeaderMap::new();
        resp_headers.append(
            SET_COOKIE,
            HeaderValue::from_static("__Host-mlca_sid=evil; Path=/; Secure; HttpOnly"),
        );
        resp_headers.append(
            SET_COOKIE,
            HeaderValue::from_static("dsh_session=valid123; Path=/; HttpOnly"),
        );
        scrub_mlca_set_cookies_from_response(&mut resp_headers);
        let kept: Vec<&str> = resp_headers
            .get_all(SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(kept, vec!["dsh_session=valid123; Path=/; HttpOnly"]);
    }
}
