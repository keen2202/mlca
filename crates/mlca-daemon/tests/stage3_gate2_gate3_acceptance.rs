#![deny(warnings)]

//! Stage 3 Gate-2 & Gate-3 End-to-End Acceptance Suite (`docs/04 §4.1, §4.3`, `docs/05 §2, §5`):
//! 1. **Gate-2A Separate-Origin Official DSH Web Bridge (`bridge-dsh-web`)**:
//!    - Separate HTTPS port (`dsh_port != mlca_port`) Web Origin isolation;
//!    - Layer 0 `tailscaled WhoIs` blocking foreign Tailscale users (`403`) before touching upstream;
//!    - RFC 6265 cookie scrubbing stripping `__Host-mlca_sid` / `mlca_*` cookies while preserving
//!      DSH upstream cookies, `Authorization` headers, `401` challenges, and `101` WebSocket upgrades!
//! 2. **Gate-2B Single-Window Preview & Three-Step Host-Local Authorization (`stream-single-window`)**:
//!    - Remote clients CANNOT silently start capture or pick windows (`window.grant` absent);
//!    - Host-local Admin IPC rejects full-screen/root pseudo-IDs, grants Step-1 read-only `0x20`
//!      preview, upgrades independently to Step-2 clipboard (`write` perm required, clicks still
//!      blocked) and Step-3 normalized `[0.0, 1.0]` window-relative click, and revokes instantly.
//! 3. **Gate-3 OS Kernel Sandbox & Doctor Audit (`plugin-sandbox`)**:
//!    - `mlca doctor` reports `extension.dsh_web_origin` and `sandbox.gate3_kernel` readiness;
//!    - Live kernel sandbox blocks unauthorized file reads, file writes, sockets, `fork`, and `ptrace`.

use futures_util::{SinkExt, StreamExt};
use mlca_authn_web::{
    MockTailscaleClient, SoftwareAuthenticator, SoftwareKeyAlgorithm, WhoIsIdentity,
};
use mlca_authz::PairingRequest;
use mlca_daemon::admin_ipc::{
    send_admin_request, spawn_admin_ipc_server_with_window, AdminRequest, AdminResponse,
};
use mlca_daemon::doctor::{run_doctor, CheckStatus};
use mlca_daemon::load_embedded_assets;
use mlca_daemon::server::{serve_tls_listener, DaemonRuntime};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use mlca_plugin_sandbox::compute_file_sha256_hex;
use mlca_protocol::rpc::error_codes;
use mlca_protocol::{
    JsonRpcRequest, JsonRpcResponse, MlcaConfig, WireFrame, WorkspacePerm, CSRF_HEADER_NAME,
    CSRF_HEADER_VALUE, WS_SUBPROTOCOL,
};
use mlca_pty::{default_platform_driver, SystemWslProbeRunner};
use mlca_stream_single_window::MockTestWindowBackend;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::RootCertStore;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_tungstenite::tungstenite::handshake::client::Request as WsRequest;
use tokio_tungstenite::tungstenite::Message as TungMessage;
use tokio_tungstenite::WebSocketStream;

const TEST_FQDN: &str = "stage3-g2.tailnet-test.ts.net";
const MLCA_PORT: u16 = 8443;
const DSH_ORIGIN_PORT: u16 = 9443;
const MLCA_ORIGIN: &str = "https://stage3-g2.tailnet-test.ts.net:8443";

struct CertBundle {
    ca_der: Vec<u8>,
    cert_path: PathBuf,
    key_path: PathBuf,
}

fn generate_pki(dir: &Path) -> CertBundle {
    let mut ca_params = CertificateParams::default();
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "MLCA Gate2 Root CA");
    ca_params.distinguished_name = ca_dn;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut inter_params = CertificateParams::default();
    let mut inter_dn = DistinguishedName::new();
    inter_dn.push(DnType::CommonName, "MLCA Gate2 Intermediate CA");
    inter_params.distinguished_name = inter_dn;
    inter_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    inter_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let inter_key = KeyPair::generate().unwrap();
    let inter_cert = inter_params.signed_by(&inter_key, &ca_cert, &ca_key).unwrap();

    let mut leaf_params = CertificateParams::new(vec![TEST_FQDN.into()]).unwrap();
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &inter_cert, &inter_key)
        .unwrap();

    let cert_path = dir.join("server.crt");
    let key_path = dir.join("server.key");
    std::fs::write(
        &cert_path,
        format!("{}\n{}", leaf_cert.pem(), inter_cert.pem()),
    )
    .unwrap();
    std::fs::write(&key_path, leaf_key.serialize_pem()).unwrap();

    CertBundle {
        ca_der: ca_cert.der().to_vec(),
        cert_path,
        key_path,
    }
}

fn root_store(ca_der: &[u8]) -> Arc<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca_der.to_vec())).unwrap();
    Arc::new(roots)
}

fn tls_connector(ca_der: &[u8]) -> TlsConnector {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca_der.to_vec())).unwrap();
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(cfg))
}

async fn raw_https_req(
    addr: SocketAddr,
    host_port: u16,
    ca_der: &[u8],
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, HashMap<String, Vec<String>>, String) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let sni = ServerName::try_from(TEST_FQDN.to_owned()).unwrap();
    let mut tls = tls_connector(ca_der).connect(sni, tcp).await.unwrap();

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {TEST_FQDN}:{host_port}\r\nConnection: close\r\n"
    );
    if !body.is_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);

    tls.write_all(req.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();

    let mut raw = Vec::new();
    let _ = tls.read_to_end(&mut raw).await;
    let sep = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..sep]);
    let mut lines = head.lines();
    let code: u16 = lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut hdrs: HashMap<String, Vec<String>> = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            hdrs.entry(k.trim().to_ascii_lowercase())
                .or_default()
                .push(v.trim().to_owned());
        }
    }
    let body_str = String::from_utf8_lossy(&raw[sep + 4..]).into_owned();
    (code, hdrs, body_str)
}

type TlsWs = WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>;

async fn pair_and_connect_mlca_ws(
    mlca_addr: SocketAddr,
    ca_der: &[u8],
    registry: &mlca_authz::UnifiedAuthRegistry,
    label: &str,
    workspaces: Vec<String>,
    perms: Vec<WorkspacePerm>,
) -> TlsWs {
    pair_and_connect_mlca_ws_with_cookie(mlca_addr, ca_der, registry, label, workspaces, perms)
        .await
        .0
}

async fn pair_and_connect_mlca_ws_with_cookie(
    mlca_addr: SocketAddr,
    ca_der: &[u8],
    registry: &mlca_authz::UnifiedAuthRegistry,
    label: &str,
    workspaces: Vec<String>,
    perms: Vec<WorkspacePerm>,
) -> (TlsWs, String) {
    let pair = registry
        .start_pairing(PairingRequest {
            label: label.into(),
            allowed_workspaces: workspaces,
            perms,
            replace_device_id: None,
        })
        .unwrap();
    let (s1, _, b1) = raw_https_req(
        mlca_addr,
        MLCA_PORT,
        ca_der,
        "POST",
        "/v1/auth/pair/begin",
        &[
            ("Origin", MLCA_ORIGIN),
            (CSRF_HEADER_NAME, CSRF_HEADER_VALUE),
            ("Content-Type", "application/json"),
        ],
        &serde_json::json!({ "pairingCode": pair.pairing_code }).to_string(),
    )
    .await;
    assert_eq!(s1, 200);
    let v1: serde_json::Value = serde_json::from_str(&b1).unwrap();
    let mut auth =
        SoftwareAuthenticator::generate(SoftwareKeyAlgorithm::Es256, TEST_FQDN, MLCA_ORIGIN);
    let fin = auth.make_registration_json(
        v1["challengeId"].as_str().unwrap(),
        v1["publicKey"]["challenge"].as_str().unwrap(),
    );
    let (s2, h2, _) = raw_https_req(
        mlca_addr,
        MLCA_PORT,
        ca_der,
        "POST",
        "/v1/auth/pair/finish",
        &[
            ("Origin", MLCA_ORIGIN),
            (CSRF_HEADER_NAME, CSRF_HEADER_VALUE),
            ("Content-Type", "application/json"),
        ],
        &fin.to_string(),
    )
    .await;
    assert_eq!(s2, 200);
    let cookie = h2["set-cookie"][0].split(';').next().unwrap().to_owned();

    let (s3, _, b3) = raw_https_req(
        mlca_addr,
        MLCA_PORT,
        ca_der,
        "POST",
        "/v1/auth/ws-ticket",
        &[
            ("Origin", MLCA_ORIGIN),
            (CSRF_HEADER_NAME, CSRF_HEADER_VALUE),
            ("Cookie", &cookie),
        ],
        "",
    )
    .await;
    assert_eq!(s3, 200);
    let ticket = serde_json::from_str::<serde_json::Value>(&b3).unwrap()["wsTicket"]
        .as_str()
        .unwrap()
        .to_owned();

    let tcp = TcpStream::connect(mlca_addr).await.unwrap();
    let tls = tls_connector(ca_der)
        .connect(ServerName::try_from(TEST_FQDN.to_owned()).unwrap(), tcp)
        .await
        .unwrap();
    let req = WsRequest::builder()
        .uri(format!("wss://{TEST_FQDN}:{MLCA_PORT}/v1/ws"))
        .header("Host", format!("{TEST_FQDN}:{MLCA_PORT}"))
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("Origin", MLCA_ORIGIN)
        .header("Cookie", &cookie)
        .header(
            "Sec-WebSocket-Protocol",
            format!("{WS_SUBPROTOCOL}, ticket.{ticket}"),
        )
        .body(())
        .unwrap();
    let ws = tokio_tungstenite::client_async(req, tls).await.unwrap().0;
    (ws, cookie)
}

async fn rpc_call(
    ws: &mut TlsWs,
    id: u64,
    method: &str,
    params: serde_json::Value,
    non_rpc: &mut Vec<WireFrame>,
) -> JsonRpcResponse {
    let req = JsonRpcRequest::new(mlca_protocol::JsonRpcId::Number(id), method, params);
    ws.send(TungMessage::Binary(
        WireFrame::ControlRpc {
            json: serde_json::to_string(&req).unwrap(),
        }
        .encode(),
    ))
    .await
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        let msg = tokio::time::timeout(rem, ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if let TungMessage::Binary(bin) = msg {
            match WireFrame::decode(&bin).unwrap() {
                WireFrame::ControlRpc { json } => {
                    if let Ok(resp) = serde_json::from_str::<JsonRpcResponse>(&json) {
                        if resp.id == mlca_protocol::JsonRpcId::Number(id)
                            && (resp.result.is_some() || resp.error.is_some())
                        {
                            return resp;
                        }
                    }
                }
                other => non_rpc.push(other),
            }
        }
    }
}

#[tokio::test]
async fn stage3_gate2a_dsh_web_separate_origin_whois_cookie_isolation_and_ws_upgrade() {
    let tmp = TempDir::new().unwrap();
    let certs = generate_pki(tmp.path());

    // Start a mock local loopback DSH official Web server (`127.0.0.1:<ephemeral>`) that:
    // 1. Asserts `__Host-mlca_sid` NEVER reaches upstream;
    // 2. Requires upstream `Authorization: Bearer dsh-secret-123` (returning `401` otherwise!);
    // 3. Attempts to send a malicious `Set-Cookie: __Host-mlca_sid=hijack` alongside legitimate `dsh_session=ok`;
    // 4. Supports real WebSocket upgrade on `/dsh-ws` echoing messages back!
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    let upstream_task = tokio::spawn(async move {
        use hyper::body::Incoming;
        use hyper::service::service_fn;
        use hyper::{Request, Response, StatusCode};
        use hyper_util::rt::{TokioExecutor, TokioIo};
        use hyper_util::server::conn::auto::Builder;

        loop {
            let Ok((tcp, _)) = upstream_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|mut req: Request<Incoming>| async move {
                    let cookie_hdr = req
                        .headers()
                        .get("cookie")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    assert!(
                        !cookie_hdr.contains("__Host-mlca_sid") && !cookie_hdr.contains("mlca_"),
                        "MLCA cookie leaked to DSH upstream: {cookie_hdr}"
                    );

                    // Check upstream's OWN authorization (`docs/04 §4.1.2` — must be preserved intact!)
                    let auth = req
                        .headers()
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if auth != "Bearer dsh-secret-123" {
                        return Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::UNAUTHORIZED)
                                .header("WWW-Authenticate", "Bearer realm=\"dsh\"")
                                .body(String::from("DSH_UPSTREAM_401"))
                                .unwrap(),
                        );
                    }

                    if req.uri().path() == "/dsh-ws" && req.headers().contains_key("upgrade") {
                        let key = req
                            .headers()
                            .get("sec-websocket-key")
                            .unwrap()
                            .to_str()
                            .unwrap()
                            .to_owned();
                        let on_up = hyper::upgrade::on(&mut req);
                        tokio::spawn(async move {
                            if let Ok(upgraded) = on_up.await {
                                let mut ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
                                    TokioIo::new(upgraded),
                                    tokio_tungstenite::tungstenite::protocol::Role::Server,
                                    None,
                                )
                                .await;
                                while let Some(Ok(m)) = ws.next().await {
                                    if m.is_text() || m.is_binary() {
                                        let _ = ws.send(m).await;
                                    }
                                }
                            }
                        });
                        // Compute RFC 6455 Sec-WebSocket-Accept
                        use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
                        let accept = derive_accept_key(key.as_bytes());
                        return Ok(Response::builder()
                            .status(StatusCode::SWITCHING_PROTOCOLS)
                            .header("Connection", "Upgrade")
                            .header("Upgrade", "websocket")
                            .header("Sec-WebSocket-Accept", accept)
                            .body(String::new())
                            .unwrap());
                    }

                    let body = format!("DSH_OK|cookie={cookie_hdr}");
                    Ok(Response::builder()
                        .status(StatusCode::OK)
                        .header(
                            "Set-Cookie",
                            "__Host-mlca_sid=EVIL_SHADOW; Path=/; Secure; HttpOnly",
                        )
                        .header("Set-Cookie", "dsh_session=live-token; Path=/; HttpOnly")
                        .body(body)
                        .unwrap())
                });
                let _ = Builder::new(TokioExecutor::new())
                    .serve_connection_with_upgrades(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    let cfg_toml = format!(
        r#"
[network]
listen_port = {MLCA_PORT}
tailnet_fqdn = "{TEST_FQDN}"
tls_cert_path = "{}"
tls_key_path = "{}"

[[workspaces]]
id = "ws-dsh"
display_name = "DSH Workspace"
kind = "local"
cwd = "{}"

[[tools]]
id = "dsh-cli"
display_name = "DSH CLI"
family = "dsh"
program = "/bin/echo"
allowed_workspaces = ["ws-dsh"]

[extensions]
dsh_official_web_forward = true

[dsh_web]
listen_port = {DSH_ORIGIN_PORT}
upstream_addr = "{upstream_addr}"
"#,
        certs.cert_path.display(),
        certs.key_path.display(),
        tmp.path().display()
    );
    let config = MlcaConfig::parse_and_validate(&cfg_toml).unwrap();

    let mock_ts = Arc::new(MockTailscaleClient::new("user-1", "dev@example.com"));
    mock_ts.set_default_identity(WhoIsIdentity {
        stable_node_id: "node-owner".into(),
        user_id: "user-1".into(),
        login_name: "dev@example.com".into(),
    });

    // Verify `mlca doctor` reports both `extension.dsh_web_origin` and `sandbox.gate3_kernel`!
    let doc_rep = run_doctor(
        &config,
        Some(root_store(&certs.ca_der)),
        &SystemWslProbeRunner,
        mock_ts.as_ref(),
        Some(Ok(vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(100, 100, 1, 1)),
            MLCA_PORT,
        )])),
    )
    .await;
    assert!(doc_rep.is_ok(), "doctor failed: {:?}", doc_rep.checks);
    assert!(doc_rep
        .checks
        .iter()
        .any(|c| c.name == "extension.dsh_web_origin" && c.status == CheckStatus::Pass));
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    assert!(doc_rep
        .checks
        .iter()
        .any(|c| c.name == "sandbox.gate3_kernel" && c.status == CheckStatus::Pass));

    let data_dir = tmp.path().join("state");
    std::fs::create_dir_all(&data_dir).unwrap();
    let runtime = DaemonRuntime::build_with_root_store(
        config,
        data_dir,
        default_platform_driver(),
        Arc::new(SystemWslProbeRunner),
        Arc::clone(&mock_ts) as Arc<dyn mlca_authn_web::TailscaleClient>,
        load_embedded_assets(),
        root_store(&certs.ca_der),
    )
    .unwrap();

    let acceptor = TlsAcceptor::from(Arc::new(
        runtime.cert_resolver.build_server_config().unwrap(),
    ));
    let mlca_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mlca_addr = mlca_listener.local_addr().unwrap();
    let router = runtime.router.clone();
    let mlca_acc = acceptor.clone();
    let mlca_srv = tokio::spawn(async move {
        serve_tls_listener(mlca_listener, mlca_acc, router).await;
    });

    let dsh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dsh_addr = dsh_listener.local_addr().unwrap();
    assert_ne!(mlca_addr.port(), dsh_addr.port());
    let _dsh_handle = runtime
        .dsh_bridge
        .as_ref()
        .expect("dsh_bridge initialized")
        .spawn_on_listener(dsh_listener, acceptor);

    // 1. Catalog on MLCA control WS advertises separate `dshWebOrigin` (`https://...:9443`).
    let mut mlca_ws = pair_and_connect_mlca_ws(
        mlca_addr,
        &certs.ca_der,
        &runtime.registry,
        "Owner-Laptop",
        vec!["ws-dsh".into()],
        vec![WorkspacePerm::View],
    )
    .await;
    let mut non_rpc = Vec::new();
    let cat = rpc_call(
        &mut mlca_ws,
        1,
        "catalog.list",
        serde_json::json!({}),
        &mut non_rpc,
    )
    .await;
    assert_eq!(
        cat.result.unwrap()["dshWebOrigin"],
        format!("https://{TEST_FQDN}:{DSH_ORIGIN_PORT}")
    );

    // 2. Foreign Tailscale user connecting to DSH Web Origin is blocked at Layer 0 (`403`)!
    mock_ts.set_default_identity(WhoIsIdentity {
        stable_node_id: "node-intruder".into(),
        user_id: "user-intruder".into(),
        login_name: "intruder@evil.example".into(),
    });
    let (s_forbid, _, _) =
        raw_https_req(dsh_addr, DSH_ORIGIN_PORT, &certs.ca_der, "GET", "/", &[], "").await;
    assert_eq!(s_forbid, 403);

    // Restore owner identity.
    mock_ts.set_default_identity(WhoIsIdentity {
        stable_node_id: "node-owner".into(),
        user_id: "user-1".into(),
        login_name: "dev@example.com".into(),
    });

    // 3. Without upstream DSH `Authorization`, upstream's `401` is preserved intact!
    let (s_401, _, b_401) = raw_https_req(
        dsh_addr,
        DSH_ORIGIN_PORT,
        &certs.ca_der,
        "GET",
        "/",
        &[("Cookie", "__Host-mlca_sid=TOP_SECRET_MLCA_COOKIE")],
        "",
    )
    .await;
    assert_eq!(s_401, 401);
    assert_eq!(b_401, "DSH_UPSTREAM_401");

    // 4. With valid upstream DSH auth + mixed cookies: `__Host-mlca_sid` is stripped before upstream,
    //    `dsh_tok=abc` reaches upstream, and upstream's evil `Set-Cookie: __Host-mlca_sid=...` is stripped!
    let (s_200, h_200, b_200) = raw_https_req(
        dsh_addr,
        DSH_ORIGIN_PORT,
        &certs.ca_der,
        "GET",
        "/workbench",
        &[
            ("Authorization", "Bearer dsh-secret-123"),
            (
                "Cookie",
                "__Host-mlca_sid=TOP_SECRET_MLCA_COOKIE; dsh_tok=abc",
            ),
        ],
        "",
    )
    .await;
    assert_eq!(s_200, 200);
    assert_eq!(b_200, "DSH_OK|cookie=dsh_tok=abc");
    assert_eq!(
        h_200["set-cookie"],
        vec!["dsh_session=live-token; Path=/; HttpOnly".to_owned()]
    );

    // 5. Bidirectional WebSocket upgrade over isolated DSH Web Origin succeeds end-to-end!
    let tcp = TcpStream::connect(dsh_addr).await.unwrap();
    let tls = tls_connector(&certs.ca_der)
        .connect(ServerName::try_from(TEST_FQDN.to_owned()).unwrap(), tcp)
        .await
        .unwrap();
    let ws_req = WsRequest::builder()
        .uri(format!("wss://{TEST_FQDN}:{DSH_ORIGIN_PORT}/dsh-ws"))
        .header("Host", format!("{TEST_FQDN}:{DSH_ORIGIN_PORT}"))
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("Authorization", "Bearer dsh-secret-123")
        .header("Cookie", "__Host-mlca_sid=MUST_NOT_LEAK; dsh_tok=ws1")
        .body(())
        .unwrap();
    let (mut dsh_ws, _) = tokio_tungstenite::client_async(ws_req, tls).await.unwrap();
    dsh_ws
        .send(TungMessage::Text("hello-dsh-ws".into()))
        .await
        .unwrap();
    let echoed = tokio::time::timeout(Duration::from_secs(2), dsh_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(echoed, TungMessage::Text("hello-dsh-ws".into()));

    mlca_srv.abort();
    upstream_task.abort();
}

#[tokio::test]
async fn stage3_gate2b_single_window_local_grant_ladder_and_remote_isolation() {
    let tmp = TempDir::new().unwrap();
    let certs = generate_pki(tmp.path());
    let data_dir = tmp.path().join("state");
    std::fs::create_dir_all(&data_dir).unwrap();

    let cfg_toml = format!(
        r#"
[network]
listen_port = {MLCA_PORT}
tailnet_fqdn = "{TEST_FQDN}"
tls_cert_path = "{}"
tls_key_path = "{}"

[[workspaces]]
id = "ws-gui"
display_name = "Desktop GUI Workspace"
kind = "local"
cwd = "{}"

[[tools]]
id = "echo-cli"
display_name = "Echo"
family = "dsh"
program = "/bin/echo"
allowed_workspaces = ["ws-gui"]

[extensions]
single_window_preview = true
"#,
        certs.cert_path.display(),
        certs.key_path.display(),
        tmp.path().display()
    );
    let config = MlcaConfig::parse_and_validate(&cfg_toml).unwrap();

    let mock_ts = Arc::new(MockTailscaleClient::new("u1", "dev@example.com"));
    mock_ts.set_default_identity(WhoIsIdentity {
        stable_node_id: "node-1".into(),
        user_id: "u1".into(),
        login_name: "dev@example.com".into(),
    });

    let mock_window_backend = Arc::new(MockTestWindowBackend::default());
    let runtime = DaemonRuntime::build_with_root_store_and_window_backend(
        config,
        data_dir.clone(),
        default_platform_driver(),
        Arc::new(SystemWslProbeRunner),
        mock_ts,
        load_embedded_assets(),
        root_store(&certs.ca_der),
        Some(Arc::clone(&mock_window_backend) as Arc<dyn mlca_stream_single_window::WindowBackend>),
    )
    .unwrap();

    let admin_task = spawn_admin_ipc_server_with_window(
        &data_dir,
        Arc::clone(&runtime.config),
        Arc::clone(&runtime.registry),
        Arc::clone(&runtime.session_manager),
        runtime.window_controller.clone(),
    )
    .unwrap();

    let acceptor = TlsAcceptor::from(Arc::new(
        runtime.cert_resolver.build_server_config().unwrap(),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = runtime.router.clone();
    let srv_task = tokio::spawn(async move {
        serve_tls_listener(listener, acceptor, router).await;
    });

    // Pair one `view`-only phone and one `view,write` tablet.
    let mut ws_view = pair_and_connect_mlca_ws(
        addr,
        &certs.ca_der,
        &runtime.registry,
        "Viewer-Phone",
        vec!["ws-gui".into()],
        vec![WorkspacePerm::View],
    )
    .await;
    let mut ws_write = pair_and_connect_mlca_ws(
        addr,
        &certs.ca_der,
        &runtime.registry,
        "Writer-Tablet",
        vec!["ws-gui".into()],
        vec![WorkspacePerm::View, WorkspacePerm::Write],
    )
    .await;

    let mut frames = Vec::new();
    // 1. Remote client CANNOT silently invoke `window.grant` (`METHOD_NOT_FOUND`), and `window.capture`
    //    fails with `WINDOW_NOT_GRANTED` (-32015) before local user grants!
    let illegal_remote_grant = rpc_call(
        &mut ws_write,
        1,
        "window.grant",
        serde_json::json!({ "workspaceId": "ws-gui", "windowId": "hwnd-1" }),
        &mut frames,
    )
    .await;
    assert_eq!(
        illegal_remote_grant.error.unwrap().code,
        error_codes::METHOD_NOT_FOUND
    );

    let pre_cap = rpc_call(
        &mut ws_view,
        2,
        "window.capture",
        serde_json::json!({ "workspaceId": "ws-gui" }),
        &mut frames,
    )
    .await;
    assert_eq!(pre_cap.error.unwrap().code, error_codes::WINDOW_NOT_GRANTED);

    // 2. Host-local Admin IPC lists eligible windows, rejects full-screen capture, then grants Step-1
    //    using auto-inspection on a 2560x1440 HiDPI window!
    let listed = send_admin_request(&data_dir, &AdminRequest::WindowList)
        .await
        .unwrap();
    match listed {
        AdminResponse::DesktopWindows { windows } => {
            assert_eq!(windows.len(), 2);
            assert!(windows.iter().any(|w| w.window_id == "hwnd-0x14a20"));
        }
        other => panic!("expected DesktopWindows, got {other:?}"),
    }

    let bad_fs = send_admin_request(
        &data_dir,
        &AdminRequest::WindowGrant {
            workspace_id: "ws-gui".into(),
            window_id: "fullscreen".into(),
            window_title: Some("Entire Desktop".into()),
            width: Some(1920),
            height: Some(1080),
            allow_clipboard: false,
            allow_click: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(bad_fs, AdminResponse::Error { .. }));

    let step1 = send_admin_request(
        &data_dir,
        &AdminRequest::WindowGrant {
            workspace_id: "ws-gui".into(),
            window_id: "hwnd-0x14a20".into(),
            window_title: None,
            width: None,
            height: None,
            allow_clipboard: false,
            allow_click: false,
        },
    )
    .await
    .unwrap();
    match step1 {
        AdminResponse::WindowGranted { grant } => {
            assert_eq!(grant.window_title, "DSH Desktop App");
            assert_eq!(grant.width, 2560);
            assert_eq!(grant.height, 1440);
        }
        other => panic!("expected WindowGranted, got {other:?}"),
    }

    // Step 1: `view` phone captures `0x20` compressed `image/png` frame (downscaled 2560x1440 -> 1280x720),
    // while `write` tablet's clipboard & click are blocked!
    frames.clear();
    let cap_ok = rpc_call(
        &mut ws_view,
        3,
        "window.capture",
        serde_json::json!({ "workspaceId": "ws-gui" }),
        &mut frames,
    )
    .await;
    let cap_res = cap_ok.result.unwrap();
    let stream_id = cap_res["streamId"].as_u64().unwrap() as u32;
    assert_eq!(cap_res["windowId"], "hwnd-0x14a20");
    assert_eq!(cap_res["mimeType"], "image/png");
    assert_eq!(cap_res["width"], 1280);
    assert_eq!(cap_res["height"], 720);

    if frames.is_empty() {
        if let Ok(Some(Ok(TungMessage::Binary(bin)))) =
            tokio::time::timeout(Duration::from_secs(2), ws_view.next()).await
        {
            frames.push(WireFrame::decode(&bin).unwrap());
        }
    }
    assert!(matches!(
        frames.first(),
        Some(WireFrame::PluginReadonly {
            stream_id: s,
            flags,
            payload,
            ..
        }) if *s == stream_id
            && flags.is_eof()
            && payload.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10])
    ));

    let clip_denied = rpc_call(
        &mut ws_write,
        4,
        "window.clipboard",
        serde_json::json!({ "workspaceId": "ws-gui", "text": "hello" }),
        &mut frames,
    )
    .await;
    assert_eq!(
        clip_denied.error.unwrap().code,
        error_codes::WINDOW_ACTION_NOT_GRANTED
    );

    // 3. Step 2 (`allow_clipboard = true, allow_click = false`): `write` tablet clipboard succeeds,
    //    `view` phone clipboard rejected (`FORBIDDEN_ROLE`), and click STILL blocked!
    let _ = send_admin_request(
        &data_dir,
        &AdminRequest::WindowGrant {
            workspace_id: "ws-gui".into(),
            window_id: "hwnd-0x14a20".into(),
            window_title: None,
            width: None,
            height: None,
            allow_clipboard: true,
            allow_click: false,
        },
    )
    .await
    .unwrap();

    let view_clip_forbid = rpc_call(
        &mut ws_view,
        5,
        "window.clipboard",
        serde_json::json!({ "workspaceId": "ws-gui", "text": "nope" }),
        &mut frames,
    )
    .await;
    assert_eq!(
        view_clip_forbid.error.unwrap().code,
        error_codes::FORBIDDEN_ROLE
    );

    let write_clip_ok = rpc_call(
        &mut ws_write,
        6,
        "window.clipboard",
        serde_json::json!({ "workspaceId": "ws-gui", "text": "clipboard-ok" }),
        &mut frames,
    )
    .await;
    assert_eq!(write_clip_ok.result.unwrap()["ok"], true);
    assert_eq!(mock_window_backend.recorded_clipboards().len(), 1);

    let click_still_denied = rpc_call(
        &mut ws_write,
        7,
        "window.click",
        serde_json::json!({ "workspaceId": "ws-gui", "relX": 0.5, "relY": 0.5 }),
        &mut frames,
    )
    .await;
    assert_eq!(
        click_still_denied.error.unwrap().code,
        error_codes::WINDOW_ACTION_NOT_GRANTED
    );

    // 4. Step 3 (`allow_click = true`): relative click inside [0.0, 1.0] maps to REAL 2560x1440 HiDPI
    //    pixels, out-of-window rejected, and local `WindowRevoke` cuts off access immediately!
    let _ = send_admin_request(
        &data_dir,
        &AdminRequest::WindowGrant {
            workspace_id: "ws-gui".into(),
            window_id: "hwnd-0x14a20".into(),
            window_title: None,
            width: None,
            height: None,
            allow_clipboard: true,
            allow_click: true,
        },
    )
    .await
    .unwrap();

    let click_oob = rpc_call(
        &mut ws_write,
        8,
        "window.click",
        serde_json::json!({ "workspaceId": "ws-gui", "relX": 1.2, "relY": 0.5 }),
        &mut frames,
    )
    .await;
    assert_eq!(click_oob.error.unwrap().code, error_codes::INVALID_PARAMS);

    let click_ok = rpc_call(
        &mut ws_write,
        9,
        "window.click",
        serde_json::json!({ "workspaceId": "ws-gui", "relX": 0.25, "relY": 0.75, "button": "left" }),
        &mut frames,
    )
    .await;
    assert_eq!(click_ok.result.unwrap()["ok"], true);
    let clicks = mock_window_backend.recorded_clicks();
    assert_eq!(clicks.len(), 1);
    // 2560x1440 real client pixels -> (0.25 * 2559 = 640, 0.75 * 1439 = 1079)
    assert_eq!(clicks[0].local_x, 640);
    assert_eq!(clicks[0].local_y, 1079);

    let rev = send_admin_request(
        &data_dir,
        &AdminRequest::WindowRevoke {
            workspace_id: "ws-gui".into(),
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        rev,
        AdminResponse::WindowRevoked { revoked: true, .. }
    ));

    let post_rev = rpc_call(
        &mut ws_view,
        10,
        "window.capture",
        serde_json::json!({ "workspaceId": "ws-gui" }),
        &mut frames,
    )
    .await;
    assert_eq!(
        post_rev.error.unwrap().code,
        error_codes::WINDOW_NOT_GRANTED
    );

    srv_task.abort();
    admin_task.abort();
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[tokio::test]
async fn stage3_gate3_external_plugin_sandbox_host_toctou_and_csp_iframe_view() {
    let tmp = TempDir::new().unwrap();
    let certs = generate_pki(tmp.path());
    let data_dir = tmp.path().join("state");
    let ws_local = tmp.path().join("ws-local");
    let ws_other = tmp.path().join("ws-other");
    let secret_outside = tmp.path().join("outside_secret_ssh");
    let plug_dir = tmp.path().join("plugins").join("repo-inspector");

    std::fs::create_dir_all(ws_local.join("docs")).unwrap();
    std::fs::create_dir_all(&ws_other).unwrap();
    std::fs::create_dir_all(&secret_outside).unwrap();
    std::fs::create_dir_all(&plug_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let allowed_doc = ws_local.join("docs/notes.md");
    std::fs::write(&allowed_doc, b"SAFE_WORKSPACE_NOTE").unwrap();
    let ws_dotenv = ws_local.join(".env");
    std::fs::write(&ws_dotenv, b"SECRET_API_KEY=DO_NOT_LEAK").unwrap();
    let ssh_key = secret_outside.join("id_rsa");
    std::fs::write(&ssh_key, b"-----BEGIN OPENSSH PRIVATE KEY-----").unwrap();
    let write_escape = ws_local.join("docs/pwned.txt");

    // Create executable Gate-3 plugin script attempting 5 real kernel escapes while returning JSON.
    let bin_path = plug_dir.join("inspect.py");
    std::fs::write(
        &bin_path,
        format!(
            r#"#!/usr/bin/python3
import ctypes, errno, json, os, socket, sys

req = json.loads(sys.stdin.read() or "{{}}")
with open({allowed_doc:?}, "r") as f:
    doc = f.read().strip()

def check_blocked(fn):
    try:
        fn()
        return False
    except PermissionError:
        return True
    except OSError as e:
        return e.errno in (errno.EPERM, errno.EACCES)

fs_ssh_blocked = check_blocked(lambda: open({ssh_key:?}, "r"))
fs_dotenv_blocked = check_blocked(lambda: open({ws_dotenv:?}, "r"))
fs_write_blocked = check_blocked(lambda: open({write_escape:?}, "w"))

def try_net():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect(("127.0.0.1", 80))

net_blocked = check_blocked(try_net)

def try_fork():
    pid = os.fork()
    if pid == 0:
        os._exit(0)

fork_blocked = check_blocked(try_fork)

libc = ctypes.CDLL(None, use_errno=True)
rc = libc.syscall(101, 0, 0, 0, 0)
ptrace_blocked = (rc == -1 and ctypes.get_errno() == errno.EPERM)

print(json.dumps({{
    "action": req.get("action"),
    "workspaceId": req.get("workspaceId"),
    "doc": doc,
    "fs_ssh_blocked": fs_ssh_blocked,
    "fs_dotenv_blocked": fs_dotenv_blocked,
    "fs_write_blocked": fs_write_blocked,
    "net_blocked": net_blocked,
    "fork_blocked": fork_blocked,
    "ptrace_blocked": ptrace_blocked,
}}))
"#
        ),
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let view_path = plug_dir.join("view.html");
    std::fs::write(
        &view_path,
        r#"<!doctype html><html><head><title>Repo Inspector</title></head><body><pre id="out">waiting</pre><script>window.addEventListener("message",e=>{document.getElementById("out").textContent=JSON.stringify(e.data);});</script></body></html>"#,
    )
    .unwrap();

    let bin_sha = compute_file_sha256_hex(&bin_path).unwrap();
    let view_sha = compute_file_sha256_hex(&view_path).unwrap();

    let manifest_path = plug_dir.join("plugin.toml");
    std::fs::write(
        &manifest_path,
        format!(
            r#"
id = "repo-inspector"
display_name = "Sandboxed Repo Inspector"
version = "1.0.0"
entrypoint = "inspect.py"
readonly_subpaths = ["docs"]
timeout_secs = 5
max_output_bytes = 65536
view_html = "view.html"
view_html_sha256 = "{view_sha}"
"#
        ),
    )
    .unwrap();

    // 1. Cold zero-overhead check (`external_third_party_plugins = false`): routes & RPC stay disabled.
    let disabled_toml = format!(
        r#"
[network]
listen_port = {MLCA_PORT}
tailnet_fqdn = "{TEST_FQDN}"
tls_cert_path = "{}"
tls_key_path = "{}"

[[workspaces]]
id = "ws-local"
display_name = "Local Repo"
kind = "local"
cwd = "{}"

[[workspaces]]
id = "ws-other"
display_name = "Other Repo"
kind = "local"
cwd = "{}"

[[tools]]
id = "echo-cli"
display_name = "Echo"
family = "dsh"
program = "/bin/echo"
allowed_workspaces = ["ws-local", "ws-other"]
"#,
        certs.cert_path.display(),
        certs.key_path.display(),
        ws_local.display(),
        ws_other.display()
    );
    let disabled_cfg = MlcaConfig::parse_and_validate(&disabled_toml).unwrap();
    let mock_ts_off = Arc::new(MockTailscaleClient::new("u1", "dev@example.com"));
    mock_ts_off.set_default_identity(WhoIsIdentity {
        stable_node_id: "node-1".into(),
        user_id: "u1".into(),
        login_name: "dev@example.com".into(),
    });
    let rt_off = DaemonRuntime::build_with_root_store(
        disabled_cfg,
        tmp.path().join("state-off"),
        default_platform_driver(),
        Arc::new(SystemWslProbeRunner),
        mock_ts_off,
        load_embedded_assets(),
        root_store(&certs.ca_der),
    )
    .unwrap();
    assert!(rt_off.plugin_host.is_none());
    let acc_off = TlsAcceptor::from(Arc::new(rt_off.cert_resolver.build_server_config().unwrap()));
    let lst_off = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_off = lst_off.local_addr().unwrap();
    let srv_off = tokio::spawn(serve_tls_listener(lst_off, acc_off, rt_off.router.clone()));

    let (mut ws_off, cookie_off) = pair_and_connect_mlca_ws_with_cookie(
        addr_off,
        &certs.ca_der,
        &rt_off.registry,
        "Off-Dev",
        vec!["ws-local".into()],
        vec![WorkspacePerm::View],
    )
    .await;
    let mut frames = Vec::new();
    let off_rpc = rpc_call(
        &mut ws_off,
        1,
        "plugin.list",
        serde_json::json!({ "workspaceId": "ws-local" }),
        &mut frames,
    )
    .await;
    assert_eq!(off_rpc.error.unwrap().code, error_codes::EXTENSION_DISABLED);
    let (st_off, _, _) = raw_https_req(
        addr_off,
        MLCA_PORT,
        &certs.ca_der,
        "GET",
        "/v1/plugins/repo-inspector/view",
        &[("Cookie", &cookie_off)],
        "",
    )
    .await;
    assert_eq!(st_off, 404);
    srv_off.abort();

    // 2. Enable Gate-3 (`external_third_party_plugins = true`) with pinned SHA-256!
    let enabled_toml = format!(
        r#"{disabled_toml}
[extensions]
external_third_party_plugins = true

[[plugins]]
id = "repo-inspector"
manifest_path = "{}"
binary_sha256 = "{bin_sha}"
view_html_sha256 = "{view_sha}"
allowed_workspaces = ["ws-local"]
"#,
        manifest_path.display()
    );
    let enabled_cfg = MlcaConfig::parse_and_validate(&enabled_toml).unwrap();
    let mock_ts = Arc::new(MockTailscaleClient::new("u1", "dev@example.com"));
    mock_ts.set_default_identity(WhoIsIdentity {
        stable_node_id: "node-1".into(),
        user_id: "u1".into(),
        login_name: "dev@example.com".into(),
    });

    // Doctor verifies Gate-3 kernel isolation AND per-plugin manifest + SHA-256!
    let doc = run_doctor(
        &enabled_cfg,
        Some(root_store(&certs.ca_der)),
        &SystemWslProbeRunner,
        mock_ts.as_ref(),
        Some(Ok(vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10)),
            MLCA_PORT,
        )])),
    )
    .await;
    assert!(doc.is_ok(), "doctor failed: {doc:?}");
    assert!(doc
        .checks
        .iter()
        .any(|c| c.name == "sandbox.gate3_kernel" && c.status == CheckStatus::Pass));
    assert!(doc
        .checks
        .iter()
        .any(|c| c.name == "plugin.repo-inspector" && c.status == CheckStatus::Pass));

    let rt = DaemonRuntime::build_with_root_store(
        enabled_cfg,
        data_dir,
        default_platform_driver(),
        Arc::new(SystemWslProbeRunner),
        mock_ts,
        load_embedded_assets(),
        root_store(&certs.ca_der),
    )
    .unwrap();
    assert!(rt.plugin_host.is_some());

    let acceptor = TlsAcceptor::from(Arc::new(rt.cert_resolver.build_server_config().unwrap()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_task = tokio::spawn(serve_tls_listener(listener, acceptor, rt.router.clone()));

    let (mut ws_ok, cookie_ok) = pair_and_connect_mlca_ws_with_cookie(
        addr,
        &certs.ca_der,
        &rt.registry,
        "Local-Viewer",
        vec!["ws-local".into()],
        vec![WorkspacePerm::View],
    )
    .await;
    let (mut ws_other_dev, cookie_other) = pair_and_connect_mlca_ws_with_cookie(
        addr,
        &certs.ca_der,
        &rt.registry,
        "Other-Viewer",
        vec!["ws-other".into()],
        vec![WorkspacePerm::View],
    )
    .await;

    // 2a. `catalog.list` advertises `externalPluginsEnabled: true`; `plugin.list` lists the plugin.
    let cat = rpc_call(&mut ws_ok, 1, "catalog.list", serde_json::json!({}), &mut frames).await;
    assert_eq!(cat.result.unwrap()["externalPluginsEnabled"], true);

    let plist = rpc_call(
        &mut ws_ok,
        2,
        "plugin.list",
        serde_json::json!({ "workspaceId": "ws-local" }),
        &mut frames,
    )
    .await;
    let plugs = plist.result.unwrap();
    assert_eq!(plugs["plugins"][0]["pluginId"], "repo-inspector");
    assert_eq!(plugs["plugins"][0]["hasView"], true);

    // 2b. `plugin.run` executes inside real Linux Landlock + Seccomp sandbox and emits `0x20` JSON!
    frames.clear();
    let prun = rpc_call(
        &mut ws_ok,
        3,
        "plugin.run",
        serde_json::json!({
            "workspaceId": "ws-local",
            "pluginId": "repo-inspector",
            "action": "audit",
            "input": { "check": true }
        }),
        &mut frames,
    )
    .await;
    let run_res = prun.result.unwrap();
    let stream_id = run_res["streamId"].as_u64().unwrap() as u32;
    assert_eq!(run_res["exitCode"], 0);
    assert_eq!(run_res["contentType"], "application/json");
    assert_eq!(run_res["truncated"], false);

    if frames.is_empty() {
        if let Ok(Some(Ok(TungMessage::Binary(bin)))) =
            tokio::time::timeout(Duration::from_secs(2), ws_ok.next()).await
        {
            frames.push(WireFrame::decode(&bin).unwrap());
        }
    }
    let Some(WireFrame::PluginReadonly {
        stream_id: s,
        flags,
        payload,
        ..
    }) = frames.first()
    else {
        panic!("expected 0x20 PLUGIN_READONLY frame from plugin.run");
    };
    assert_eq!(*s, stream_id);
    assert!(flags.is_eof());
    let report: serde_json::Value = serde_json::from_slice(payload).unwrap();
    assert_eq!(report["action"], "audit");
    assert_eq!(report["doc"], "SAFE_WORKSPACE_NOTE");
    assert_eq!(report["fs_ssh_blocked"], true);
    assert_eq!(report["fs_dotenv_blocked"], true);
    assert_eq!(report["fs_write_blocked"], true);
    assert_eq!(report["net_blocked"], true);
    assert_eq!(report["fork_blocked"], true);
    assert_eq!(report["ptrace_blocked"], true);
    assert!(!write_escape.exists());

    // 2c. Device lacking `ws-local` permission is rejected on both `plugin.run` and `/v1/plugins/.../view`!
    let forbidden_run = rpc_call(
        &mut ws_other_dev,
        4,
        "plugin.run",
        serde_json::json!({ "workspaceId": "ws-local", "pluginId": "repo-inspector" }),
        &mut frames,
    )
    .await;
    assert_eq!(
        forbidden_run.error.unwrap().code,
        error_codes::FORBIDDEN_WORKSPACE
    );

    let (unauth_view, _, _) = raw_https_req(
        addr,
        MLCA_PORT,
        &certs.ca_der,
        "GET",
        "/v1/plugins/repo-inspector/view",
        &[],
        "",
    )
    .await;
    assert_eq!(unauth_view, 401);

    let (forbid_view, _, _) = raw_https_req(
        addr,
        MLCA_PORT,
        &certs.ca_der,
        "GET",
        "/v1/plugins/repo-inspector/view",
        &[("Cookie", &cookie_other)],
        "",
    )
    .await;
    assert_eq!(forbid_view, 403);

    // 2d. Authorized `GET /v1/plugins/repo-inspector/view` enforces strict CSP + sandbox allow-scripts + no-store!
    let (ok_view, hdrs_view, body_view) = raw_https_req(
        addr,
        MLCA_PORT,
        &certs.ca_der,
        "GET",
        "/v1/plugins/repo-inspector/view",
        &[("Cookie", &cookie_ok)],
        "",
    )
    .await;
    assert_eq!(ok_view, 200);
    let csp = hdrs_view["content-security-policy"][0].as_str();
    assert!(csp.contains("default-src 'none'"), "csp={csp}");
    assert!(csp.contains("connect-src 'none'"), "csp={csp}");
    assert!(csp.contains("sandbox allow-scripts"), "csp={csp}");
    assert!(!csp.contains("allow-same-origin"), "csp must NEVER include allow-same-origin");
    assert_eq!(hdrs_view["x-frame-options"][0], "SAMEORIGIN");
    assert!(hdrs_view["cache-control"][0].contains("no-store"));
    assert!(body_view.contains("http-equiv=\"Content-Security-Policy\""));

    // 3. Anti-TOCTOU tampering checks: modifying binary OR view HTML after startup MUST fail closed!
    std::fs::write(&bin_path, b"#!/usr/bin/python3\nprint('tampered')\n").unwrap();
    let tampered_run = rpc_call(
        &mut ws_ok,
        5,
        "plugin.run",
        serde_json::json!({ "workspaceId": "ws-local", "pluginId": "repo-inspector" }),
        &mut frames,
    )
    .await;
    assert_eq!(
        tampered_run.error.unwrap().code,
        error_codes::PLUGIN_INTEGRITY_FAILED
    );

    std::fs::write(&view_path, b"<html><body>tampered</body></html>").unwrap();
    let (tampered_view, _, _) = raw_https_req(
        addr,
        MLCA_PORT,
        &certs.ca_der,
        "GET",
        "/v1/plugins/repo-inspector/view",
        &[("Cookie", &cookie_ok)],
        "",
    )
    .await;
    assert_eq!(tampered_view, 409);

    srv_task.abort();
}
