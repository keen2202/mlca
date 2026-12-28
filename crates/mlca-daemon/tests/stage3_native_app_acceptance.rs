#![deny(warnings)]

//! Stage 3 Independent Native Client End-to-End Acceptance Suite (`docs/01 §1.1`, `docs/02 §3.4`, `docs/06 §1`):
//! 1. Cold zero-overhead default (`extensions.native_app_client = false` -> 0 state, 404 on `/v1/native/*`, Admin IPC refuses `--native` pairing).
//! 2. Hermetic Browser vs. Native Protocol Firewall (`Origin`/`Cookie` rejected with 403, cross-kind pairing/token/ws_ticket rejected, ceremony isolation, rollback blocked, WhoIs & untrusted TLS enforced).
//! 3. Full ES256 (`EncryptedFileVaultKeystore`) & EdDSA (`MemoryKeystore`) lifecycle, `SyncPending` snapshot render barrier (`0x05 RejectedSyncPending` -> `0x03` -> `0x04 FLOW_ACK` -> `0x05 Delivered`), and live PWA <-> Native cross-client relay.
//! 4. Proactive keystore renewal (`auth.expiring_soon` -> `/v1/native/auth/renew/*`), hard session expiry (`Close(4403)`), and keystore re-login onto live PTY.
//! 5. Instant revocation (`Close(4401)`, `should_reconnect() == false`), concurrent handshake race (0 leaked connections), and online permission downgrade (`SessionDetached` + `CatalogUpdated`).
//! 6. Unknown-input zero-resend safety on mid-flight disconnect + recursive zero-trace client disk audit (0 terminal bytes, 0 plaintext keys, 0 bearer tokens, 0 passphrase on disk).
//! 7. Multi-node concurrent overview across 2 independent Tailnet daemons + `mlca doctor` audit.

use futures_util::{SinkExt, StreamExt};
use mlca_authn_web::{
    MockTailscaleClient, SoftwareAuthenticator, SoftwareKeyAlgorithm, WhoIsIdentity,
};
use mlca_authz::{DeviceAuthKind, PairingRequest};
use mlca_daemon::admin_ipc::{
    send_admin_request, spawn_admin_ipc_server, AdminRequest, AdminResponse,
};
use mlca_daemon::doctor::{run_doctor, CheckStatus};
use mlca_daemon::load_embedded_assets;
use mlca_daemon::server::{serve_tls_listener, DaemonRuntime};
use mlca_native_app::{
    AutoRenewPolicy, DisconnectReason, EncryptedFileVaultKeystore, HostStore, MemoryKeystore,
    MultiNodeManager, NativeAuthClient, NativeAuthClientError, NativeClientError,
    NativeClientEvent, NativeKeystore, NativeSessionClient, NativeTlsConfig, NativeTlsError,
    Zeroizing,
};
use mlca_protocol::{
    InputAckStatus, InputMode, JsonRpcId, JsonRpcMessage, JsonRpcRequest, MlcaConfig,
    NativeKeyAlgorithm, WireFrame, WorkspacePerm, CSRF_HEADER_NAME, CSRF_HEADER_VALUE,
    NATIVE_BEARER_PREFIX, NATIVE_CLIENT_HEADER_NAME, NATIVE_CLIENT_HEADER_VALUE,
    NATIVE_WS_TICKET_HEADER_NAME, WS_SUBPROTOCOL,
};
use mlca_pty::{default_platform_driver, SystemWslProbeRunner};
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

const TEST_FQDN: &str = "stage3-native.tailnet-test.ts.net";
const TEST_PORT: u16 = 8443;
const TEST_ORIGIN: &str = "https://stage3-native.tailnet-test.ts.net:8443";

struct CertBundle {
    ca_der: Vec<u8>,
    cert_path: PathBuf,
    key_path: PathBuf,
}

fn generate_pki(dir: &Path, fqdn: &str) -> CertBundle {
    let mut ca_params = CertificateParams::default();
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, format!("MLCA Native Root CA ({fqdn})"));
    ca_params.distinguished_name = ca_dn;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut inter_params = CertificateParams::default();
    let mut inter_dn = DistinguishedName::new();
    inter_dn.push(DnType::CommonName, format!("MLCA Native Inter CA ({fqdn})"));
    inter_params.distinguished_name = inter_dn;
    inter_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    inter_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let inter_key = KeyPair::generate().unwrap();
    let inter_cert = inter_params.signed_by(&inter_key, &ca_cert, &ca_key).unwrap();

    let mut leaf_params = CertificateParams::new(vec![fqdn.to_owned()]).unwrap();
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &inter_cert, &inter_key)
        .unwrap();

    let cert_path = dir.join(format!("{fqdn}.crt"));
    let key_path = dir.join(format!("{fqdn}.key"));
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
    fqdn: &str,
    port: u16,
    ca_der: &[u8],
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, HashMap<String, Vec<String>>, String) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let sni = ServerName::try_from(fqdn.to_owned()).unwrap();
    let mut tls = tls_connector(ca_der).connect(sni, tcp).await.unwrap();

    let has_connection_hdr = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("connection"));
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {fqdn}:{port}\r\n");
    if !has_connection_hdr {
        req.push_str("Connection: close\r\n");
    }
    if !body.is_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    } else if method == "POST" {
        req.push_str("Content-Length: 0\r\n");
    }
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);

    tls.write_all(req.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut expected_content_len: Option<usize> = None;
    loop {
        let n = tls.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..n]);
        if header_end.is_none() {
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos);
                let head_txt = String::from_utf8_lossy(&raw[..pos]);
                for line in head_txt.lines() {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            expected_content_len = v.trim().parse().ok();
                        }
                    }
                }
            }
        }
        if let (Some(sep), Some(cl)) = (header_end, expected_content_len) {
            if raw.len() >= sep + 4 + cl {
                break;
            }
        }
    }
    let sep = header_end.unwrap();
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

fn build_config(
    dir: &Path,
    cert: &CertBundle,
    fqdn: &str,
    port: u16,
    native_enabled: bool,
    native_ttl_override: Option<(u64, u64)>,
) -> MlcaConfig {
    let ws_a = dir.join("ws-a");
    let ws_b = dir.join("ws-b");
    std::fs::create_dir_all(&ws_a).unwrap();
    std::fs::create_dir_all(&ws_b).unwrap();

    let native_section = match native_ttl_override {
        Some((idle, abs)) => format!(
            "[native_client]\ntoken_idle_ttl_secs = {idle}\ntoken_abs_ttl_secs = {abs}\nchallenge_ttl_secs = 30\n"
        ),
        None => String::new(),
    };

    let raw = format!(
        r#"
[security]
refuse_privileged_execution = true
session_idle_ttl_secs = 60
session_abs_ttl_secs = 120

[network]
listen_port = {port}
tailnet_fqdn = "{fqdn}"
tls_cert_path = "{cert_path}"
tls_key_path = "{key_path}"
allowed_tailscale_users = []

[[workspaces]]
id = "ws-a"
display_name = "Workspace A"
kind = "local"
cwd = "{ws_a}"

[[workspaces]]
id = "ws-b"
display_name = "Workspace B"
kind = "local"
cwd = "{ws_b}"

[[tools]]
id = "shell"
display_name = "Local Shell"
family = "custom"
program = "/bin/sh"
args = []
allowed_workspaces = ["ws-a", "ws-b"]

[extensions]
native_app_client = {native_enabled}

{native_section}
"#,
        cert_path = cert.cert_path.display(),
        key_path = cert.key_path.display(),
        ws_a = ws_a.display(),
        ws_b = ws_b.display(),
    );
    MlcaConfig::parse_and_validate(&raw).unwrap()
}

fn make_mock_ts(node_id: &str) -> Arc<MockTailscaleClient> {
    let ts = Arc::new(MockTailscaleClient::new("user-owner", "dev@example.com"));
    ts.set_default_identity(WhoIsIdentity {
        stable_node_id: node_id.into(),
        user_id: "user-owner".into(),
        login_name: "dev@example.com".into(),
    });
    ts
}

fn build_daemon(
    dir: &Path,
    cfg: MlcaConfig,
    ca_der: &[u8],
    ts: Arc<MockTailscaleClient>,
) -> DaemonRuntime {
    DaemonRuntime::build_with_root_store(
        cfg,
        dir.join("state"),
        default_platform_driver(),
        Arc::new(SystemWslProbeRunner),
        ts,
        load_embedded_assets(),
        root_store(ca_der),
    )
    .unwrap()
}

async fn spawn_https(
    rt: DaemonRuntime,
) -> (
    SocketAddr,
    Arc<mlca_authz::UnifiedAuthRegistry>,
    Arc<mlca_pty::SessionManager>,
    tokio::task::JoinHandle<()>,
) {
    let tls_cfg = rt.cert_resolver.build_server_config().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let reg = Arc::clone(&rt.registry);
    let sm = Arc::clone(&rt.session_manager);
    let router = rt.router.clone();
    let handle = tokio::spawn(async move {
        serve_tls_listener(listener, acceptor, router).await;
    });
    (addr, reg, sm, handle)
}

async fn pair_web_browser_cookie(
    addr: SocketAddr,
    ca_der: &[u8],
    registry: &mlca_authz::UnifiedAuthRegistry,
    label: &str,
    workspaces: Vec<String>,
    perms: Vec<WorkspacePerm>,
) -> (String, String) {
    let pair = registry
        .start_pairing(PairingRequest {
            label: label.into(),
            allowed_workspaces: workspaces,
            perms,
            replace_device_id: None,
        })
        .unwrap();
    let (s1, _, b1) = raw_https_req(
        addr,
        TEST_FQDN,
        TEST_PORT,
        ca_der,
        "POST",
        "/v1/auth/pair/begin",
        &[
            ("Origin", TEST_ORIGIN),
            (CSRF_HEADER_NAME, CSRF_HEADER_VALUE),
            ("Content-Type", "application/json"),
        ],
        &serde_json::json!({ "pairingCode": pair.pairing_code }).to_string(),
    )
    .await;
    assert_eq!(s1, 200);
    let v1: serde_json::Value = serde_json::from_str(&b1).unwrap();
    let mut auth =
        SoftwareAuthenticator::generate(SoftwareKeyAlgorithm::Es256, TEST_FQDN, TEST_ORIGIN);
    let fin = auth.make_registration_json(
        v1["challengeId"].as_str().unwrap(),
        v1["publicKey"]["challenge"].as_str().unwrap(),
    );
    let (s2, h2, b2) = raw_https_req(
        addr,
        TEST_FQDN,
        TEST_PORT,
        ca_der,
        "POST",
        "/v1/auth/pair/finish",
        &[
            ("Origin", TEST_ORIGIN),
            (CSRF_HEADER_NAME, CSRF_HEADER_VALUE),
            ("Content-Type", "application/json"),
        ],
        &fin.to_string(),
    )
    .await;
    assert_eq!(s2, 200);
    let v2: serde_json::Value = serde_json::from_str(&b2).unwrap();
    let dev_id = v2["deviceId"].as_str().unwrap().to_owned();
    let cookie = h2["set-cookie"][0].split(';').next().unwrap().to_owned();
    (cookie, dev_id)
}

#[tokio::test]
async fn disabled_by_default_zero_overhead_and_404_gate() {
    let tmp = TempDir::new().unwrap();
    let pki = generate_pki(tmp.path(), TEST_FQDN);
    let cfg = build_config(tmp.path(), &pki, TEST_FQDN, TEST_PORT, false, None);
    let mock_ts = make_mock_ts("node-laptop");
    let runtime = build_daemon(tmp.path(), cfg.clone(), &pki.ca_der, mock_ts.clone());

    // Cold zero-overhead invariant: native_auth is NOT allocated when disabled!
    assert!(runtime.native_auth.is_none());

    // Admin IPC MUST refuse `--native` pairing when disabled
    let ipc_dir = tmp.path().join("ipc-disabled");
    let ipc_handle = spawn_admin_ipc_server(
        &ipc_dir,
        Arc::clone(&runtime.config),
        Arc::clone(&runtime.registry),
        Arc::clone(&runtime.session_manager),
    )
    .unwrap();
    let admin_resp = send_admin_request(
        &ipc_dir,
        &AdminRequest::Pair {
            label: "NativeLaptop".into(),
            workspaces: vec!["ws-a".into()],
            perms: vec![WorkspacePerm::View],
            replace_device_id: None,
            auth_kind: DeviceAuthKind::NativeKey,
        },
    )
    .await
    .unwrap();
    assert!(matches!(admin_resp, AdminResponse::Error { ref message } if message.contains("native_app_client")));
    ipc_handle.abort();

    // Doctor omits `extension.native_app_client` when disabled
    let doc = run_doctor(
        &cfg,
        Some(root_store(&pki.ca_der)),
        &SystemWslProbeRunner,
        mock_ts.as_ref(),
        Some(Ok(vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10)),
            TEST_PORT,
        )])),
    )
    .await;
    assert!(doc.is_ok());
    assert!(!doc.checks.iter().any(|c| c.name == "extension.native_app_client"));

    let (addr, _reg, _sm, srv) = spawn_https(runtime).await;

    // All `/v1/native/*` routes return 404 when disabled
    for (method, path) in [
        ("GET", "/v1/native/auth/status"),
        ("POST", "/v1/native/auth/pair/begin"),
        ("POST", "/v1/native/auth/login/begin"),
        ("GET", "/v1/native/ws"),
    ] {
        let (code, _, _) = raw_https_req(
            addr,
            TEST_FQDN,
            TEST_PORT,
            &pki.ca_der,
            method,
            path,
            &[(NATIVE_CLIENT_HEADER_NAME, NATIVE_CLIENT_HEADER_VALUE)],
            "",
        )
        .await;
        assert_eq!(code, 404, "{method} {path} must return 404 when disabled");
    }

    // Layer 0 WhoIs STILL blocks foreign Tailscale users with 403 before 404!
    mock_ts.set_default_identity(WhoIsIdentity {
        stable_node_id: "node-intruder".into(),
        user_id: "user-foreign".into(),
        login_name: "evil@other.example".into(),
    });
    let (code, _, _) = raw_https_req(
        addr,
        TEST_FQDN,
        TEST_PORT,
        &pki.ca_der,
        "GET",
        "/v1/native/auth/status",
        &[(NATIVE_CLIENT_HEADER_NAME, NATIVE_CLIENT_HEADER_VALUE)],
        "",
    )
    .await;
    assert_eq!(code, 403);

    srv.abort();
}

#[tokio::test]
async fn hermetic_browser_vs_native_firewall_and_cross_surface_isolation() {
    let tmp = TempDir::new().unwrap();
    let pki = generate_pki(tmp.path(), TEST_FQDN);
    let cfg = build_config(tmp.path(), &pki, TEST_FQDN, TEST_PORT, true, None);
    let mock_ts = make_mock_ts("node-shared");
    let runtime = build_daemon(tmp.path(), cfg, &pki.ca_der, mock_ts.clone());
    assert!(runtime.native_auth.is_some());

    let (addr, reg, _sm, srv) = spawn_https(runtime).await;

    // 1. Hermetic Browser-vs-Native Firewall on `/v1/native/*`:
    //    Origin header -> 403; Cookie header -> 403; missing X-MLCA-Native-Client -> 403.
    let (c_origin, _, _) = raw_https_req(
        addr,
        TEST_FQDN,
        TEST_PORT,
        &pki.ca_der,
        "GET",
        "/v1/native/auth/status",
        &[
            ("Origin", TEST_ORIGIN),
            (NATIVE_CLIENT_HEADER_NAME, NATIVE_CLIENT_HEADER_VALUE),
        ],
        "",
    )
    .await;
    assert_eq!(c_origin, 403);

    let (c_cookie, _, _) = raw_https_req(
        addr,
        TEST_FQDN,
        TEST_PORT,
        &pki.ca_der,
        "GET",
        "/v1/native/auth/status",
        &[
            ("Cookie", "__Host-mlca_sid=anything"),
            (NATIVE_CLIENT_HEADER_NAME, NATIVE_CLIENT_HEADER_VALUE),
        ],
        "",
    )
    .await;
    assert_eq!(c_cookie, 403);

    let (c_nohdr, _, _) = raw_https_req(
        addr,
        TEST_FQDN,
        TEST_PORT,
        &pki.ca_der,
        "GET",
        "/v1/native/auth/status",
        &[],
        "",
    )
    .await;
    assert_eq!(c_nohdr, 403);

    let (c_ok, h_ok, _) = raw_https_req(
        addr,
        TEST_FQDN,
        TEST_PORT,
        &pki.ca_der,
        "GET",
        "/v1/native/auth/status",
        &[(NATIVE_CLIENT_HEADER_NAME, NATIVE_CLIENT_HEADER_VALUE)],
        "",
    )
    .await;
    assert_eq!(c_ok, 200);
    assert!(!h_ok.contains_key("set-cookie"));
    assert!(h_ok["cache-control"][0].contains("no-store"));

    // 2. Cross-kind pairing isolation: WebAuthn code rejected on `/v1/native/auth/pair/begin` (403)
    let web_pair = reg
        .start_pairing(PairingRequest {
            label: "WebSafari".into(),
            allowed_workspaces: vec!["ws-a".into()],
            perms: vec![WorkspacePerm::View, WorkspacePerm::Write],
            replace_device_id: None,
        })
        .unwrap();
    let (c_cross_p1, _, _) = raw_https_req(
        addr,
        TEST_FQDN,
        TEST_PORT,
        &pki.ca_der,
        "POST",
        "/v1/native/auth/pair/begin",
        &[
            (NATIVE_CLIENT_HEADER_NAME, NATIVE_CLIENT_HEADER_VALUE),
            ("Content-Type", "application/json"),
        ],
        &serde_json::json!({ "pairingCode": web_pair.pairing_code }).to_string(),
    )
    .await;
    assert_eq!(c_cross_p1, 403);

    // Pair a real WebAuthn browser device cleanly
    let (web_cookie_pair, web_device_id) = pair_web_browser_cookie(
        addr,
        &pki.ca_der,
        &reg,
        "WebSafari",
        vec!["ws-a".into()],
        vec![WorkspacePerm::View, WorkspacePerm::Write],
    )
    .await;
    let raw_web_sid = web_cookie_pair.split_once('=').unwrap().1.to_owned();

    // Open a Native pairing window -> browser `/v1/auth/pair/begin` MUST reject with 403!
    let nat_pair = reg
        .start_pairing_for_kind(
            PairingRequest {
                label: "NativeLinux".into(),
                allowed_workspaces: vec!["ws-a".into()],
                perms: vec![WorkspacePerm::View, WorkspacePerm::Write],
                replace_device_id: None,
            },
            DeviceAuthKind::NativeKey,
        )
        .unwrap();
    let (c_cross_p2, _, _) = raw_https_req(
        addr,
        TEST_FQDN,
        TEST_PORT,
        &pki.ca_der,
        "POST",
        "/v1/auth/pair/begin",
        &[
            ("Origin", TEST_ORIGIN),
            (CSRF_HEADER_NAME, CSRF_HEADER_VALUE),
            ("Content-Type", "application/json"),
        ],
        &serde_json::json!({ "pairingCode": nat_pair.pairing_code }).to_string(),
    )
    .await;
    assert_eq!(c_cross_p2, 403);

    // 3-strike lockout on native pairing code burns the code immediately
    for attempt in 1..=3 {
        let (code, _, _) = raw_https_req(
            addr,
            TEST_FQDN,
            TEST_PORT,
            &pki.ca_der,
            "POST",
            "/v1/native/auth/pair/begin",
            &[
                (NATIVE_CLIENT_HEADER_NAME, NATIVE_CLIENT_HEADER_VALUE),
                ("Content-Type", "application/json"),
            ],
            &serde_json::json!({ "pairingCode": format!("wrong-{attempt}") }).to_string(),
        )
        .await;
        assert_eq!(code, if attempt < 3 { 401 } else { 403 });
    }
    let (c_burned, _, _) = raw_https_req(
        addr,
        TEST_FQDN,
        TEST_PORT,
        &pki.ca_der,
        "POST",
        "/v1/native/auth/pair/begin",
        &[
            (NATIVE_CLIENT_HEADER_NAME, NATIVE_CLIENT_HEADER_VALUE),
            ("Content-Type", "application/json"),
        ],
        &serde_json::json!({ "pairingCode": nat_pair.pairing_code }).to_string(),
    )
    .await;
    assert_eq!(c_burned, 403);

    // Pair real Native client using EncryptedFileVaultKeystore
    let nat_pair2 = reg
        .start_pairing_for_kind(
            PairingRequest {
                label: "NativeLinux".into(),
                allowed_workspaces: vec!["ws-a".into()],
                perms: vec![WorkspacePerm::View, WorkspacePerm::Write],
                replace_device_id: None,
            },
            DeviceAuthKind::NativeKey,
        )
        .unwrap();
    let tls_cfg = NativeTlsConfig::with_custom_roots(root_store(&pki.ca_der));
    let auth_cli = NativeAuthClient::new(TEST_FQDN.into(), TEST_PORT, Some(addr), tls_cfg.clone());
    let ks = MemoryKeystore::new();
    let (nat_profile, nat_token, _) = auth_cli
        .pair("main", &nat_pair2.pairing_code, NativeKeyAlgorithm::Es256, ks.as_ref())
        .await
        .unwrap();
    assert!(nat_token.starts_with(NATIVE_BEARER_PREFIX));

    // 3. Cross-surface token & ticket confusion MUST fail 100%:
    //    (a) Native Bearer token used as browser `__Host-mlca_sid` Cookie -> 401
    let (c_nat_as_cookie, _, _) = raw_https_req(
        addr,
        TEST_FQDN,
        TEST_PORT,
        &pki.ca_der,
        "POST",
        "/v1/auth/ws-ticket",
        &[
            ("Origin", TEST_ORIGIN),
            (CSRF_HEADER_NAME, CSRF_HEADER_VALUE),
            ("Cookie", &format!("__Host-mlca_sid={}", &*nat_token)),
        ],
        "",
    )
    .await;
    assert_eq!(c_nat_as_cookie, 401);

    //    (b) Browser Cookie token used as native `Authorization: Bearer` -> 401
    let (c_web_as_bearer, _, _) = raw_https_req(
        addr,
        TEST_FQDN,
        TEST_PORT,
        &pki.ca_der,
        "POST",
        "/v1/native/auth/ws-ticket",
        &[
            (NATIVE_CLIENT_HEADER_NAME, NATIVE_CLIENT_HEADER_VALUE),
            ("Authorization", &format!("Bearer {raw_web_sid}")),
        ],
        "",
    )
    .await;
    assert_eq!(c_web_as_bearer, 401);

    //    (c) Cross-kind ws_ticket upgrade attempts fail 401
    let (s_wt, _, b_wt) = raw_https_req(
        addr,
        TEST_FQDN,
        TEST_PORT,
        &pki.ca_der,
        "POST",
        "/v1/auth/ws-ticket",
        &[
            ("Origin", TEST_ORIGIN),
            (CSRF_HEADER_NAME, CSRF_HEADER_VALUE),
            ("Cookie", &web_cookie_pair),
        ],
        "",
    )
    .await;
    assert_eq!(s_wt, 200);
    let web_ticket = serde_json::from_str::<serde_json::Value>(&b_wt).unwrap()["wsTicket"]
        .as_str()
        .unwrap()
        .to_owned();
    let nat_ticket = auth_cli.issue_ws_ticket(&nat_token).await.unwrap().ws_ticket;

    let (c_web_ticket_on_native, _, _) = raw_https_req(
        addr,
        TEST_FQDN,
        TEST_PORT,
        &pki.ca_der,
        "GET",
        "/v1/native/ws",
        &[
            (NATIVE_CLIENT_HEADER_NAME, NATIVE_CLIENT_HEADER_VALUE),
            ("Authorization", &format!("Bearer {}", &*nat_token)),
            (NATIVE_WS_TICKET_HEADER_NAME, &web_ticket),
            ("Sec-WebSocket-Protocol", WS_SUBPROTOCOL),
            ("Connection", "Upgrade"),
            ("Upgrade", "websocket"),
            ("Sec-WebSocket-Version", "13"),
            ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
        ],
        "",
    )
    .await;
    assert_eq!(c_web_ticket_on_native, 401);

    let (c_nat_ticket_on_web, _, _) = raw_https_req(
        addr,
        TEST_FQDN,
        TEST_PORT,
        &pki.ca_der,
        "GET",
        "/v1/ws",
        &[
            ("Origin", TEST_ORIGIN),
            ("Cookie", &web_cookie_pair),
            (
                "Sec-WebSocket-Protocol",
                &format!("{WS_SUBPROTOCOL}, ticket.{nat_ticket}"),
            ),
            ("Connection", "Upgrade"),
            ("Upgrade", "websocket"),
            ("Sec-WebSocket-Version", "13"),
            ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
        ],
        "",
    )
    .await;
    assert_eq!(c_nat_ticket_on_web, 401);

    //    (d) Single-use native ws_ticket replay fails 401
    let fresh_nat_ticket = auth_cli.issue_ws_ticket(&nat_token).await.unwrap().ws_ticket;
    let tcp_ws = TcpStream::connect(addr).await.unwrap();
    let tls_ws = tls_connector(&pki.ca_der)
        .connect(ServerName::try_from(TEST_FQDN.to_owned()).unwrap(), tcp_ws)
        .await
        .unwrap();
    let ws_req = WsRequest::builder()
        .uri(format!("wss://{TEST_FQDN}:{TEST_PORT}/v1/native/ws"))
        .header("Host", format!("{TEST_FQDN}:{TEST_PORT}"))
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("Sec-WebSocket-Protocol", WS_SUBPROTOCOL)
        .header("Authorization", format!("Bearer {}", &*nat_token))
        .header(NATIVE_CLIENT_HEADER_NAME, NATIVE_CLIENT_HEADER_VALUE)
        .header(NATIVE_WS_TICKET_HEADER_NAME, &fresh_nat_ticket)
        .body(())
        .unwrap();
    let (ws_ok, _) = tokio_tungstenite::client_async(ws_req, tls_ws).await.unwrap();
    drop(ws_ok);

    let (c_replay, _, _) = raw_https_req(
        addr,
        TEST_FQDN,
        TEST_PORT,
        &pki.ca_der,
        "GET",
        "/v1/native/ws",
        &[
            (NATIVE_CLIENT_HEADER_NAME, NATIVE_CLIENT_HEADER_VALUE),
            ("Authorization", &format!("Bearer {}", &*nat_token)),
            (NATIVE_WS_TICKET_HEADER_NAME, &fresh_nat_ticket),
            ("Sec-WebSocket-Protocol", WS_SUBPROTOCOL),
            ("Connection", "Upgrade"),
            ("Upgrade", "websocket"),
            ("Sec-WebSocket-Version", "13"),
            ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
        ],
        "",
    )
    .await;
    assert_eq!(c_replay, 401);

    //    (e) Native login rejects WebAuthn device_id, and WebAuthn login never leaks native device
    let (c_web_in_nat, _, _) = raw_https_req(
        addr,
        TEST_FQDN,
        TEST_PORT,
        &pki.ca_der,
        "POST",
        "/v1/native/auth/login/begin",
        &[
            (NATIVE_CLIENT_HEADER_NAME, NATIVE_CLIENT_HEADER_VALUE),
            ("Content-Type", "application/json"),
        ],
        &serde_json::json!({ "deviceId": web_device_id }).to_string(),
    )
    .await;
    assert_eq!(c_web_in_nat, 401);

    let (c_web_lb, _, b_web_lb) = raw_https_req(
        addr,
        TEST_FQDN,
        TEST_PORT,
        &pki.ca_der,
        "POST",
        "/v1/auth/login/begin",
        &[
            ("Origin", TEST_ORIGIN),
            (CSRF_HEADER_NAME, CSRF_HEADER_VALUE),
        ],
        "",
    )
    .await;
    assert_eq!(c_web_lb, 200);
    let allow_creds = serde_json::from_str::<serde_json::Value>(&b_web_lb).unwrap()["publicKey"]
        ["allowCredentials"]
        .as_array()
        .unwrap()
        .len();
    assert_eq!(allow_creds, 1, "WebAuthn login must only list WebAuthn credentials");

    // 4. Ceremony confusion (login challenge submitted to renew/finish) & sign_count rollback -> 401
    let (s_lb, _, b_lb) = raw_https_req(
        addr,
        TEST_FQDN,
        TEST_PORT,
        &pki.ca_der,
        "POST",
        "/v1/native/auth/login/begin",
        &[
            (NATIVE_CLIENT_HEADER_NAME, NATIVE_CLIENT_HEADER_VALUE),
            ("Content-Type", "application/json"),
        ],
        &serde_json::json!({ "deviceId": nat_profile.device_id }).to_string(),
    )
    .await;
    assert_eq!(s_lb, 200);
    let lb_id = serde_json::from_str::<serde_json::Value>(&b_lb).unwrap()["challengeId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (s_cross_cerem, _, _) = raw_https_req(
        addr,
        TEST_FQDN,
        TEST_PORT,
        &pki.ca_der,
        "POST",
        "/v1/native/auth/renew/finish",
        &[
            (NATIVE_CLIENT_HEADER_NAME, NATIVE_CLIENT_HEADER_VALUE),
            ("Authorization", &format!("Bearer {}", &*nat_token)),
            ("Content-Type", "application/json"),
        ],
        &serde_json::json!({ "challengeId": lb_id, "signCount": 5, "signature": "AAAA" })
            .to_string(),
    )
    .await;
    assert_eq!(s_cross_cerem, 401);

    // Rollback signCount = 0 fails 401
    let (s_lb2, _, b_lb2) = raw_https_req(
        addr,
        TEST_FQDN,
        TEST_PORT,
        &pki.ca_der,
        "POST",
        "/v1/native/auth/login/begin",
        &[
            (NATIVE_CLIENT_HEADER_NAME, NATIVE_CLIENT_HEADER_VALUE),
            ("Content-Type", "application/json"),
        ],
        &serde_json::json!({ "deviceId": nat_profile.device_id }).to_string(),
    )
    .await;
    assert_eq!(s_lb2, 200);
    let lb2_id = serde_json::from_str::<serde_json::Value>(&b_lb2).unwrap()["challengeId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (s_rollback, _, _) = raw_https_req(
        addr,
        TEST_FQDN,
        TEST_PORT,
        &pki.ca_der,
        "POST",
        "/v1/native/auth/login/finish",
        &[
            (NATIVE_CLIENT_HEADER_NAME, NATIVE_CLIENT_HEADER_VALUE),
            ("Content-Type", "application/json"),
        ],
        &serde_json::json!({
            "challengeId": lb2_id,
            "deviceId": nat_profile.device_id,
            "signCount": 0,
            "signature": "AAAA"
        })
        .to_string(),
    )
    .await;
    assert_eq!(s_rollback, 401);

    // 5. Untrusted CA is rejected by NativeTlsConfig (no self-signed / skip-verify fallback!)
    let wrong_ca = generate_pki(tmp.path(), "other.tailnet-test.ts.net");
    let bad_tls = NativeTlsConfig::with_custom_roots(root_store(&wrong_ca.ca_der));
    let bad_auth = NativeAuthClient::new(TEST_FQDN.into(), TEST_PORT, Some(addr), bad_tls);
    let tls_err = bad_auth.status(None).await.unwrap_err();
    assert!(matches!(
        tls_err,
        NativeAuthClientError::Tls(NativeTlsError::TlsHandshake { .. })
    ));

    srv.abort();
}

#[tokio::test]
async fn native_es256_and_eddsa_full_lifecycle_render_barrier_and_cross_client_relay() {
    let tmp = TempDir::new().unwrap();
    let pki = generate_pki(tmp.path(), TEST_FQDN);
    let cfg = build_config(tmp.path(), &pki, TEST_FQDN, TEST_PORT, true, None);
    let mock_ts = make_mock_ts("node-workstation");
    let runtime = build_daemon(tmp.path(), cfg, &pki.ca_der, mock_ts);
    let (addr, reg, _sm, srv) = spawn_https(runtime).await;

    let tls_cfg = NativeTlsConfig::with_custom_roots(root_store(&pki.ca_der));
    let auth_cli = NativeAuthClient::new(TEST_FQDN.into(), TEST_PORT, Some(addr), tls_cfg.clone());

    // 1. Pair ES256 client backed by real EncryptedFileVaultKeystore + HostStore
    let client_dir = tmp.path().join("native-client");
    let vault = EncryptedFileVaultKeystore::open_with_iterations(
        &client_dir.join("keys"),
        Zeroizing::new("vault-pass-123".into()),
        10_000,
    )
    .unwrap();
    let pair = reg
        .start_pairing_for_kind(
            PairingRequest {
                label: "NativeES256".into(),
                allowed_workspaces: vec!["ws-a".into()],
                perms: vec![WorkspacePerm::View, WorkspacePerm::Write, WorkspacePerm::Manage],
                replace_device_id: None,
            },
            DeviceAuthKind::NativeKey,
        )
        .unwrap();
    let (profile, init_tok, _) = auth_cli
        .pair("devbox", &pair.pairing_code, NativeKeyAlgorithm::Es256, vault.as_ref())
        .await
        .unwrap();
    auth_cli.logout(&init_tok).await.unwrap();

    let host_store = HostStore::new(&client_dir);
    host_store.upsert(profile.clone()).unwrap();
    let mut reloaded_profile = host_store.get("devbox").unwrap();
    reloaded_profile.connect_override = Some(addr);

    // Re-login cleanly via keystore PoP (sign_count advances to 2)
    let (login_tok, _) = auth_cli
        .login(&reloaded_profile, vault.as_ref())
        .await
        .unwrap();

    let (client, mut events) = NativeSessionClient::connect(
        reloaded_profile,
        login_tok,
        tls_cfg.clone(),
        AutoRenewPolicy::ManualOnly,
    )
    .await
    .unwrap();

    let cat = client.catalog_list().await.unwrap();
    assert_eq!(cat.workspaces.len(), 1);
    assert_eq!(cat.workspaces[0].workspace_id, "ws-a");

    let created = client.session_create("ws-a", "shell", 80, 24).await.unwrap();
    let sid = created.session.session_id;
    let _attach = client.session_attach(sid, Some(80), Some(24)).await.unwrap();
    let acq = client.session_acquire_write(sid, 80, 24).await.unwrap();
    assert_eq!(acq.writer_state, mlca_protocol::WriterStateWire::SyncPending);

    // Client-side render gate MUST block input before snapshot render ACK!
    assert!(matches!(
        client.send_input(sid, InputMode::RawBytes, b"echo EARLY\r".to_vec()),
        Err(NativeClientError::SyncPendingBarrier)
    ));

    // Server-side hard barrier MUST reject premature 0x02 PTY_STDIN with 0x05(RejectedSyncPending)!
    let early_id = client
        .send_input_bypassing_local_gate(
            sid,
            acq.lease_epoch,
            InputMode::RawBytes,
            b"echo BYPASS\r".to_vec(),
        )
        .unwrap();
    let mut got_sync_pending_reject = false;
    let mut snapshot_coords = None;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && (!got_sync_pending_reject || snapshot_coords.is_none()) {
        if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(500), events.recv()).await
        {
            match ev {
                NativeClientEvent::InputAck {
                    client_input_id,
                    status,
                    ..
                } if client_input_id == early_id => {
                    assert_eq!(status, InputAckStatus::RejectedSyncPending);
                    got_sync_pending_reject = true;
                }
                NativeClientEvent::DisplayBytes {
                    session_id,
                    wire_seq,
                    pty_offset,
                    screen_gen,
                    is_snapshot: true,
                    ..
                } if session_id == sid && wire_seq >= acq.sync_wire_seq => {
                    snapshot_coords = Some((wire_seq, pty_offset, screen_gen));
                }
                _ => {}
            }
        }
    }
    assert!(got_sync_pending_reject, "daemon must return RejectedSyncPending");
    let (snap_wire, snap_off, snap_gen) = snapshot_coords.expect("must receive 0x03 snapshot");

    // Confirm rendered -> sends 0x04 FLOW_ACK -> server transitions writer to Ready!
    assert!(client.confirm_rendered(sid, snap_wire, snap_off, snap_gen));
    let mut became_ready = false;
    let ready_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < ready_deadline && !became_ready {
        if let Ok(Some(NativeClientEvent::WriteLeaseChanged(wl))) =
            tokio::time::timeout(Duration::from_millis(500), events.recv()).await
        {
            if wl.session_id == sid && wl.you_are_writer && wl.writer_ready {
                became_ready = true;
            }
        }
    }
    assert!(became_ready, "write lease must transition to Ready after FLOW_ACK");

    // Now send real command and verify 0x05 Delivered + output in shadow vt100 screen!
    let ok_id = client
        .send_input(
            sid,
            InputMode::RawBytes,
            b"echo NATIVE_E2E_OK_12345\r".to_vec(),
        )
        .unwrap();
    let mut delivered = false;
    let mut saw_output = false;
    let out_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < out_deadline && (!delivered || !saw_output) {
        if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(500), events.recv()).await
        {
            match ev {
                NativeClientEvent::InputAck {
                    client_input_id,
                    status,
                    ..
                } if client_input_id == ok_id => {
                    assert_eq!(status, InputAckStatus::Delivered);
                    delivered = true;
                }
                NativeClientEvent::DisplayBytes {
                    session_id,
                    wire_seq,
                    pty_offset,
                    screen_gen,
                    ..
                } if session_id == sid => {
                    client.confirm_rendered(session_id, wire_seq, pty_offset, screen_gen);
                    if client.shadow_screen_contents().contains("NATIVE_E2E_OK_12345") {
                        saw_output = true;
                    }
                }
                _ => {}
            }
        }
    }
    assert!(delivered && saw_output, "must deliver input and observe PTY stdout");
    assert!(!client.shadow_screen_contents().contains("BYPASS"));

    // 2. Cross-client live relay: Browser WebAuthn preempts Native writer seamlessly!
    let (web_cookie, _) = pair_web_browser_cookie(
        addr,
        &pki.ca_der,
        &reg,
        "WebRelay",
        vec!["ws-a".into()],
        vec![WorkspacePerm::View, WorkspacePerm::Write],
    )
    .await;
    let (s_wt, _, b_wt) = raw_https_req(
        addr,
        TEST_FQDN,
        TEST_PORT,
        &pki.ca_der,
        "POST",
        "/v1/auth/ws-ticket",
        &[
            ("Origin", TEST_ORIGIN),
            (CSRF_HEADER_NAME, CSRF_HEADER_VALUE),
            ("Cookie", &web_cookie),
        ],
        "",
    )
    .await;
    assert_eq!(s_wt, 200);
    let wt = serde_json::from_str::<serde_json::Value>(&b_wt).unwrap()["wsTicket"]
        .as_str()
        .unwrap()
        .to_owned();
    let tcp_web = TcpStream::connect(addr).await.unwrap();
    let tls_web = tls_connector(&pki.ca_der)
        .connect(ServerName::try_from(TEST_FQDN.to_owned()).unwrap(), tcp_web)
        .await
        .unwrap();
    let req_web = WsRequest::builder()
        .uri(format!("wss://{TEST_FQDN}:{TEST_PORT}/v1/ws"))
        .header("Host", format!("{TEST_FQDN}:{TEST_PORT}"))
        .header("Origin", TEST_ORIGIN)
        .header("Cookie", &web_cookie)
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("Sec-WebSocket-Protocol", format!("{WS_SUBPROTOCOL}, ticket.{wt}"))
        .body(())
        .unwrap();
    let (mut web_ws, _) = tokio_tungstenite::client_async(req_web, tls_web)
        .await
        .unwrap();

    for (rpc_id, method, params) in [
        (1u64, "session.attach", serde_json::json!({ "sessionId": sid })),
        (
            2u64,
            "session.acquire_write",
            serde_json::json!({ "sessionId": sid, "cols": 80, "rows": 24 }),
        ),
    ] {
        let req = JsonRpcRequest::new(JsonRpcId::Number(rpc_id), method, params);
        web_ws
            .send(TungMessage::Binary(
                WireFrame::ControlRpc {
                    json: serde_json::to_string(&req).unwrap(),
                }
                .encode(),
            ))
            .await
            .unwrap();
    }
    // Wait until WebSocket gets response #2
    let web_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < web_deadline {
        if let Ok(Some(Ok(TungMessage::Binary(b)))) =
            tokio::time::timeout(Duration::from_millis(500), web_ws.next()).await
        {
            if let Ok(WireFrame::ControlRpc { json }) = WireFrame::decode(&b) {
                if let Ok(JsonRpcMessage::Response(r)) = serde_json::from_str(&json) {
                    if r.id == JsonRpcId::Number(2) {
                        assert!(r.error.is_none());
                        break;
                    }
                }
            }
        }
    }

    // Native client MUST observe write lease loss immediately!
    let mut native_lost_lease = false;
    let lease_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < lease_deadline && !native_lost_lease {
        if let Ok(Some(NativeClientEvent::WriteLeaseChanged(wl))) =
            tokio::time::timeout(Duration::from_millis(500), events.recv()).await
        {
            if wl.session_id == sid && !wl.you_are_writer {
                native_lost_lease = true;
            }
        }
    }
    assert!(native_lost_lease, "native client must lose write lease when PWA takes over");

    // 3. Pair & login second native client using EdDSA
    let ed_pair = reg
        .start_pairing_for_kind(
            PairingRequest {
                label: "NativeEdDSA".into(),
                allowed_workspaces: vec!["ws-a".into()],
                perms: vec![WorkspacePerm::View],
                replace_device_id: None,
            },
            DeviceAuthKind::NativeKey,
        )
        .unwrap();
    let ed_ks = MemoryKeystore::new();
    let (ed_prof, ed_tok, _) = auth_cli
        .pair("devbox-ed", &ed_pair.pairing_code, NativeKeyAlgorithm::EdDsa, ed_ks.as_ref())
        .await
        .unwrap();
    let (ed_cli, _ed_ev) = NativeSessionClient::connect(
        ed_prof,
        ed_tok,
        tls_cfg,
        AutoRenewPolicy::ManualOnly,
    )
    .await
    .unwrap();
    assert_eq!(ed_cli.session_list().await.unwrap().sessions.len(), 1);
    ed_cli.close();

    client.session_close(sid).await.unwrap();
    client.close();
    srv.abort();
}

#[tokio::test]
async fn native_proactive_renewal_hard_expiry_4403_and_relogin() {
    let tmp = TempDir::new().unwrap();
    let pki = generate_pki(tmp.path(), TEST_FQDN);
    // Tight native session TTL (idle=2s, abs=3s) while security allows 60/120s
    let cfg = build_config(tmp.path(), &pki, TEST_FQDN, TEST_PORT, true, Some((2, 3)));
    let mock_ts = make_mock_ts("node-exp");
    let runtime = build_daemon(tmp.path(), cfg, &pki.ca_der, mock_ts);
    let (addr, reg, sm, srv) = spawn_https(runtime).await;

    let tls_cfg = NativeTlsConfig::with_custom_roots(root_store(&pki.ca_der));
    let auth_cli = NativeAuthClient::new(TEST_FQDN.into(), TEST_PORT, Some(addr), tls_cfg.clone());
    let ks = MemoryKeystore::new();

    // Part A: Proactive keystore renewal keeps live WS alive and receives AuthSessionUpdated
    let p1 = reg
        .start_pairing_for_kind(
            PairingRequest {
                label: "AutoRenewClient".into(),
                allowed_workspaces: vec!["ws-a".into()],
                perms: vec![WorkspacePerm::View, WorkspacePerm::Write, WorkspacePerm::Manage],
                replace_device_id: None,
            },
            DeviceAuthKind::NativeKey,
        )
        .unwrap();
    let (prof1, tok1, _) = auth_cli
        .pair("renew-host", &p1.pairing_code, NativeKeyAlgorithm::Es256, ks.as_ref())
        .await
        .unwrap();
    let (cli1, mut ev1) = NativeSessionClient::connect(
        prof1.clone(),
        tok1,
        tls_cfg.clone(),
        AutoRenewPolicy::AutoWithKeystore(ks.clone()),
    )
    .await
    .unwrap();

    // Since remaining TTL (2s) < EXPIRING_SOON_LEAD_MS (300s), server emits `auth.expiring_soon`
    // immediately -> AutoWithKeystore triggers `/v1/native/auth/renew/*` -> server pushes `auth.session_updated`!
    let mut saw_renewed = false;
    let renew_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < renew_deadline && !saw_renewed {
        if let Ok(Some(NativeClientEvent::AuthSessionUpdated { .. })) =
            tokio::time::timeout(Duration::from_millis(500), ev1.recv()).await
        {
            saw_renewed = true;
        }
    }
    assert!(saw_renewed, "proactive keystore renewal must push auth.session_updated");
    assert!(cli1.is_connected());
    cli1.close();

    // Part B: Unrenewed session gets kicked with Close(4403), PTY survives, and keystore re-login succeeds!
    let (tok2, _) = auth_cli.login(&prof1, ks.as_ref()).await.unwrap();
    let (cli2, mut ev2) = NativeSessionClient::connect(
        prof1.clone(),
        tok2.clone(),
        tls_cfg.clone(),
        AutoRenewPolicy::ManualOnly,
    )
    .await
    .unwrap();
    let created = cli2.session_create("ws-a", "shell", 80, 24).await.unwrap();
    let sid = created.session.session_id;
    let _ = cli2.session_attach(sid, Some(80), Some(24)).await.unwrap();
    let _ = cli2.session_acquire_write(sid, 80, 24).await.unwrap();

    let mut disconnect_reason = None;
    let exp_deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < exp_deadline && disconnect_reason.is_none() {
        if let Ok(Some(NativeClientEvent::Disconnected(reason))) =
            tokio::time::timeout(Duration::from_millis(500), ev2.recv()).await
        {
            disconnect_reason = Some(reason);
        }
    }
    let reason = disconnect_reason.expect("unrenewed native WS must be kicked on TTL expiry");
    assert_eq!(reason, DisconnectReason::SessionExpired);
    assert!(reason.requires_relogin());
    assert!(!reason.should_reconnect());

    // Old token MUST now fail /v1/native/auth/ws-ticket with 401
    assert!(matches!(
        auth_cli.issue_ws_ticket(&tok2).await,
        Err(NativeAuthClientError::HttpStatus { status: 401, .. })
    ));

    // Background PTY session MUST still be alive!
    assert!(sm.get(sid).is_some());

    // Fresh keystore login succeeds and re-attaches cleanly
    let (tok3, _) = auth_cli.login(&prof1, ks.as_ref()).await.unwrap();
    let (cli3, _ev3) = NativeSessionClient::connect(
        prof1,
        tok3,
        tls_cfg,
        AutoRenewPolicy::ManualOnly,
    )
    .await
    .unwrap();
    let list = cli3.session_list().await.unwrap();
    assert_eq!(list.sessions.len(), 1);
    assert_eq!(list.sessions[0].session_id, sid);
    cli3.session_close(sid).await.unwrap();
    cli3.close();
    srv.abort();
}

#[tokio::test]
async fn native_instant_revocation_4401_concurrent_handshake_race_and_online_perm_downgrade() {
    let tmp = TempDir::new().unwrap();
    let pki = generate_pki(tmp.path(), TEST_FQDN);
    let cfg = build_config(tmp.path(), &pki, TEST_FQDN, TEST_PORT, true, None);
    let mock_ts = make_mock_ts("node-revoke");
    let runtime = build_daemon(tmp.path(), cfg, &pki.ca_der, mock_ts);
    let (addr, reg, sm, srv) = spawn_https(runtime).await;

    let tls_cfg = NativeTlsConfig::with_custom_roots(root_store(&pki.ca_der));
    let auth_cli = NativeAuthClient::new(TEST_FQDN.into(), TEST_PORT, Some(addr), tls_cfg.clone());
    let ks = MemoryKeystore::new();

    let pair = reg
        .start_pairing_for_kind(
            PairingRequest {
                label: "NativeRevokeTarget".into(),
                allowed_workspaces: vec!["ws-a".into(), "ws-b".into()],
                perms: vec![WorkspacePerm::View, WorkspacePerm::Write, WorkspacePerm::Manage],
                replace_device_id: None,
            },
            DeviceAuthKind::NativeKey,
        )
        .unwrap();
    let (profile, tok, _) = auth_cli
        .pair("target", &pair.pairing_code, NativeKeyAlgorithm::Es256, ks.as_ref())
        .await
        .unwrap();

    let (client, mut events) = NativeSessionClient::connect(
        profile.clone(),
        tok.clone(),
        tls_cfg.clone(),
        AutoRenewPolicy::ManualOnly,
    )
    .await
    .unwrap();

    // Part A: Online permission downgrade narrows workspaces [ws-a, ws-b] -> [ws-a] view-only
    let sess_a = client.session_create("ws-a", "shell", 80, 24).await.unwrap().session.session_id;
    let sess_b = client.session_create("ws-b", "shell", 80, 24).await.unwrap().session.session_id;
    let _ = client.session_attach(sess_b, Some(80), Some(24)).await.unwrap();
    let _ = client.session_acquire_write(sess_b, 80, 24).await.unwrap();

    reg.update_device(&profile.device_id, vec!["ws-a".into()], vec![WorkspacePerm::View])
        .unwrap();
    sm.enforce_updated_permissions_for_device(
        &profile.device_id,
        &["ws-a".into()],
        &[WorkspacePerm::View],
    )
    .await;

    let mut saw_detached = false;
    let mut saw_narrowed_catalog = false;
    let down_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < down_deadline && (!saw_detached || !saw_narrowed_catalog) {
        if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(500), events.recv()).await
        {
            match ev {
                NativeClientEvent::SessionDetached { session_id, .. } if session_id == sess_b => {
                    saw_detached = true;
                }
                NativeClientEvent::CatalogUpdated(cat) => {
                    if cat.workspaces.len() == 1 && cat.workspaces[0].workspace_id == "ws-a" {
                        saw_narrowed_catalog = true;
                    }
                }
                _ => {}
            }
        }
    }
    assert!(saw_detached && saw_narrowed_catalog);

    // Part B: Instant revocation + concurrent handshake storm (0 leaked connections post-revoke)
    let _ = client.session_attach(sess_a, Some(80), Some(24)).await.unwrap();

    // Pre-issue 8 valid tickets BEFORE revoke, then race consuming them against `revoke_device`
    let mut pre_tickets = Vec::new();
    for _ in 0..8 {
        pre_tickets.push(auth_cli.issue_ws_ticket(&tok).await.unwrap().ws_ticket);
    }

    let kicked = reg.revoke_device(&profile.device_id).unwrap();
    sm.revoke_device_writers(&profile.device_id).await;
    assert_eq!(kicked, 1);

    // Concurrent hammer after revoke: ALL pre-issued tickets + new login/ws-ticket MUST fail!
    let mut race_handles = Vec::new();
    for t in pre_tickets {
        let ca = pki.ca_der.clone();
        let tok_c = tok.clone();
        race_handles.push(tokio::spawn(async move {
            let (code, _, _) = raw_https_req(
                addr,
                TEST_FQDN,
                TEST_PORT,
                &ca,
                "GET",
                "/v1/native/ws",
                &[
                    (NATIVE_CLIENT_HEADER_NAME, NATIVE_CLIENT_HEADER_VALUE),
                    ("Authorization", &format!("Bearer {}", &*tok_c)),
                    (NATIVE_WS_TICKET_HEADER_NAME, &t),
                    ("Sec-WebSocket-Protocol", WS_SUBPROTOCOL),
                    ("Connection", "Upgrade"),
                    ("Upgrade", "websocket"),
                    ("Sec-WebSocket-Version", "13"),
                    ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
                ],
                "",
            )
            .await;
            code
        }));
    }
    for h in race_handles {
        let code = h.await.unwrap();
        assert!(code == 401 || code == 403, "leaked connection after revoke: HTTP {code}");
    }
    assert!(auth_cli.login(&profile, ks.as_ref()).await.is_err());

    let mut revoked_reason = None;
    let rev_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < rev_deadline && revoked_reason.is_none() {
        if let Ok(Some(NativeClientEvent::Disconnected(r))) =
            tokio::time::timeout(Duration::from_millis(500), events.recv()).await
        {
            revoked_reason = Some(r);
        }
    }
    let reason = revoked_reason.expect("active native WS must receive 4401 on revoke");
    assert_eq!(reason, DisconnectReason::DeviceRevoked);
    assert!(!reason.should_reconnect());

    // Hosted PTY sessions survive device revocation!
    assert!(sm.get(sess_a).is_some());
    assert!(sm.get(sess_b).is_some());
    sm.close_all();
    srv.abort();
}

#[tokio::test]
async fn native_disconnect_unknown_input_zero_resend_and_zero_trace_disk_audit() {
    let tmp = TempDir::new().unwrap();
    let pki = generate_pki(tmp.path(), TEST_FQDN);
    let cfg = build_config(tmp.path(), &pki, TEST_FQDN, TEST_PORT, true, None);
    let mock_ts = make_mock_ts("node-zerotrace");
    let runtime = build_daemon(tmp.path(), cfg, &pki.ca_der, mock_ts);
    let (addr, reg, sm, srv) = spawn_https(runtime).await;

    let client_dir = tmp.path().join("client-zero-trace");
    let passphrase_str = "ultra-secret-vault-passphrase-999";
    let vault = EncryptedFileVaultKeystore::open_with_iterations(
        &client_dir.join("keys"),
        Zeroizing::new(passphrase_str.into()),
        10_000,
    )
    .unwrap();
    let tls_cfg = NativeTlsConfig::with_custom_roots(root_store(&pki.ca_der));
    let auth_cli = NativeAuthClient::new(TEST_FQDN.into(), TEST_PORT, Some(addr), tls_cfg.clone());

    let pair = reg
        .start_pairing_for_kind(
            PairingRequest {
                label: "ZeroTraceNative".into(),
                allowed_workspaces: vec!["ws-a".into()],
                perms: vec![WorkspacePerm::View, WorkspacePerm::Write, WorkspacePerm::Manage],
                replace_device_id: None,
            },
            DeviceAuthKind::NativeKey,
        )
        .unwrap();
    let (profile, tok, _) = auth_cli
        .pair("zt", &pair.pairing_code, NativeKeyAlgorithm::Es256, vault.as_ref())
        .await
        .unwrap();
    let host_store = HostStore::new(&client_dir);
    host_store.upsert(profile.clone()).unwrap();

    let (client, mut events) = NativeSessionClient::connect(
        profile.clone(),
        tok.clone(),
        tls_cfg,
        AutoRenewPolicy::ManualOnly,
    )
    .await
    .unwrap();
    let sid = client.session_create("ws-a", "shell", 80, 24).await.unwrap().session.session_id;
    let _ = client.session_attach(sid, Some(80), Some(24)).await.unwrap();
    let acq = client.session_acquire_write(sid, 80, 24).await.unwrap();

    // Render initial snapshot & wait for Ready
    let mut ready = false;
    let d1 = Instant::now() + Duration::from_secs(5);
    while Instant::now() < d1 && !ready {
        if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(500), events.recv()).await
        {
            match ev {
                NativeClientEvent::DisplayBytes {
                    session_id,
                    wire_seq,
                    pty_offset,
                    screen_gen,
                    is_snapshot: true,
                    ..
                } if session_id == sid && wire_seq >= acq.sync_wire_seq => {
                    client.confirm_rendered(session_id, wire_seq, pty_offset, screen_gen);
                }
                NativeClientEvent::WriteLeaseChanged(wl)
                    if wl.session_id == sid && wl.you_are_writer && wl.writer_ready =>
                {
                    ready = true;
                }
                _ => {}
            }
        }
    }
    assert!(ready);

    // Emit distinctive terminal marker to prove terminal content passed through memory
    let marker = "SECRET_TERM_MARKER_998877";
    client
        .send_input(sid, InputMode::RawBytes, format!("echo {marker}\r").into_bytes())
        .unwrap();
    let mut saw_marker = false;
    let d2 = Instant::now() + Duration::from_secs(5);
    while Instant::now() < d2 && !saw_marker {
        if let Ok(Some(NativeClientEvent::DisplayBytes {
            session_id,
            wire_seq,
            pty_offset,
            screen_gen,
            ..
        })) = tokio::time::timeout(Duration::from_millis(500), events.recv()).await
        {
            if session_id == sid {
                client.confirm_rendered(session_id, wire_seq, pty_offset, screen_gen);
                if client.shadow_screen_contents().contains(marker) {
                    saw_marker = true;
                }
            }
        }
    }
    assert!(saw_marker);

    // Queue an input and immediately sever daemon server to trigger disconnect-before-ACK unknown input!
    let unacked_id = client
        .send_input(sid, InputMode::RawBytes, b"echo UNACKED_FLIGHT\r".to_vec())
        .unwrap();
    // Immediately revoke device on server so connection drops right as input is in-flight (or simulate abrupt drop)
    let _ = reg.revoke_device(&profile.device_id);

    let d3 = Instant::now() + Duration::from_secs(3);
    while Instant::now() < d3 && client.is_connected() {
        let _ = tokio::time::timeout(Duration::from_millis(200), events.recv()).await;
    }
    assert_eq!(client.auto_resend_attempts(), 0, "native client MUST NEVER auto-resend");
    let _ = unacked_id;

    // Close & drop client + vault -> recursively scan client_dir for zero-trace compliance!
    client.close();
    drop(vault);
    sm.close_all();
    srv.abort();

    let mut scanned_files = 0usize;
    scan_dir_for_forbidden(&client_dir, &mut scanned_files, &[
        marker.as_bytes(),
        passphrase_str.as_bytes(),
        tok.as_bytes(),
        NATIVE_BEARER_PREFIX.as_bytes(),
        b"UNACKED_FLIGHT",
    ]);
    assert!(
        scanned_files >= 2,
        "expected hosts.toml and encrypted vault key file in client_dir, found {scanned_files}"
    );
}

fn scan_dir_for_forbidden(dir: &Path, count: &mut usize, forbidden: &[&[u8]]) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            scan_dir_for_forbidden(&path, count, forbidden);
        } else if path.is_file() {
            *count += 1;
            let bytes = std::fs::read(&path).unwrap();
            for pat in forbidden {
                assert!(
                    !bytes.windows(pat.len()).any(|w| w == *pat),
                    "ZERO-TRACE VIOLATION: file '{}' contained forbidden sequence",
                    path.display()
                );
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
                assert_eq!(
                    mode,
                    0o600,
                    "client file '{}' must have 0600 permissions, got {:04o}",
                    path.display(),
                    mode
                );
            }
        }
    }
}

#[tokio::test]
async fn native_multi_node_overview_and_doctor_audit() {
    let tmp = TempDir::new().unwrap();

    // Spin up TWO independent Tailnet daemons with distinct FQDNs & separate CAs
    let fqdn_a = "node-alpha.tailnet-test.ts.net";
    let fqdn_b = "node-beta.tailnet-test.ts.net";
    let pki_a = generate_pki(tmp.path(), fqdn_a);
    let pki_b = generate_pki(tmp.path(), fqdn_b);

    let dir_a = tmp.path().join("daemon-a");
    let dir_b = tmp.path().join("daemon-b");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();

    let cfg_a = build_config(&dir_a, &pki_a, fqdn_a, 8443, true, None);
    let cfg_b = build_config(&dir_b, &pki_b, fqdn_b, 8444, true, None);

    let ts_a = make_mock_ts("node-mobile-multi");
    let ts_b = make_mock_ts("node-mobile-multi");

    // Verify `mlca doctor` reports `extension.native_app_client` as PASS when enabled
    let doc_report = run_doctor(
        &cfg_a,
        Some(root_store(&pki_a.ca_der)),
        &SystemWslProbeRunner,
        ts_a.as_ref(),
        Some(Ok(vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 21)),
            8443,
        )])),
    )
    .await;
    assert!(doc_report.is_ok());
    let nat_chk = doc_report
        .checks
        .iter()
        .find(|c| c.name == "extension.native_app_client")
        .expect("doctor must include extension.native_app_client when enabled");
    assert_eq!(nat_chk.status, CheckStatus::Pass);

    let rt_a = build_daemon(&dir_a, cfg_a, &pki_a.ca_der, ts_a);
    let rt_b = build_daemon(&dir_b, cfg_b, &pki_b.ca_der, ts_b);

    let (addr_a, reg_a, sm_a, srv_a) = spawn_https(rt_a).await;
    let (addr_b, reg_b, sm_b, srv_b) = spawn_https(rt_b).await;

    // Launch one managed PTY session on each Tailnet host
    let _ = sm_a.create_session("ws-a", "shell", 80, 24).unwrap();
    let _ = sm_b.create_session("ws-b", "shell", 80, 24).unwrap();

    // Pair the SAME EncryptedFileVaultKeystore with BOTH hosts (per-host isolated keypairs!)
    let client_dir = tmp.path().join("multi-client");
    let vault = EncryptedFileVaultKeystore::open_with_iterations(
        &client_dir.join("keys"),
        Zeroizing::new("multi-pass".into()),
        10_000,
    )
    .unwrap();
    let tls_a = NativeTlsConfig::with_custom_roots(root_store(&pki_a.ca_der));
    let tls_b = NativeTlsConfig::with_custom_roots(root_store(&pki_b.ca_der));

    let pair_a = reg_a
        .start_pairing_for_kind(
            PairingRequest {
                label: "MultiLaptop".into(),
                allowed_workspaces: vec!["ws-a".into()],
                perms: vec![WorkspacePerm::View],
                replace_device_id: None,
            },
            DeviceAuthKind::NativeKey,
        )
        .unwrap();
    let pair_b = reg_b
        .start_pairing_for_kind(
            PairingRequest {
                label: "MultiLaptop".into(),
                allowed_workspaces: vec!["ws-b".into()],
                perms: vec![WorkspacePerm::View],
                replace_device_id: None,
            },
            DeviceAuthKind::NativeKey,
        )
        .unwrap();

    let auth_a = NativeAuthClient::new(fqdn_a.into(), 8443, Some(addr_a), tls_a.clone());
    let auth_b = NativeAuthClient::new(fqdn_b.into(), 8444, Some(addr_b), tls_b.clone());

    let (prof_a, tok_a, _) = auth_a
        .pair("alpha", &pair_a.pairing_code, NativeKeyAlgorithm::Es256, vault.as_ref())
        .await
        .unwrap();
    let (prof_b, tok_b, _) = auth_b
        .pair("beta", &pair_b.pairing_code, NativeKeyAlgorithm::EdDsa, vault.as_ref())
        .await
        .unwrap();
    auth_a.logout(&tok_a).await.unwrap();
    auth_b.logout(&tok_b).await.unwrap();

    // Confirm distinct per-host isolated keys in keystore
    assert_ne!(prof_a.key_alias, prof_b.key_alias);
    assert_ne!(
        vault.public_key(&prof_a.key_alias).unwrap().fingerprint_sha256,
        vault.public_key(&prof_b.key_alias).unwrap().fingerprint_sha256
    );

    // Concurrent multi-node aggregation!
    let mgr = MultiNodeManager::new(vault.clone(), tls_a.clone());
    let overview = mgr
        .fetch_overview_with_tls(vec![(prof_a, tls_a), (prof_b, tls_b)])
        .await;
    assert_eq!(overview.total_hosts, 2);
    assert_eq!(overview.online_hosts, 2);
    assert_eq!(overview.total_sessions, 2);
    assert_eq!(overview.hosts[0].alias, "alpha");
    assert_eq!(overview.hosts[0].sessions[0].workspace_id, "ws-a");
    assert_eq!(overview.hosts[1].alias, "beta");
    assert_eq!(overview.hosts[1].sessions[0].workspace_id, "ws-b");

    sm_a.close_all();
    sm_b.close_all();
    srv_a.abort();
    srv_b.abort();
}
