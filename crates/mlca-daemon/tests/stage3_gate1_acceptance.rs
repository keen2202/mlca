#![deny(warnings)]

//! Stage 3 Gate-1 Acceptance Test Suite (`docs/05-plugin-system-and-sdk-guide.md §2–§4`):
//! 1. Cold-state zero-overhead disabled defaults (`EXTENSION_DISABLED`, upstream `0x20` rejected
//!    with `Close(4408)`, Gate-2 extensions hard-blocked at config load).
//! 2. Built-in Read-Only Transcript Adapter (`extensions.readonly_transcript_adapter = true`):
//!    `view`-role workspace authz isolation, unidirectional `0x20 PLUGIN_READONLY` binary frame
//!    delivery, zero PTY write-back capability, and `canonicalize()` symlink + credential denylist.
//! 3. Status-Only Notification (`extensions.status_only_notification = true`):
//!    end-to-end real TLS `https://` delivery on `MaybeAttention` and `Exited` matching `docs/05 §4.3`,
//!    proving zero leakage of workspace paths, terminal stdout/prompts, host FQDNs, or private IPs.

use futures_util::{SinkExt, StreamExt};
use mlca_authn_web::{
    MockTailscaleClient, SoftwareAuthenticator, SoftwareKeyAlgorithm, WhoIsIdentity,
};
use mlca_authz::{PairingRequest, UnifiedAuthRegistry};
use mlca_daemon::load_embedded_assets;
use mlca_daemon::server::{serve_tls_listener, DaemonRuntime, StatusNotifierRuntime};
use mlca_protocol::rpc::error_codes;
use mlca_protocol::{
    ConfigError, InputAckStatus, InputMode, JsonRpcRequest, JsonRpcResponse, MlcaConfig,
    PluginReadonlyFlags, WireFrame, WorkspacePerm, CSRF_HEADER_NAME, CSRF_HEADER_VALUE,
    WS_CLOSE_PROTOCOL_VIOLATION, WS_SUBPROTOCOL,
};
use mlca_pty::{default_platform_driver, SessionManager, SystemWslProbeRunner};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::RootCertStore;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_tungstenite::tungstenite::handshake::client::Request as WsRequest;
use tokio_tungstenite::tungstenite::Message as TungMessage;
use tokio_tungstenite::WebSocketStream;

const TEST_FQDN: &str = "stage3-host.tailnet-test.ts.net";
const TEST_PORT: u16 = 8443;
const TEST_ORIGIN: &str = "https://stage3-host.tailnet-test.ts.net:8443";

struct TestPki {
    ca_cert_der: Vec<u8>,
    inter_cert_der: Vec<u8>,
    server_cert_path: PathBuf,
    server_key_path: PathBuf,
    webhook_cert_der: Vec<u8>,
    webhook_key_der: Vec<u8>,
}

fn generate_stage3_pki(dir: &Path) -> TestPki {
    let mut ca_params = CertificateParams::default();
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "MLCA Stage3 Test Root CA");
    ca_params.distinguished_name = ca_dn;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut inter_params = CertificateParams::default();
    let mut inter_dn = DistinguishedName::new();
    inter_dn.push(DnType::CommonName, "MLCA Stage3 Test Intermediate CA");
    inter_params.distinguished_name = inter_dn;
    inter_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    inter_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let inter_key = KeyPair::generate().unwrap();
    let inter_cert = inter_params.signed_by(&inter_key, &ca_cert, &ca_key).unwrap();

    let mut daemon_leaf = CertificateParams::new(vec![TEST_FQDN.into()]).unwrap();
    daemon_leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let daemon_key = KeyPair::generate().unwrap();
    let daemon_cert = daemon_leaf
        .signed_by(&daemon_key, &inter_cert, &inter_key)
        .unwrap();

    let server_cert_path = dir.join("daemon.crt");
    let server_key_path = dir.join("daemon.key");
    std::fs::write(
        &server_cert_path,
        format!("{}\n{}", daemon_cert.pem(), inter_cert.pem()),
    )
    .unwrap();
    std::fs::write(&server_key_path, daemon_key.serialize_pem()).unwrap();

    let mut hook_leaf = CertificateParams::new(vec!["localhost".into()]).unwrap();
    hook_leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let hook_key = KeyPair::generate().unwrap();
    let hook_cert = hook_leaf
        .signed_by(&hook_key, &inter_cert, &inter_key)
        .unwrap();

    TestPki {
        ca_cert_der: ca_cert.der().to_vec(),
        inter_cert_der: inter_cert.der().to_vec(),
        server_cert_path,
        server_key_path,
        webhook_cert_der: hook_cert.der().to_vec(),
        webhook_key_der: hook_key.serialize_der(),
    }
}

fn build_root_store(ca_der: &[u8]) -> Arc<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca_der.to_vec())).unwrap();
    Arc::new(roots)
}

fn build_tls_connector(ca_der: &[u8]) -> TlsConnector {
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

struct Stage3Harness {
    addr: SocketAddr,
    ca_der: Vec<u8>,
    registry: Arc<UnifiedAuthRegistry>,
    session_manager: Arc<SessionManager>,
    status_notifier: Option<Arc<StatusNotifierRuntime>>,
    server_task: tokio::task::JoinHandle<()>,
    _tmp: TempDir,
}

impl Drop for Stage3Harness {
    fn drop(&mut self) {
        self.session_manager.close_all();
        self.server_task.abort();
    }
}

async fn start_stage3_harness(
    tmp: TempDir,
    pki: &TestPki,
    config_toml: &str,
) -> Stage3Harness {
    let data_dir = tmp.path().join("state");
    std::fs::create_dir_all(&data_dir).unwrap();
    let config = MlcaConfig::parse_and_validate(config_toml).unwrap();

    let mock_ts = Arc::new(MockTailscaleClient::new("user-1", "dev@example.com"));
    mock_ts.set_default_identity(WhoIsIdentity {
        stable_node_id: "node-stage3".into(),
        user_id: "user-1".into(),
        login_name: "dev@example.com".into(),
    });

    let runtime = DaemonRuntime::build_with_root_store(
        config,
        data_dir,
        default_platform_driver(),
        Arc::new(SystemWslProbeRunner),
        mock_ts,
        load_embedded_assets(),
        build_root_store(&pki.ca_cert_der),
    )
    .unwrap();

    let tls_cfg = runtime.cert_resolver.build_server_config().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let registry = Arc::clone(&runtime.registry);
    let session_manager = Arc::clone(&runtime.session_manager);
    let status_notifier = runtime.status_notifier.clone();
    let router = runtime.router.clone();
    let server_task = tokio::spawn(async move {
        serve_tls_listener(listener, acceptor, router).await;
    });

    Stage3Harness {
        addr,
        ca_der: pki.ca_cert_der.clone(),
        registry,
        session_manager,
        status_notifier,
        server_task,
        _tmp: tmp,
    }
}

async fn https_req(
    addr: SocketAddr,
    ca_der: &[u8],
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, HashMap<String, String>, String) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let connector = build_tls_connector(ca_der);
    let sni = ServerName::try_from(TEST_FQDN.to_owned()).unwrap();
    let mut tls = connector.connect(sni, tcp).await.unwrap();

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {TEST_FQDN}:{TEST_PORT}\r\nConnection: close\r\n"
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
    let mut hdrs = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let body_str = String::from_utf8_lossy(&raw[sep + 4..]).into_owned();
    (code, hdrs, body_str)
}

type TlsWs = WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>;

async fn pair_and_open_ws(
    h: &Stage3Harness,
    label: &str,
    workspaces: Vec<String>,
    perms: Vec<WorkspacePerm>,
) -> TlsWs {
    let pair = h
        .registry
        .start_pairing(PairingRequest {
            label: label.into(),
            allowed_workspaces: workspaces,
            perms,
            replace_device_id: None,
        })
        .unwrap();
    let (s1, _, b1) = https_req(
        h.addr,
        &h.ca_der,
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
    let finish_json = auth.make_registration_json(
        v1["challengeId"].as_str().unwrap(),
        v1["publicKey"]["challenge"].as_str().unwrap(),
    );
    let (s2, hdr2, _) = https_req(
        h.addr,
        &h.ca_der,
        "POST",
        "/v1/auth/pair/finish",
        &[
            ("Origin", TEST_ORIGIN),
            (CSRF_HEADER_NAME, CSRF_HEADER_VALUE),
            ("Content-Type", "application/json"),
        ],
        &finish_json.to_string(),
    )
    .await;
    assert_eq!(s2, 200);
    let cookie = hdr2
        .get("set-cookie")
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    let (s3, _, b3) = https_req(
        h.addr,
        &h.ca_der,
        "POST",
        "/v1/auth/ws-ticket",
        &[
            ("Origin", TEST_ORIGIN),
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

    let tcp = TcpStream::connect(h.addr).await.unwrap();
    let tls = build_tls_connector(&h.ca_der)
        .connect(ServerName::try_from(TEST_FQDN.to_owned()).unwrap(), tcp)
        .await
        .unwrap();
    let req = WsRequest::builder()
        .uri(format!("wss://{TEST_FQDN}:{TEST_PORT}/v1/ws"))
        .header("Host", format!("{TEST_FQDN}:{TEST_PORT}"))
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("Origin", TEST_ORIGIN)
        .header("Cookie", &cookie)
        .header(
            "Sec-WebSocket-Protocol",
            format!("{WS_SUBPROTOCOL}, ticket.{ticket}"),
        )
        .body(())
        .unwrap();
    tokio_tungstenite::client_async(req, tls).await.unwrap().0
}

async fn rpc_call(
    ws: &mut TlsWs,
    id: u64,
    method: &str,
    params: serde_json::Value,
    non_rpc_frames: &mut Vec<WireFrame>,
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
            .expect("RPC timeout")
            .expect("WS closed")
            .expect("WS frame error");
        if let TungMessage::Binary(bin) = msg {
            let decoded = WireFrame::decode(&bin).unwrap();
            match decoded {
                WireFrame::ControlRpc { json } => {
                    if let Ok(resp) = serde_json::from_str::<JsonRpcResponse>(&json) {
                        if resp.id == mlca_protocol::JsonRpcId::Number(id)
                            && (resp.result.is_some() || resp.error.is_some())
                        {
                            return resp;
                        }
                    }
                }
                other => non_rpc_frames.push(other),
            }
        }
    }
}

#[tokio::test]
async fn stage3_gate1_cold_zero_overhead_defaults_and_unidirectional_0x20_enforcement() {
    let tmp = TempDir::new().unwrap();
    let pki = generate_stage3_pki(tmp.path());
    let ws_dir = tmp.path().join("ws");
    std::fs::create_dir_all(&ws_dir).unwrap();
    std::fs::write(ws_dir.join("run.jsonl"), b"{\"ok\":true}\n").unwrap();

    let base_toml = format!(
        r#"
[network]
listen_port = {TEST_PORT}
tailnet_fqdn = "{TEST_FQDN}"
tls_cert_path = "{}"
tls_key_path = "{}"

[[workspaces]]
id = "ws-default"
display_name = "Default Cold Workspace"
kind = "local"
cwd = "{}"

[[tools]]
id = "echo-cli"
display_name = "Echo"
family = "codex"
program = "/bin/echo"
args = ["hi"]
allowed_workspaces = ["ws-default"]
"#,
        pki.server_cert_path.display(),
        pki.server_key_path.display(),
        ws_dir.display()
    );

    // Gate-2A without separate-origin `[dsh_web]` config and Gate-3 `external_third_party_plugins`
    // without pre-registered SHA-256 pinned `[[plugins]]` MUST be rejected.
    let gate2_incomplete = format!("{base_toml}\n[extensions]\ndsh_official_web_forward = true\n");
    assert!(matches!(
        MlcaConfig::parse_and_validate(&gate2_incomplete),
        Err(ConfigError::InvalidValue { field, .. }) if field == "dsh_web.listen_port"
    ));
    let gate3_incomplete = format!("{base_toml}\n[extensions]\nexternal_third_party_plugins = true\n");
    assert!(matches!(
        MlcaConfig::parse_and_validate(&gate3_incomplete),
        Err(ConfigError::InvalidValue { field, .. }) if field == "plugins"
    ));

    // Default config: zero status_notifier runtime allocated and transcript RPCs disabled.
    let harness = start_stage3_harness(tmp, &pki, &base_toml).await;
    assert!(harness.status_notifier.is_none());

    let mut ws = pair_and_open_ws(
        &harness,
        "Viewer-Phone",
        vec!["ws-default".into()],
        vec![WorkspacePerm::View],
    )
    .await;

    let mut frames = Vec::new();
    let list_res = rpc_call(
        &mut ws,
        1,
        "transcript.list",
        serde_json::json!({ "workspaceId": "ws-default" }),
        &mut frames,
    )
    .await;
    assert_eq!(
        list_res.error.as_ref().unwrap().code,
        error_codes::EXTENSION_DISABLED
    );

    let read_res = rpc_call(
        &mut ws,
        2,
        "transcript.read",
        serde_json::json!({
            "workspaceId": "ws-default",
            "relativePath": "run.jsonl"
        }),
        &mut frames,
    )
    .await;
    assert_eq!(
        read_res.error.as_ref().unwrap().code,
        error_codes::EXTENSION_DISABLED
    );
    assert!(frames.is_empty());

    // Sending server-only `0x20 PLUGIN_READONLY` upstream from client MUST trigger Close(4408)!
    ws.send(TungMessage::Binary(
        WireFrame::PluginReadonly {
            stream_id: 1,
            byte_offset: 0,
            flags: PluginReadonlyFlags::new(true),
            payload: b"illegal_upstream".to_vec(),
        }
        .encode(),
    ))
    .await
    .unwrap();

    let mut got_4408 = false;
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(Ok(msg)) = ws.next().await {
            if let TungMessage::Close(Some(cf)) = msg {
                if u16::from(cf.code) == WS_CLOSE_PROTOCOL_VIOLATION {
                    got_4408 = true;
                    break;
                }
            }
        }
    })
    .await;
    assert!(
        got_4408,
        "upstream 0x20 frame from client must close connection with 4408"
    );
}

#[tokio::test]
async fn stage3_gate1_readonly_transcript_adapter_authz_0x20_delivery_and_denylist() {
    let tmp = TempDir::new().unwrap();
    let pki = generate_stage3_pki(tmp.path());
    let ws_alpha = tmp.path().join("ws-alpha");
    let ws_beta = tmp.path().join("ws-beta");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(ws_alpha.join("logs")).unwrap();
    std::fs::create_dir_all(&ws_beta).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let transcript_data = b"{\"turn\":1,\"text\":\"safe readonly transcript\"}\n";
    std::fs::write(ws_alpha.join("logs/agent.jsonl"), transcript_data).unwrap();
    std::fs::write(ws_alpha.join(".env"), b"OPENAI_API_KEY=sk-secret").unwrap();
    std::fs::write(ws_alpha.join("cli_auth_state.json"), b"{\"jwt\":\"sec\"}").unwrap();
    std::fs::write(ws_beta.join("beta.jsonl"), b"{\"beta\":1}\n").unwrap();
    std::fs::write(outside.join("escaped.log"), b"ESCAPED_SECRET").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(
            outside.join("escaped.log"),
            ws_alpha.join("logs/outside_link.log"),
        )
        .unwrap();
        symlink(
            ws_alpha.join("cli_auth_state.json"),
            ws_alpha.join("logs/auth_link.log"),
        )
        .unwrap();
    }

    let cfg_toml = format!(
        r#"
[network]
listen_port = {TEST_PORT}
tailnet_fqdn = "{TEST_FQDN}"
tls_cert_path = "{}"
tls_key_path = "{}"

[[workspaces]]
id = "ws-alpha"
display_name = "Alpha Workspace"
kind = "local"
cwd = "{}"

[[workspaces]]
id = "ws-beta"
display_name = "Beta Workspace"
kind = "local"
cwd = "{}"

[[tools]]
id = "sleep-cli"
display_name = "Sleeper"
family = "codex"
program = "/bin/sleep"
args = ["10"]
allowed_workspaces = ["ws-alpha", "ws-beta"]

[extensions]
readonly_transcript_adapter = true
"#,
        pki.server_cert_path.display(),
        pki.server_key_path.display(),
        ws_alpha.display(),
        ws_beta.display()
    );

    let harness = start_stage3_harness(tmp, &pki, &cfg_toml).await;
    // Create a live PTY session in `ws-alpha` to prove `view`-only transcript reader STILL has 0 PTY write power.
    let live_sess = harness
        .session_manager
        .create_session("ws-alpha", "sleep-cli", 80, 24)
        .unwrap();

    // Pair mobile viewer with STRICT `view` ONLY on `ws-alpha` (no `write`, no `ws-beta`).
    let mut ws = pair_and_open_ws(
        &harness,
        "Readonly-Tablet",
        vec!["ws-alpha".into()],
        vec![WorkspacePerm::View],
    )
    .await;

    let mut frames = Vec::new();
    // 1. `transcript.list` on `ws-alpha` lists ONLY `logs/agent.jsonl` (hiding `.env`, `*auth*.json`, symlinks).
    let list_ok = rpc_call(
        &mut ws,
        1,
        "transcript.list",
        serde_json::json!({ "workspaceId": "ws-alpha" }),
        &mut frames,
    )
    .await;
    let entries = list_ok.result.unwrap()["entries"].as_array().unwrap().clone();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["relativePath"], "logs/agent.jsonl");

    // 2. Unauthorized workspace `ws-beta` is blocked by workspace authz (`FORBIDDEN_WORKSPACE`).
    let list_beta = rpc_call(
        &mut ws,
        2,
        "transcript.list",
        serde_json::json!({ "workspaceId": "ws-beta" }),
        &mut frames,
    )
    .await;
    assert_eq!(
        list_beta.error.unwrap().code,
        error_codes::FORBIDDEN_WORKSPACE
    );

    // 3. `transcript.read` delivers exact `0x20 PLUGIN_READONLY` chunks + `TranscriptReadResult`.
    frames.clear();
    let r1 = rpc_call(
        &mut ws,
        3,
        "transcript.read",
        serde_json::json!({
            "workspaceId": "ws-alpha",
            "relativePath": "logs/agent.jsonl",
            "byteOffset": 0,
            "maxBytes": 16
        }),
        &mut frames,
    )
    .await;
    let res1 = r1.result.unwrap();
    let sid1 = res1["streamId"].as_u64().unwrap() as u32;
    assert_eq!(res1["byteLen"], 16);
    assert_eq!(res1["eof"], false);

    // Drain any queued `0x20` frame if it arrived immediately after the RPC response.
    if frames.is_empty() {
        if let Ok(Some(Ok(TungMessage::Binary(bin)))) =
            tokio::time::timeout(Duration::from_secs(2), ws.next()).await
        {
            frames.push(WireFrame::decode(&bin).unwrap());
        }
    }
    assert_eq!(
        frames,
        vec![WireFrame::PluginReadonly {
            stream_id: sid1,
            byte_offset: 0,
            flags: PluginReadonlyFlags::new(false),
            payload: transcript_data[..16].to_vec(),
        }]
    );

    // 4. Denylisted files & symlinks return `TRANSCRIPT_ACCESS_DENIED` (-32013) with 0 `0x20` frames!
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut blocked_paths = vec![".env", "cli_auth_state.json", "../outside/escaped.log"];
    #[cfg(unix)]
    {
        blocked_paths.push("logs/outside_link.log");
        blocked_paths.push("logs/auth_link.log");
    }
    for (idx, bad_path) in blocked_paths.into_iter().enumerate() {
        frames.clear();
        let bad_res = rpc_call(
            &mut ws,
            10 + idx as u64,
            "transcript.read",
            serde_json::json!({
                "workspaceId": "ws-alpha",
                "relativePath": bad_path
            }),
            &mut frames,
        )
        .await;
        assert_eq!(
            bad_res.error.as_ref().unwrap().code,
            error_codes::TRANSCRIPT_ACCESS_DENIED,
            "expected TRANSCRIPT_ACCESS_DENIED for {bad_path}"
        );
        assert!(frames.is_empty(), "must emit 0 frames on denied path {bad_path}");
    }

    // 5. Confirm zero PTY write-back capability: attempting `0x02 PTY_STDIN` gets `RejectedViewOnly`.
    ws.send(TungMessage::Binary(
        WireFrame::PtyStdin {
            session_id: live_sess.session_id,
            lease_epoch: 1,
            client_input_id: 77,
            input_mode: InputMode::RawBytes,
            payload: b"whoami\r".to_vec(),
        }
        .encode(),
    ))
    .await
    .unwrap();
    let ack_msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    if let TungMessage::Binary(bin) = ack_msg {
        assert_eq!(
            WireFrame::decode(&bin).unwrap(),
            WireFrame::InputAck {
                session_id: live_sess.session_id,
                client_input_id: 77,
                status: InputAckStatus::RejectedViewOnly,
            }
        );
    } else {
        panic!("expected binary InputAck");
    }
}

#[tokio::test]
async fn stage3_gate1_status_only_notification_end_to_end_tls_zero_leakage() {
    let tmp = TempDir::new().unwrap();
    let pki = generate_stage3_pki(tmp.path());

    // Start a real TLS `https://localhost:<port>/hook` webhook capture server.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let hook_tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![
                CertificateDer::from(pki.webhook_cert_der.clone()),
                CertificateDer::from(pki.inter_cert_der.clone()),
            ],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.webhook_key_der.clone())),
        )
        .unwrap();
    let hook_acceptor = TlsAcceptor::from(Arc::new(hook_tls_cfg));
    let hook_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hook_port = hook_listener.local_addr().unwrap().port();

    let (hook_tx, mut hook_rx) = mpsc::unbounded_channel::<(String, serde_json::Value)>();
    let hook_server = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = hook_listener.accept().await else {
                break;
            };
            let acc = hook_acceptor.clone();
            let tx = hook_tx.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acc.accept(tcp).await {
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 1024];
                    loop {
                        let Ok(n) = tls.read(&mut buf).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        raw.extend_from_slice(&buf[..n]);
                        if let Some(sep) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&raw[..sep]).into_owned();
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
                            if raw.len() >= sep + 4 + cl {
                                let full_raw =
                                    String::from_utf8_lossy(&raw[..sep + 4 + cl]).into_owned();
                                if let Ok(v) =
                                    serde_json::from_slice(&raw[sep + 4..sep + 4 + cl])
                                {
                                    let _ = tx.send((full_raw, v));
                                }
                                let _ = tls
                                    .write_all(
                                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                                    )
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

    // Deliberately plant sensitive directory name & terminal prompt text to test all 4 red lines!
    let secret_ws_dir = tmp.path().join("CONFIDENTIAL_BANK_REPO_PATH");
    std::fs::create_dir_all(&secret_ws_dir).unwrap();
    let prompt_script = secret_ws_dir.join("sensitive_prompt.py");
    std::fs::write(
        &prompt_script,
        concat!(
            "import sys, time\n",
            "sys.stdout.write('SECRET_API_RESPONSE_BODY_9911\\r\\n')\n",
            "sys.stdout.write('Do you want to run rm -rf /secret? (y/n) ')\n",
            "sys.stdout.flush()\n",
            "time.sleep(30)\n",
        ),
    )
    .unwrap();

    let cfg_toml = format!(
        r#"
[network]
listen_port = {TEST_PORT}
tailnet_fqdn = "{TEST_FQDN}"
tls_cert_path = "{}"
tls_key_path = "{}"

[[workspaces]]
id = "ws-confidential"
display_name = "Confidential Project"
kind = "local"
cwd = "{}"

[[tools]]
id = "claude-sim"
display_name = "Claude Sim"
family = "claude-code"
program = "/usr/bin/python3"
args = ["-u", "{}"]
allowed_workspaces = ["ws-confidential"]

[extensions]
status_only_notification = true

[notification]
webhook_url = "https://localhost:{hook_port}/ntfy/mlca-alerts"
"#,
        pki.server_cert_path.display(),
        pki.server_key_path.display(),
        secret_ws_dir.display(),
        prompt_script.display()
    );

    let harness = start_stage3_harness(tmp, &pki, &cfg_toml).await;
    assert!(harness.status_notifier.is_some());

    let mut ws = pair_and_open_ws(
        &harness,
        "Lead-Phone",
        vec!["ws-confidential".into()],
        vec![
            WorkspacePerm::View,
            WorkspacePerm::Write,
            WorkspacePerm::Manage,
        ],
    )
    .await;

    let mut frames = Vec::new();
    let created = rpc_call(
        &mut ws,
        1,
        "session.create",
        serde_json::json!({
            "workspaceId": "ws-confidential",
            "toolId": "claude-sim",
            "cols": 80,
            "rows": 24
        }),
        &mut frames,
    )
    .await;
    let sid = created.result.unwrap()["session"]["sessionId"]
        .as_u64()
        .unwrap() as u32;

    // 1. After 500ms output silence, weak hint transitions to `MaybeWaitingInput`, firing HTTPS status push!
    let (raw_http_1, json_1) = tokio::time::timeout(Duration::from_secs(5), hook_rx.recv())
        .await
        .expect("timed out waiting for MaybeAttention HTTPS push")
        .unwrap();
    assert_eq!(json_1["title"], "MLCA 状态提醒");
    assert_eq!(
        json_1["body"],
        format!("托管会话 #{sid} (claude-code) 状态变更为：可能待查看")
    );
    assert!(json_1["timestamp"].as_u64().unwrap() > 1_700_000_000);

    // 2. Closing session fires `Exited` HTTPS status push!
    let _ = rpc_call(
        &mut ws,
        2,
        "session.close",
        serde_json::json!({ "sessionId": sid }),
        &mut frames,
    )
    .await;
    let (raw_http_2, json_2) = tokio::time::timeout(Duration::from_secs(5), hook_rx.recv())
        .await
        .expect("timed out waiting for Exited HTTPS push")
        .unwrap();
    assert_eq!(
        json_2["body"],
        format!("托管会话 #{sid} (claude-code) 状态变更为：已退出")
    );

    // 3. Verify all 4 red lines (`docs/05 §4.2`) across the ENTIRE raw HTTP requests (headers + JSON body):
    for raw in [&raw_http_1, &raw_http_2] {
        assert!(!raw.contains("CONFIDENTIAL_BANK_REPO_PATH"));
        assert!(!raw.contains("ws-confidential"));
        assert!(!raw.contains("Confidential Project"));
        assert!(!raw.contains("SECRET_API_RESPONSE_BODY_9911"));
        assert!(!raw.contains("Do you want to run"));
        assert!(!raw.contains(TEST_FQDN));
    }

    hook_server.abort();
}
