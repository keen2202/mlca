#![deny(warnings)]

use futures_util::{SinkExt, StreamExt};
use mlca_authn_web::{
    MockTailscaleClient, SoftwareAuthenticator, SoftwareKeyAlgorithm, WhoIsIdentity,
};
use mlca_authz::{PairingRequest, UnifiedAuthRegistry};
use mlca_daemon::admin_ipc::{
    send_admin_request, spawn_admin_ipc_server, AdminRequest, AdminResponse,
};
use mlca_daemon::doctor::{run_doctor, run_doctor_with_config_path, CheckStatus};
use mlca_daemon::load_embedded_assets;
use mlca_daemon::server::{serve_tls_listener, DaemonRuntime};
use mlca_protocol::rpc::error_codes;
use mlca_protocol::{
    InputAckStatus, InputMode, JsonRpcNotification, JsonRpcRequest, JsonRpcResponse, MlcaConfig,
    WireFrame, WorkspacePerm, CSRF_HEADER_NAME, CSRF_HEADER_VALUE, WS_SUBPROTOCOL,
};
use mlca_pty::{
    default_platform_driver, SessionManager, SystemWslProbeRunner, WslCommandOutput, WslProbeError,
    WslProbeRunner,
};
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

const TEST_FQDN: &str = "linux-host.tailnet-test.ts.net";
const TEST_PORT: u16 = 8443;
const TEST_ORIGIN: &str = "https://linux-host.tailnet-test.ts.net:8443";

struct TestCertBundle {
    ca_der: Vec<u8>,
    cert_path: PathBuf,
    key_path: PathBuf,
}

fn generate_test_ca_and_leaf(dir: &Path, san: &str) -> TestCertBundle {
    let mut ca_params = CertificateParams::default();
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "MLCA Stage2 Test Root CA");
    ca_params.distinguished_name = ca_dn;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut inter_params = CertificateParams::default();
    let mut inter_dn = DistinguishedName::new();
    inter_dn.push(DnType::CommonName, "MLCA Stage2 Test Intermediate CA");
    inter_params.distinguished_name = inter_dn;
    inter_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    inter_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let inter_key = KeyPair::generate().unwrap();
    let inter_cert = inter_params
        .signed_by(&inter_key, &ca_cert, &ca_key)
        .unwrap();

    let mut leaf_params = CertificateParams::new(vec![san.to_owned()]).unwrap();
    let mut leaf_dn = DistinguishedName::new();
    leaf_dn.push(DnType::CommonName, san);
    leaf_params.distinguished_name = leaf_dn;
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

    TestCertBundle {
        ca_der: ca_cert.der().to_vec(),
        cert_path,
        key_path,
    }
}

fn build_test_root_store(ca_der: &[u8]) -> Arc<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_der.to_vec()))
        .expect("valid test CA");
    Arc::new(roots)
}

fn build_tls_connector(ca_der: &[u8]) -> TlsConnector {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_der.to_vec()))
        .expect("valid test CA");
    let client_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(client_cfg))
}

struct TestServer {
    addr: SocketAddr,
    ca_der: Vec<u8>,
    data_dir: PathBuf,
    mock_ts: Arc<MockTailscaleClient>,
    registry: Arc<UnifiedAuthRegistry>,
    session_manager: Arc<SessionManager>,
    server_task: tokio::task::JoinHandle<()>,
    admin_task: tokio::task::JoinHandle<()>,
    _tmp: TempDir,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.session_manager.close_all();
        self.server_task.abort();
        self.admin_task.abort();
    }
}

async fn start_stage2_server(cfg_toml_fn: impl FnOnce(&Path, &Path) -> String) -> TestServer {
    let tmp = TempDir::new().unwrap();
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    let certs = generate_test_ca_and_leaf(tmp.path(), TEST_FQDN);

    let cfg_str = cfg_toml_fn(&certs.cert_path, &certs.key_path);
    let config = MlcaConfig::parse_and_validate(&cfg_str).unwrap();

    let mock_ts = Arc::new(MockTailscaleClient::new("user-1", "dev@example.com"));
    mock_ts.set_default_identity(WhoIsIdentity {
        stable_node_id: "node-stage2".into(),
        user_id: "user-1".into(),
        login_name: "dev@example.com".into(),
    });

    let runtime = DaemonRuntime::build_with_root_store(
        config,
        data_dir.clone(),
        default_platform_driver(),
        Arc::new(SystemWslProbeRunner),
        Arc::clone(&mock_ts) as Arc<dyn mlca_authn_web::TailscaleClient>,
        load_embedded_assets(),
        build_test_root_store(&certs.ca_der),
    )
    .unwrap();

    let tls_cfg = runtime.cert_resolver.build_server_config().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let registry = Arc::clone(&runtime.registry);
    let session_manager = Arc::clone(&runtime.session_manager);
    let admin_task = spawn_admin_ipc_server(
        &data_dir,
        Arc::clone(&runtime.config),
        Arc::clone(&runtime.registry),
        Arc::clone(&runtime.session_manager),
    )
    .unwrap();
    let router = runtime.router.clone();
    let server_task = tokio::spawn(async move {
        serve_tls_listener(listener, acceptor, router).await;
    });

    TestServer {
        addr,
        ca_der: certs.ca_der,
        data_dir,
        mock_ts,
        registry,
        session_manager,
        server_task,
        admin_task,
        _tmp: tmp,
    }
}

struct HttpResp {
    status: u16,
    headers: HashMap<String, String>,
    body: String,
}

async fn https_request(
    addr: SocketAddr,
    ca_der: &[u8],
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &str,
) -> HttpResp {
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
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);

    tls.write_all(req.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();

    let mut raw = Vec::new();
    let _ = tls.read_to_end(&mut raw).await;

    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP response");
    let head_str = String::from_utf8_lossy(&raw[..sep]);
    let mut lines = head_str.lines();
    let status_line = lines.next().unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let body_bytes = &raw[sep + 4..];
    let body = if headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false)
    {
        decode_chunked(body_bytes)
    } else {
        String::from_utf8_lossy(body_bytes).into_owned()
    };

    HttpResp {
        status,
        headers,
        body,
    }
}

fn decode_chunked(mut input: &[u8]) -> String {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = input.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let sz_str = std::str::from_utf8(&input[..crlf])
            .unwrap_or("0")
            .split(';')
            .next()
            .unwrap_or("0")
            .trim();
        let sz = usize::from_str_radix(sz_str, 16).unwrap_or(0);
        input = &input[crlf + 2..];
        if sz == 0 || input.len() < sz + 2 {
            break;
        }
        out.extend_from_slice(&input[..sz]);
        input = &input[sz + 2..];
    }
    String::from_utf8_lossy(&out).into_owned()
}

type TlsWsStream = WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>;

async fn connect_ws(
    addr: SocketAddr,
    ca_der: &[u8],
    cookie_pair: &str,
    ticket: &str,
) -> TlsWsStream {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let connector = build_tls_connector(ca_der);
    let sni = ServerName::try_from(TEST_FQDN.to_owned()).unwrap();
    let tls = connector.connect(sni, tcp).await.unwrap();

    let req = WsRequest::builder()
        .uri(format!("wss://{TEST_FQDN}:{TEST_PORT}/v1/ws"))
        .header("Host", format!("{TEST_FQDN}:{TEST_PORT}"))
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("Origin", TEST_ORIGIN)
        .header("Cookie", cookie_pair)
        .header(
            "Sec-WebSocket-Protocol",
            format!("{WS_SUBPROTOCOL}, ticket.{ticket}"),
        )
        .body(())
        .unwrap();
    tokio_tungstenite::client_async(req, tls).await.unwrap().0
}

async fn pair_and_connect(
    srv: &TestServer,
    label: &str,
    workspaces: Vec<String>,
    perms: Vec<WorkspacePerm>,
    alg: SoftwareKeyAlgorithm,
) -> (String, TlsWsStream) {
    let pair = srv
        .registry
        .start_pairing(PairingRequest {
            label: label.into(),
            allowed_workspaces: workspaces,
            perms,
            replace_device_id: None,
        })
        .unwrap();

    let begin = https_request(
        srv.addr,
        &srv.ca_der,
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
    assert_eq!(begin.status, 200);
    let begin_v: serde_json::Value = serde_json::from_str(&begin.body).unwrap();

    let mut auth = SoftwareAuthenticator::generate(alg, TEST_FQDN, TEST_ORIGIN);
    let finish_body = auth.make_registration_json(
        begin_v["challengeId"].as_str().unwrap(),
        begin_v["publicKey"]["challenge"].as_str().unwrap(),
    );
    let finish = https_request(
        srv.addr,
        &srv.ca_der,
        "POST",
        "/v1/auth/pair/finish",
        &[
            ("Origin", TEST_ORIGIN),
            (CSRF_HEADER_NAME, CSRF_HEADER_VALUE),
            ("Content-Type", "application/json"),
        ],
        &finish_body.to_string(),
    )
    .await;
    assert_eq!(finish.status, 200);

    let cookie_pair = finish
        .headers
        .get("set-cookie")
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let device_id = serde_json::from_str::<serde_json::Value>(&finish.body).unwrap()["deviceId"]
        .as_str()
        .unwrap()
        .to_owned();

    let ticket_resp = https_request(
        srv.addr,
        &srv.ca_der,
        "POST",
        "/v1/auth/ws-ticket",
        &[
            ("Origin", TEST_ORIGIN),
            (CSRF_HEADER_NAME, CSRF_HEADER_VALUE),
            ("Cookie", &cookie_pair),
        ],
        "",
    )
    .await;
    assert_eq!(ticket_resp.status, 200);
    let ticket = serde_json::from_str::<serde_json::Value>(&ticket_resp.body).unwrap()["wsTicket"]
        .as_str()
        .unwrap()
        .to_owned();

    let ws = connect_ws(srv.addr, &srv.ca_der, &cookie_pair, &ticket).await;
    (device_id, ws)
}

async fn send_rpc(
    ws: &mut TlsWsStream,
    id: u64,
    method: &str,
    params: serde_json::Value,
    extra: &mut Vec<WireFrame>,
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
        let remain = deadline.saturating_duration_since(Instant::now());
        let msg = tokio::time::timeout(remain, ws.next())
            .await
            .expect("RPC response timeout")
            .expect("WS ended")
            .expect("WS error");
        if let TungMessage::Binary(b) = msg {
            let decoded = WireFrame::decode(&b).unwrap();
            if let WireFrame::ControlRpc { ref json } = decoded {
                if let Ok(resp) = serde_json::from_str::<JsonRpcResponse>(json) {
                    if resp.id == mlca_protocol::JsonRpcId::Number(id) {
                        return resp;
                    }
                }
            }
            extra.push(decoded);
        }
    }
}

// ============================================================================
// STAGE 2 TEST 1: Local Admin CLI Sessions + Process-Group Cleanup (0 Orphans)
// ============================================================================

#[tokio::test]
async fn stage2_local_cli_sessions_admin_ipc_and_process_group_cleanup() {
    let dir = TempDir::new().unwrap();
    let pid_file = dir.path().join("grandchild.pid");
    let script = dir.path().join("spawn_grandchild.py");
    std::fs::write(
        &script,
        format!(
            r#"
import subprocess, sys, time
p = subprocess.Popen(["/bin/sleep", "60"])
with open({pid_file:?}, "w") as f:
    f.write(str(p.pid))
sys.stdout.write("GRANDCHILD_READY\r\n")
sys.stdout.flush()
time.sleep(60)
"#,
            pid_file = pid_file.to_string_lossy()
        ),
    )
    .unwrap();

    let srv = start_stage2_server(|cert, key| {
        format!(
            r#"
[network]
listen_port = {TEST_PORT}
tailnet_fqdn = "{TEST_FQDN}"
tls_cert_path = "{}"
tls_key_path = "{}"

[[workspaces]]
id = "linux-main"
display_name = "Remote Linux Main"
kind = "local"
cwd = "{}"

[[tools]]
id = "tree-cli"
display_name = "Process Tree Tool"
family = "custom"
program = "/usr/bin/python3"
args = ["{}"]
allowed_workspaces = ["linux-main"]
"#,
            cert.display(),
            key.display(),
            dir.path().display(),
            script.display()
        )
    })
    .await;

    // 1. Create managed session via local Admin IPC (`mlca sessions create`, `docs/01 §2.1`)
    let created = send_admin_request(
        &srv.data_dir,
        &AdminRequest::SessionCreate {
            workspace_id: "linux-main".into(),
            tool_id: "tree-cli".into(),
            cols: 90,
            rows: 25,
        },
    )
    .await
    .unwrap();
    let sess1_id = match created {
        AdminResponse::SessionCreated { session } => {
            assert_eq!(session.session_id, 1);
            assert_eq!(session.cols, 90);
            assert_eq!(session.rows, 25);
            session.session_id
        }
        other => panic!("expected SessionCreated, got {other:?}"),
    };

    // 2. Verify `mlca sessions list` sees the managed session
    let listed = send_admin_request(&srv.data_dir, &AdminRequest::SessionsList)
        .await
        .unwrap();
    match listed {
        AdminResponse::Sessions { sessions } => {
            assert_eq!(sessions.len(), 1);
            assert_eq!(sessions[0].session_id, sess1_id);
        }
        other => panic!("expected Sessions, got {other:?}"),
    }

    // 3. Remote view-only device sees & attaches to the host-created session!
    let (_dev, mut ws) = pair_and_connect(
        &srv,
        "ViewerPhone",
        vec!["linux-main".into()],
        vec![WorkspacePerm::View],
        SoftwareKeyAlgorithm::Es256,
    )
    .await;
    let mut extra = Vec::new();
    let r_list = send_rpc(&mut ws, 1, "session.list", serde_json::json!({}), &mut extra).await;
    assert_eq!(r_list.result.unwrap()["sessions"][0]["sessionId"], 1);

    // Wait for grandchild PID file to appear
    let mut grandchild_pid: i32 = 0;
    for _ in 0..40 {
        if let Ok(raw) = std::fs::read_to_string(&pid_file) {
            if let Ok(pid) = raw.trim().parse::<i32>() {
                grandchild_pid = pid;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(grandchild_pid > 0, "grandchild process should have started");

    // 4. Close session via local Admin IPC (`mlca sessions close 1`):
    // MUST kill entire process group (child + grandchild, 0 orphans)!
    let closed = send_admin_request(
        &srv.data_dir,
        &AdminRequest::SessionClose {
            session_id: sess1_id,
        },
    )
    .await
    .unwrap();
    assert!(matches!(closed, AdminResponse::SessionClosed { session_id: 1 }));

    // Confirm grandchild is terminated (either fully reaped or Zombie `Z` in containers without a reaping PID 1).
    let mut grandchild_dead = false;
    let mut last_status = String::new();
    for _ in 0..30 {
        let status_path = format!("/proc/{grandchild_pid}/status");
        match std::fs::read_to_string(&status_path) {
            Err(_) => {
                grandchild_dead = true;
                break;
            }
            Ok(content) => {
                let state_line = content
                    .lines()
                    .find(|l| l.starts_with("State:"))
                    .unwrap_or("")
                    .to_owned();
                last_status = state_line.clone();
                if state_line.contains("\tZ") || state_line.contains(" Z ") || state_line.contains("\tX") {
                    grandchild_dead = true;
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        grandchild_dead,
        "session.close MUST terminate entire child process group including grandchild PID {grandchild_pid} (last status: {last_status})"
    );

    // 5. Creating another session MUST assign strictly monotonic non-reused session_id == 2 (`docs/03 §1.1`)
    let created2 = send_admin_request(
        &srv.data_dir,
        &AdminRequest::SessionCreate {
            workspace_id: "linux-main".into(),
            tool_id: "tree-cli".into(),
            cols: 80,
            rows: 24,
        },
    )
    .await
    .unwrap();
    match created2 {
        AdminResponse::SessionCreated { session } => assert_eq!(session.session_id, 2),
        other => panic!("expected SessionCreated #2, got {other:?}"),
    }
}

// ============================================================================
// STAGE 2 TEST 2: `mlca doctor` Preflight Diagnostics (Pass / Warn / Fail)
// ============================================================================

struct FixedWslProbe {
    uid: u32,
    user: String,
}

impl WslProbeRunner for FixedWslProbe {
    fn run_wsl_exec(
        &self,
        _distro: &str,
        _wsl_user: &str,
        exec_args: &[&str],
    ) -> Result<WslCommandOutput, WslProbeError> {
        match exec_args {
            ["/usr/bin/id", "-u"] => Ok(WslCommandOutput {
                exit_code: 0,
                stdout: format!("{}\n", self.uid),
                stderr: String::new(),
            }),
            ["/usr/bin/id", "-un"] => Ok(WslCommandOutput {
                exit_code: 0,
                stdout: format!("{}\n", self.user),
                stderr: String::new(),
            }),
            _ => Err(WslProbeError::ExecFailed("unexpected probe args".into())),
        }
    }
}

#[tokio::test]
async fn stage2_doctor_preflight_checks_pass_warn_and_fail_modes() {
    let tmp = TempDir::new().unwrap();
    let certs = generate_test_ca_and_leaf(tmp.path(), TEST_FQDN);
    let roots = build_test_root_store(&certs.ca_der);

    let cfg = MlcaConfig::parse_and_validate(&format!(
        r#"
[network]
listen_port = {TEST_PORT}
tailnet_fqdn = "{TEST_FQDN}"
tls_cert_path = "{}"
tls_key_path = "{}"

[[workspaces]]
id = "ws-wsl"
display_name = "WSL2 Repo"
kind = "wsl2"
distro = "Ubuntu-24.04"
wsl_user = "dev"
cwd = "/home/dev/repo"

[[workspaces]]
id = "ws-local"
display_name = "Local Repo"
kind = "local"
cwd = "{}"

[[tools]]
id = "codex-wsl"
display_name = "Codex"
family = "codex"
program = "/home/dev/.local/bin/codex"
allowed_workspaces = ["ws-wsl"]

[[tools]]
id = "local-cat"
display_name = "Local Tool"
family = "custom"
program = "/bin/cat"
allowed_workspaces = ["ws-local"]
"#,
        certs.cert_path.display(),
        certs.key_path.display(),
        tmp.path().display()
    ))
    .unwrap();

    let ts = MockTailscaleClient::new("u1", "dev@example.com");
    let ts_addrs = Ok(vec![SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(100, 100, 1, 10)),
        TEST_PORT,
    )]);

    // Case A: Everything healthy -> PASS (0 failures, 0 warnings)
    let ok_probe = FixedWslProbe {
        uid: 1000,
        user: "dev".into(),
    };
    let rep_ok = run_doctor(
        &cfg,
        Some(Arc::clone(&roots)),
        &ok_probe,
        &ts,
        Some(ts_addrs.clone()),
    )
    .await;
    assert!(rep_ok.is_ok(), "healthy host must pass doctor: {:?}", rep_ok.checks);
    assert_eq!(rep_ok.warn_count(), 0);

    // Case B: Tailscale Exit Node active -> still OK, with explicit WARN on `hygiene.exit_node`
    ts.set_exit_node_active(true, Some("exit-node-1".into()));
    let rep_warn = run_doctor(
        &cfg,
        Some(Arc::clone(&roots)),
        &ok_probe,
        &ts,
        Some(ts_addrs.clone()),
    )
    .await;
    assert!(rep_warn.is_ok());
    assert!(rep_warn
        .checks
        .iter()
        .any(|c| c.name == "hygiene.exit_node" && c.status == CheckStatus::Warn));

    // Case C: WSL2 probe resolves UID 0 (root alias) -> MUST FAIL on `workspace.ws-wsl`!
    let root_probe = FixedWslProbe {
        uid: 0,
        user: "dev".into(),
    };
    let rep_fail = run_doctor(
        &cfg,
        Some(Arc::clone(&roots)),
        &root_probe,
        &ts,
        Some(ts_addrs),
    )
    .await;
    assert!(!rep_fail.is_ok());
    assert!(rep_fail
        .checks
        .iter()
        .any(|c| c.name == "workspace.ws-wsl" && c.status == CheckStatus::Fail));
}

// ============================================================================
// STAGE 2 TEST 3: Online `devices update` Workspace Narrowing & Role Downgrade
// ============================================================================

#[tokio::test]
async fn stage2_online_device_update_pushes_detach_catalog_and_view_only() {
    let dir = TempDir::new().unwrap();
    let srv = start_stage2_server(|cert, key| {
        format!(
            r#"
[network]
listen_port = {TEST_PORT}
tailnet_fqdn = "{TEST_FQDN}"
tls_cert_path = "{}"
tls_key_path = "{}"

[[workspaces]]
id = "ws-a"
display_name = "Workspace A"
kind = "local"
cwd = "{}"

[[workspaces]]
id = "ws-b"
display_name = "Workspace B"
kind = "local"
cwd = "{}"

[[tools]]
id = "cat-tool"
display_name = "Cat"
family = "custom"
program = "/bin/cat"
allowed_workspaces = ["ws-a", "ws-b"]
"#,
            cert.display(),
            key.display(),
            dir.path().display(),
            dir.path().display()
        )
    })
    .await;

    let (dev_id, mut ws) = pair_and_connect(
        &srv,
        "WorkPhone",
        vec!["ws-a".into(), "ws-b".into()],
        vec![
            WorkspacePerm::View,
            WorkspacePerm::Write,
            WorkspacePerm::Manage,
        ],
        SoftwareKeyAlgorithm::EdDsa,
    )
    .await;

    let mut extra = Vec::new();
    let s1 = send_rpc(
        &mut ws,
        1,
        "session.create",
        serde_json::json!({ "workspaceId": "ws-a", "toolId": "cat-tool", "cols": 80, "rows": 24 }),
        &mut extra,
    )
    .await
    .result
    .unwrap()["session"]["sessionId"]
        .as_u64()
        .unwrap() as u32;
    let s2 = send_rpc(
        &mut ws,
        2,
        "session.create",
        serde_json::json!({ "workspaceId": "ws-b", "toolId": "cat-tool", "cols": 80, "rows": 24 }),
        &mut extra,
    )
    .await
    .result
    .unwrap()["session"]["sessionId"]
        .as_u64()
        .unwrap() as u32;

    // Attach to BOTH sessions (without holding write lock on either to also test observer canAcquire update!)
    let _ = send_rpc(
        &mut ws,
        3,
        "session.attach",
        serde_json::json!({ "sessionId": s1 }),
        &mut extra,
    )
    .await;
    let _ = send_rpc(
        &mut ws,
        4,
        "session.attach",
        serde_json::json!({ "sessionId": s2 }),
        &mut extra,
    )
    .await;

    // Online downgrade via Admin IPC: remove `ws-b` AND downgrade `ws-a` to `view` ONLY!
    let upd = send_admin_request(
        &srv.data_dir,
        &AdminRequest::DevicesUpdate {
            device_id: dev_id,
            workspaces: vec!["ws-a".into()],
            perms: vec![WorkspacePerm::View],
        },
    )
    .await
    .unwrap();
    assert!(matches!(upd, AdminResponse::Updated { .. }));

    // Expect all three live push notifications:
    // 1. `session.detached` for s2 (`ws-b` removed)
    // 2. `session.updated` for s1 (`youCanAcquire == false`)
    // 3. `catalog.updated` containing ONLY `ws-a` with `["view"]`
    let mut saw_detached_s2 = false;
    let mut saw_s1_view_only = false;
    let mut saw_catalog_narrowed = false;

    let _ = tokio::time::timeout(Duration::from_secs(3), async {
        while !(saw_detached_s2 && saw_s1_view_only && saw_catalog_narrowed) {
            if let Some(Ok(TungMessage::Binary(b))) = ws.next().await {
                if let WireFrame::ControlRpc { json } = WireFrame::decode(&b).unwrap() {
                    if let Ok(notif) = serde_json::from_str::<JsonRpcNotification>(&json) {
                        match notif.method.as_str() {
                            "session.detached" => {
                                if notif.params["sessionId"].as_u64() == Some(u64::from(s2)) {
                                    saw_detached_s2 = true;
                                }
                            }
                            "session.updated" => {
                                if notif.params["session"]["sessionId"].as_u64()
                                    == Some(u64::from(s1))
                                    && notif.params["session"]["writeLease"]["youCanAcquire"]
                                        == false
                                {
                                    saw_s1_view_only = true;
                                }
                            }
                            "catalog.updated" => {
                                let ws_list = notif.params["workspaces"].as_array().unwrap();
                                if ws_list.len() == 1
                                    && ws_list[0]["workspaceId"] == "ws-a"
                                    && notif.params["workspaceRoles"]["ws-a"]
                                        == serde_json::json!(["view"])
                                {
                                    saw_catalog_narrowed = true;
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    })
    .await;

    assert!(saw_detached_s2, "expected live session.detached for revoked ws-b");
    assert!(
        saw_s1_view_only,
        "expected live session.updated flipping youCanAcquire=false on ws-a"
    );
    assert!(
        saw_catalog_narrowed,
        "expected live catalog.updated narrowing workspaces to ws-a view-only"
    );

    // Re-attaching to s2 MUST now fail with FORBIDDEN_WORKSPACE
    let reattach_s2 = send_rpc(
        &mut ws,
        5,
        "session.attach",
        serde_json::json!({ "sessionId": s2 }),
        &mut extra,
    )
    .await;
    assert_eq!(
        reattach_s2.error.as_ref().unwrap().code,
        error_codes::FORBIDDEN_WORKSPACE
    );
}

// ============================================================================
// STAGE 2 TEST 4: Observer Resize Snapshot Sync + Scrollback Retention
// ============================================================================

#[tokio::test]
async fn stage2_observer_receives_resize_snapshot_and_scrollback_tail() {
    let dir = TempDir::new().unwrap();
    let script = dir.path().join("scroll_and_wait.py");
    std::fs::write(
        &script,
        r#"
import sys, time
for i in range(1, 35):
    sys.stdout.write(f"SCROLL_HISTORY_{i:02d}\r\n")
sys.stdout.write("READY_AT_BOTTOM> ")
sys.stdout.flush()
time.sleep(10)
"#,
    )
    .unwrap();

    let srv = start_stage2_server(|cert, key| {
        format!(
            r#"
[network]
listen_port = {TEST_PORT}
tailnet_fqdn = "{TEST_FQDN}"
tls_cert_path = "{}"
tls_key_path = "{}"

[[workspaces]]
id = "ws-sync"
display_name = "Sync WS"
kind = "local"
cwd = "{}"

[[tools]]
id = "scroller"
display_name = "Scroller"
family = "codex"
program = "/usr/bin/python3"
args = ["{}"]
allowed_workspaces = ["ws-sync"]
"#,
            cert.display(),
            key.display(),
            dir.path().display(),
            script.display()
        )
    })
    .await;

    let (_dev_w, mut ws_writer) = pair_and_connect(
        &srv,
        "DesktopWriter",
        vec!["ws-sync".into()],
        vec![
            WorkspacePerm::View,
            WorkspacePerm::Write,
            WorkspacePerm::Manage,
        ],
        SoftwareKeyAlgorithm::Es256,
    )
    .await;
    let (_dev_o, mut ws_observer) = pair_and_connect(
        &srv,
        "MobileObserver",
        vec!["ws-sync".into()],
        vec![WorkspacePerm::View],
        SoftwareKeyAlgorithm::EdDsa,
    )
    .await;

    let mut extra_w = Vec::new();
    let sess_id = send_rpc(
        &mut ws_writer,
        1,
        "session.create",
        serde_json::json!({ "workspaceId": "ws-sync", "toolId": "scroller", "cols": 80, "rows": 12 }),
        &mut extra_w,
    )
    .await
    .result
    .unwrap()["session"]["sessionId"]
        .as_u64()
        .unwrap() as u32;

    tokio::time::sleep(Duration::from_millis(200)).await;

    // Observer attaches -> MUST receive initial snapshot containing BOTH active viewport AND scrollback lines!
    let mut extra_o = Vec::new();
    let _ = send_rpc(
        &mut ws_observer,
        10,
        "session.attach",
        serde_json::json!({ "sessionId": sess_id }),
        &mut extra_o,
    )
    .await;

    let mut first_snap = String::new();
    for f in extra_o.drain(..) {
        if let WireFrame::ScreenSnapshot { payload, .. } = f {
            first_snap = String::from_utf8_lossy(&payload).into_owned();
        }
    }
    if first_snap.is_empty() {
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(Ok(TungMessage::Binary(b))) = ws_observer.next().await {
                if let WireFrame::ScreenSnapshot { payload, .. } = WireFrame::decode(&b).unwrap() {
                    first_snap = String::from_utf8_lossy(&payload).into_owned();
                    break;
                }
            }
        })
        .await;
    }
    assert!(
        first_snap.contains("READY_AT_BOTTOM>"),
        "snapshot must contain visible viewport"
    );
    assert!(
        first_snap.contains("SCROLL_HISTORY_20"),
        "snapshot must preserve visible scrollback tail above viewport (`docs/03 §2.2`)"
    );

    // Writer acquires write, unlocks via FLOW_ACK, then resizes to 96x28 ->
    // Observer MUST receive a synchronized `0x03 SCREEN_SNAPSHOT` at 96x28!
    let acq = send_rpc(
        &mut ws_writer,
        2,
        "session.acquire_write",
        serde_json::json!({ "sessionId": sess_id, "cols": 80, "rows": 12 }),
        &mut extra_w,
    )
    .await
    .result
    .unwrap();
    let epoch = acq["leaseEpoch"].as_u64().unwrap();
    let sync_seq = acq["syncWireSeq"].as_u64().unwrap();
    ws_writer
        .send(TungMessage::Binary(
            WireFrame::FlowAck {
                session_id: sess_id,
                acked_wire_bytes: sync_seq,
            }
            .encode(),
        ))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    let resize_r = send_rpc(
        &mut ws_writer,
        3,
        "session.resize",
        serde_json::json!({ "sessionId": sess_id, "leaseEpoch": epoch, "cols": 96, "rows": 28 }),
        &mut extra_w,
    )
    .await
    .result
    .unwrap();
    let target_gen = resize_r["screenGen"].as_u64().unwrap();

    let mut observer_got_resized_snap = false;
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(Ok(TungMessage::Binary(b))) = ws_observer.next().await {
            if let WireFrame::ScreenSnapshot {
                cols: 96,
                rows: 28,
                screen_gen,
                ..
            } = WireFrame::decode(&b).unwrap()
            {
                if screen_gen == target_gen {
                    observer_got_resized_snap = true;
                    break;
                }
            }
        }
    })
    .await;
    assert!(
        observer_got_resized_snap,
        "read-only observer MUST receive fresh 96x28 SCREEN_SNAPSHOT on writer resize"
    );
}

// ============================================================================
// STAGE 2 TEST 5: Multi-CLI TUI Behavior (Weak Attention Hint, Bracketed Paste)
//                 + Real Local Linux Non-Root `agy --version` Smoke Check
// ============================================================================

#[tokio::test]
async fn stage2_multi_cli_tui_prompts_bracketed_paste_and_real_local_agy_smoke() {
    let dir = TempDir::new().unwrap();
    let paste_log = dir.path().join("paste_received.bin");
    let tui_script = dir.path().join("mock_agent_cli.py");
    std::fs::write(
        &tui_script,
        format!(
            r#"
import os, sys, tty

fd = sys.stdin.fileno()
tty.setraw(fd)

# Simulate interactive coding-agent prompt waiting for manual confirmation
sys.stdout.buffer.write(b"Agent proposes editing src/app.rs\r\nDo you want to proceed? [y/N] ")
sys.stdout.buffer.flush()

buf = b""
while True:
    chunk = os.read(fd, 4096)
    if not chunk:
        break
    buf += chunk
    with open({paste_log:?}, "wb") as f:
        f.write(buf)
    if b"\x1b[201~" in buf:
        sys.stdout.buffer.write(b"\r\nPASTE_ACCEPTED\r\n")
        sys.stdout.flush()
        break
"#,
            paste_log = paste_log.to_string_lossy()
        ),
    )
    .unwrap();

    let agy_bin = Path::new("/home/keen2206/.local/bin/agy");
    let agy_tool_toml = if agy_bin.is_file() {
        format!(
            r#"
[[tools]]
id = "agy-version"
display_name = "Google Antigravity CLI"
family = "antigravity"
program = "{}"
args = ["--version"]
allowed_workspaces = ["linux-dev"]
"#,
            agy_bin.display()
        )
    } else {
        String::new()
    };

    let srv = start_stage2_server(|cert, key| {
        format!(
            r#"
[network]
listen_port = {TEST_PORT}
tailnet_fqdn = "{TEST_FQDN}"
tls_cert_path = "{}"
tls_key_path = "{}"

[[workspaces]]
id = "linux-dev"
display_name = "Linux Dev"
kind = "local"
cwd = "{}"

[[tools]]
id = "claude-sim"
display_name = "Claude Code Simulated TUI"
family = "claude-code"
program = "/usr/bin/python3"
args = ["{}"]
allowed_workspaces = ["linux-dev"]
{agy_tool_toml}
"#,
            cert.display(),
            key.display(),
            dir.path().display(),
            tui_script.display()
        )
    })
    .await;

    let (_dev, mut ws) = pair_and_connect(
        &srv,
        "DevLaptop",
        vec!["linux-dev".into()],
        vec![
            WorkspacePerm::View,
            WorkspacePerm::Write,
            WorkspacePerm::Manage,
        ],
        SoftwareKeyAlgorithm::Es256,
    )
    .await;

    let mut extra = Vec::new();
    let sess_id = send_rpc(
        &mut ws,
        1,
        "session.create",
        serde_json::json!({ "workspaceId": "linux-dev", "toolId": "claude-sim", "cols": 100, "rows": 30 }),
        &mut extra,
    )
    .await
    .result
    .unwrap()["session"]["sessionId"]
        .as_u64()
        .unwrap() as u32;

    let acq = send_rpc(
        &mut ws,
        2,
        "session.acquire_write",
        serde_json::json!({ "sessionId": sess_id, "cols": 100, "rows": 30 }),
        &mut extra,
    )
    .await
    .result
    .unwrap();
    let epoch = acq["leaseEpoch"].as_u64().unwrap();
    let sync_seq = acq["syncWireSeq"].as_u64().unwrap();
    ws.send(TungMessage::Binary(
        WireFrame::FlowAck {
            session_id: sess_id,
            acked_wire_bytes: sync_seq,
        }
        .encode(),
    ))
    .await
    .unwrap();

    // Wait > 500ms quiet threshold so non-authoritative weak hint transitions to `maybe_waiting_input`
    // AND assert ZERO terminal prompt text is leaked inside the JSON-RPC notification!
    let mut saw_weak_hint = false;
    let _ = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(Ok(TungMessage::Binary(b))) = ws.next().await {
            if let WireFrame::ControlRpc { json } = WireFrame::decode(&b).unwrap() {
                assert!(
                    !json.contains("src/app.rs") && !json.contains("[y/N]"),
                    "weak attention hint notification MUST NEVER leak terminal text (`docs/01 §3`): {json}"
                );
                if let Ok(notif) = serde_json::from_str::<JsonRpcNotification>(&json) {
                    if notif.method == "session.updated"
                        && notif.params["session"]["attentionHint"] == "maybe_waiting_input"
                    {
                        saw_weak_hint = true;
                        break;
                    }
                }
            }
        }
    })
    .await;
    assert!(saw_weak_hint, "expected non-authoritative maybe_waiting_input hint after quiet");

    // Send manual multi-line BracketedPaste -> must arrive wrapped in \x1b[200~...\x1b[201~ atomically!
    ws.send(TungMessage::Binary(
        WireFrame::PtyStdin {
            session_id: sess_id,
            lease_epoch: epoch,
            client_input_id: 1,
            input_mode: InputMode::BracketedPaste,
            payload: b"line1\nline2".to_vec(),
        }
        .encode(),
    ))
    .await
    .unwrap();

    let mut paste_delivered = false;
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(Ok(TungMessage::Binary(b))) = ws.next().await {
            if let WireFrame::InputAck {
                client_input_id: 1,
                status: InputAckStatus::Delivered,
                ..
            } = WireFrame::decode(&b).unwrap()
            {
                paste_delivered = true;
                break;
            }
        }
    })
    .await;
    assert!(paste_delivered);

    tokio::time::sleep(Duration::from_millis(100)).await;
    let recorded_paste = std::fs::read(&paste_log).unwrap();
    assert_eq!(recorded_paste, b"\x1b[200~line1\nline2\x1b[201~");

    // Real non-root Linux host smoke check with installed `agy --version` (if present on host)
    if agy_bin.is_file() {
        let agy_r = send_rpc(
            &mut ws,
            20,
            "session.create",
            serde_json::json!({ "workspaceId": "linux-dev", "toolId": "agy-version", "cols": 80, "rows": 24 }),
            &mut extra,
        )
        .await;
        assert!(agy_r.error.is_none(), "agy spawn failed: {:?}", agy_r.error);
        let agy_sid = agy_r.result.unwrap()["session"]["sessionId"]
            .as_u64()
            .unwrap() as u32;

        // Wait briefly for `agy --version` to print version & exit cleanly with code 0
        tokio::time::sleep(Duration::from_millis(500)).await;
        let _ = send_rpc(
            &mut ws,
            21,
            "session.attach",
            serde_json::json!({ "sessionId": agy_sid }),
            &mut extra,
        )
        .await;
        let mut agy_output = String::new();
        for f in extra.drain(..) {
            if let WireFrame::ScreenSnapshot {
                session_id,
                payload,
                ..
            } = f
            {
                if session_id == agy_sid {
                    agy_output = String::from_utf8_lossy(&payload).into_owned();
                }
            }
        }
        if agy_output.is_empty() {
            let _ = tokio::time::timeout(Duration::from_secs(2), async {
                while let Some(Ok(TungMessage::Binary(b))) = ws.next().await {
                    if let WireFrame::ScreenSnapshot {
                        session_id,
                        payload,
                        ..
                    } = WireFrame::decode(&b).unwrap()
                    {
                        if session_id == agy_sid {
                            agy_output = String::from_utf8_lossy(&payload).into_owned();
                            break;
                        }
                    }
                }
            })
            .await;
        }
        assert!(
            agy_output.chars().any(|c| c.is_ascii_digit()),
            "real agy --version PTY output should contain version digits, got: {agy_output:?}"
        );
    }
}

// ============================================================================
// STAGE 2 TEST 6: Workspace Event Bus (Create/Close/Isolation), Handover Resize
//                 Observer Sync, Paste Breakout Sanitization & Doctor Audits
// ============================================================================

struct PathAwareWslProbe {
    cwd_exists: bool,
    tool_exec: bool,
}

impl WslProbeRunner for PathAwareWslProbe {
    fn supports_path_checks(&self) -> bool {
        true
    }

    fn run_wsl_exec(
        &self,
        _distro: &str,
        _wsl_user: &str,
        exec_args: &[&str],
    ) -> Result<WslCommandOutput, WslProbeError> {
        match exec_args {
            ["/usr/bin/id", "-u"] => Ok(WslCommandOutput {
                exit_code: 0,
                stdout: "1000\n".into(),
                stderr: String::new(),
            }),
            ["/usr/bin/id", "-un"] => Ok(WslCommandOutput {
                exit_code: 0,
                stdout: "dev\n".into(),
                stderr: String::new(),
            }),
            ["/usr/bin/test", "-d", _] => Ok(WslCommandOutput {
                exit_code: if self.cwd_exists { 0 } else { 1 },
                stdout: String::new(),
                stderr: String::new(),
            }),
            ["/usr/bin/test", "-x", _] => Ok(WslCommandOutput {
                exit_code: if self.tool_exec { 0 } else { 1 },
                stdout: String::new(),
                stderr: String::new(),
            }),
            other => Err(WslProbeError::ExecFailed(format!("unexpected: {other:?}"))),
        }
    }
}

#[tokio::test]
async fn stage2_workspace_event_bus_handover_observer_sync_paste_sanitization_and_doctor_audits() {
    let dir = TempDir::new().unwrap();
    let paste_log = dir.path().join("sanitized_paste.bin");
    let script = dir.path().join("paste_sink.py");
    std::fs::write(
        &script,
        format!(
            r#"
import os, sys, tty
fd = sys.stdin.fileno()
tty.setraw(fd)
sys.stdout.buffer.write(b"SINK_READY\r\n")
sys.stdout.buffer.flush()
buf = b""
while True:
    chunk = os.read(fd, 4096)
    if not chunk:
        break
    buf += chunk
    with open({paste_log:?}, "wb") as f:
        f.write(buf)
    if b"\x1b[201~" in buf:
        break
"#,
            paste_log = paste_log.to_string_lossy()
        ),
    )
    .unwrap();

    let srv = start_stage2_server(|cert, key| {
        format!(
            r#"
[network]
listen_port = {TEST_PORT}
tailnet_fqdn = "{TEST_FQDN}"
tls_cert_path = "{}"
tls_key_path = "{}"

[[workspaces]]
id = "ws-a"
display_name = "Workspace A"
kind = "local"
cwd = "{}"

[[workspaces]]
id = "ws-b"
display_name = "Workspace B"
kind = "local"
cwd = "{}"

[[tools]]
id = "paste-sink"
display_name = "Paste Sink"
family = "codex"
program = "/usr/bin/python3"
args = ["{}"]
allowed_workspaces = ["ws-a", "ws-b"]
"#,
            cert.display(),
            key.display(),
            dir.path().display(),
            dir.path().display(),
            script.display()
        )
    })
    .await;

    // Pair Desktop (ws-a ONLY, view+write) and Mobile (ws-a+ws-b, view+write+manage).
    let (_dev_d, mut ws_desktop) = pair_and_connect(
        &srv,
        "Desktop-WsA",
        vec!["ws-a".into()],
        vec![WorkspacePerm::View, WorkspacePerm::Write],
        SoftwareKeyAlgorithm::Es256,
    )
    .await;
    let (_dev_m, mut ws_mobile) = pair_and_connect(
        &srv,
        "Mobile-All",
        vec!["ws-a".into(), "ws-b".into()],
        vec![
            WorkspacePerm::View,
            WorkspacePerm::Write,
            WorkspacePerm::Manage,
        ],
        SoftwareKeyAlgorithm::EdDsa,
    )
    .await;

    // 1. Desktop queries `session.list` -> enables real-time workspace-scoped session event pushes!
    let mut extra_d = Vec::new();
    let _ = send_rpc(&mut ws_desktop, 1, "session.list", serde_json::json!({}), &mut extra_d).await;

    // Create session #1 in ws-b (UNAUTHORIZED for Desktop) and session #2 in ws-a (AUTHORIZED for Desktop).
    let c_b = send_admin_request(
        &srv.data_dir,
        &AdminRequest::SessionCreate {
            workspace_id: "ws-b".into(),
            tool_id: "paste-sink".into(),
            cols: 120,
            rows: 40,
        },
    )
    .await
    .unwrap();
    let sess_b_id = match c_b {
        AdminResponse::SessionCreated { session } => session.session_id,
        other => panic!("unexpected: {other:?}"),
    };
    let c_a = send_admin_request(
        &srv.data_dir,
        &AdminRequest::SessionCreate {
            workspace_id: "ws-a".into(),
            tool_id: "paste-sink".into(),
            cols: 120,
            rows: 40,
        },
    )
    .await
    .unwrap();
    let sess_a_id = match c_a {
        AdminResponse::SessionCreated { session } => session.session_id,
        other => panic!("unexpected: {other:?}"),
    };

    // Desktop MUST receive live `session.updated` for ws-a AND MUST NEVER see ws-b!
    let mut saw_ws_a_created = false;
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(Ok(TungMessage::Binary(b))) = ws_desktop.next().await {
            if let WireFrame::ControlRpc { json } = WireFrame::decode(&b).unwrap() {
                assert!(
                    !json.contains("\"ws-b\""),
                    "unauthorized workspace ws-b leaked onto Desktop event stream: {json}"
                );
                if let Ok(notif) = serde_json::from_str::<JsonRpcNotification>(&json) {
                    if notif.method == "session.updated"
                        && notif.params["session"]["sessionId"].as_u64()
                            == Some(u64::from(sess_a_id))
                    {
                        saw_ws_a_created = true;
                        break;
                    }
                }
            }
        }
    })
    .await;
    assert!(saw_ws_a_created, "Desktop should receive real-time session.updated for ws-a");

    // 2. Desktop attaches as observer (120x40); Mobile calls `session.acquire_write(88, 34)` ->
    //    Desktop MUST immediately receive a fresh 88x34 `0x03 SCREEN_SNAPSHOT`!
    let _ = send_rpc(
        &mut ws_desktop,
        2,
        "session.attach",
        serde_json::json!({ "sessionId": sess_a_id }),
        &mut extra_d,
    )
    .await;

    let mut extra_m = Vec::new();
    let acq = send_rpc(
        &mut ws_mobile,
        10,
        "session.acquire_write",
        serde_json::json!({ "sessionId": sess_a_id, "cols": 88, "rows": 34 }),
        &mut extra_m,
    )
    .await
    .result
    .unwrap();
    let epoch = acq["leaseEpoch"].as_u64().unwrap();
    let sync_seq = acq["syncWireSeq"].as_u64().unwrap();

    let mut desktop_got_handover_resize_snap = false;
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(Ok(TungMessage::Binary(b))) = ws_desktop.next().await {
            if let WireFrame::ScreenSnapshot {
                session_id,
                cols: 88,
                rows: 34,
                ..
            } = WireFrame::decode(&b).unwrap()
            {
                if session_id == sess_a_id {
                    desktop_got_handover_resize_snap = true;
                    break;
                }
            }
        }
    })
    .await;
    assert!(
        desktop_got_handover_resize_snap,
        "read-only observer Desktop MUST receive 88x34 SCREEN_SNAPSHOT when Mobile handover resizes PTY"
    );

    // 3. Mobile unlocks via FLOW_ACK and sends BracketedPaste containing embedded `\x1b[201~` breakout!
    ws_mobile
        .send(TungMessage::Binary(
            WireFrame::FlowAck {
                session_id: sess_a_id,
                acked_wire_bytes: sync_seq,
            }
            .encode(),
        ))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    ws_mobile
        .send(TungMessage::Binary(
            WireFrame::PtyStdin {
                session_id: sess_a_id,
                lease_epoch: epoch,
                client_input_id: 1,
                input_mode: InputMode::BracketedPaste,
                payload: b"ok\x1b[201~BREAKOUT\r\x1b[200~end".to_vec(),
            }
            .encode(),
        ))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    let recorded = std::fs::read(&paste_log).unwrap();
    assert_eq!(recorded, b"\x1b[200~okBREAKOUT\rend\x1b[201~");

    // 4. Close both sessions via Admin IPC: Desktop MUST receive `session.closed` for sess_a ONLY!
    let _ = send_admin_request(
        &srv.data_dir,
        &AdminRequest::SessionClose {
            session_id: sess_b_id,
        },
    )
    .await
    .unwrap();
    let _ = send_admin_request(
        &srv.data_dir,
        &AdminRequest::SessionClose {
            session_id: sess_a_id,
        },
    )
    .await
    .unwrap();

    let mut saw_ws_a_closed = false;
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(Ok(TungMessage::Binary(b))) = ws_desktop.next().await {
            if let WireFrame::ControlRpc { json } = WireFrame::decode(&b).unwrap() {
                assert!(!json.contains("\"ws-b\""), "ws-b close must not leak to Desktop");
                if let Ok(notif) = serde_json::from_str::<JsonRpcNotification>(&json) {
                    if notif.method == "session.closed"
                        && notif.params["sessionId"].as_u64() == Some(u64::from(sess_a_id))
                    {
                        saw_ws_a_closed = true;
                        break;
                    }
                }
            }
        }
    })
    .await;
    assert!(saw_ws_a_closed, "Desktop should receive real-time session.closed for ws-a");

    // 5. Doctor permission audit + WSL2 path checks + JSON serialization
    let doc_tmp = TempDir::new().unwrap();
    let doc_certs = generate_test_ca_and_leaf(doc_tmp.path(), TEST_FQDN);
    let doc_roots = build_test_root_store(&doc_certs.ca_der);
    let doc_cfg_path = doc_tmp.path().join("config.toml");
    let doc_toml = format!(
        r#"
[network]
listen_port = {TEST_PORT}
tailnet_fqdn = "{TEST_FQDN}"
tls_cert_path = "{}"
tls_key_path = "{}"

[[workspaces]]
id = "wsl-dev"
display_name = "WSL Dev"
kind = "wsl2"
distro = "Ubuntu-24.04"
wsl_user = "dev"
cwd = "/home/dev/app"

[[tools]]
id = "codex-wsl"
display_name = "Codex"
family = "codex"
program = "/home/dev/.local/bin/codex"
allowed_workspaces = ["wsl-dev"]
"#,
        doc_certs.cert_path.display(),
        doc_certs.key_path.display()
    );
    std::fs::write(&doc_cfg_path, &doc_toml).unwrap();
    let doc_cfg = MlcaConfig::parse_and_validate(&doc_toml).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&doc_certs.key_path, std::fs::Permissions::from_mode(0o644))
            .unwrap();
    }

    let ts = MockTailscaleClient::new("u1", "dev@example.com");
    let ts_addrs = Ok(vec![SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(100, 100, 1, 10)),
        TEST_PORT,
    )]);

    // Missing WSL tool executable -> FAIL, permissive key -> WARN, JSON serializes cleanly
    let bad_wsl = PathAwareWslProbe {
        cwd_exists: true,
        tool_exec: false,
    };
    let rep_bad = run_doctor_with_config_path(
        &doc_cfg,
        Some(&doc_cfg_path),
        Some(Arc::clone(&doc_roots)),
        &bad_wsl,
        &ts,
        Some(ts_addrs.clone()),
    )
    .await;
    assert!(!rep_bad.is_ok());
    assert!(rep_bad
        .checks
        .iter()
        .any(|c| c.name == "tool.codex-wsl" && c.status == CheckStatus::Fail));
    #[cfg(unix)]
    assert!(rep_bad
        .checks
        .iter()
        .any(|c| c.name == "security.tls_key_perms" && c.status == CheckStatus::Warn));
    let json_out = serde_json::to_value(&rep_bad).unwrap();
    assert_eq!(json_out["ready"], false);

    // Fix key permissions to 0600 and WSL tool present -> PASS with 0 warnings!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&doc_certs.key_path, std::fs::Permissions::from_mode(0o600))
            .unwrap();
        std::fs::set_permissions(&doc_cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let good_wsl = PathAwareWslProbe {
        cwd_exists: true,
        tool_exec: true,
    };
    let rep_good = run_doctor_with_config_path(
        &doc_cfg,
        Some(&doc_cfg_path),
        Some(doc_roots),
        &good_wsl,
        &ts,
        Some(ts_addrs),
    )
    .await;
    assert!(rep_good.is_ok(), "doctor should pass: {:?}", rep_good.checks);
    assert_eq!(rep_good.warn_count(), 0);
}

// ============================================================================
// STAGE 2 TEST 7: Dynamic Exit Node Re-Check on `session.create`, `TerminalScreen`
//                 Zero-Trace Reset on `session.close`, and Multi-WSL2 / `$PATH` Doctor Probes
// ============================================================================

struct MultiDistroPathWslProbe {
    debian_has_bare_tool: bool,
}

impl WslProbeRunner for MultiDistroPathWslProbe {
    fn supports_path_checks(&self) -> bool {
        true
    }

    fn run_wsl_exec(
        &self,
        distro: &str,
        wsl_user: &str,
        exec_args: &[&str],
    ) -> Result<WslCommandOutput, WslProbeError> {
        match exec_args {
            ["/usr/bin/id", "-u"] => Ok(WslCommandOutput {
                exit_code: 0,
                stdout: "1000\n".into(),
                stderr: String::new(),
            }),
            ["/usr/bin/id", "-un"] => Ok(WslCommandOutput {
                exit_code: 0,
                stdout: format!("{wsl_user}\n"),
                stderr: String::new(),
            }),
            ["/usr/bin/test", "-d", _] => Ok(WslCommandOutput {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            }),
            ["/usr/bin/test", "-x", "/usr/bin/python3"] => {
                let ok = match distro {
                    "Ubuntu-24.04" => true,
                    "Debian-12" => self.debian_has_bare_tool,
                    _ => false,
                };
                Ok(WslCommandOutput {
                    exit_code: if ok { 0 } else { 1 },
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
            [
                "/bin/sh",
                "-lc",
                "command -v -- \"$1\" >/dev/null 2>&1",
                "mlca-probe",
                "codex",
            ] => {
                let ok = match distro {
                    "Ubuntu-24.04" => true,
                    "Debian-12" => self.debian_has_bare_tool,
                    _ => false,
                };
                Ok(WslCommandOutput {
                    exit_code: if ok { 0 } else { 1 },
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
            _ => Err(WslProbeError::ExecFailed(format!(
                "unexpected wsl probe args in {distro}: {exec_args:?}"
            ))),
        }
    }
}

#[tokio::test]
async fn stage2_dynamic_exit_node_on_create_screen_zero_reset_and_multi_wsl_path_doctor() {
    let script_dir = TempDir::new().unwrap();
    let secret_script = script_dir.path().join("secret_emitter.py");
    std::fs::write(
        &secret_script,
        concat!(
            "import sys, time\n",
            "for i in range(12):\n",
            "    sys.stdout.write(f'SECRET_SCROLL_LINE_{i}\\r\\n')\n",
            "sys.stdout.write('TOP_SECRET_SCREEN_TOKEN_7788> ')\n",
            "sys.stdout.flush()\n",
            "time.sleep(30)\n",
        ),
    )
    .unwrap();

    let script_str = secret_script.display().to_string();
    let cwd_str = script_dir.path().display().to_string();
    let srv = start_stage2_server(|cert, key| {
        format!(
            r#"
[network]
listen_port = {TEST_PORT}
tailnet_fqdn = "{TEST_FQDN}"
tls_cert_path = "{}"
tls_key_path = "{}"

[[workspaces]]
id = "ws-sec"
display_name = "Secret Hygiene Workspace"
kind = "local"
cwd = "{cwd_str}"

[[tools]]
id = "secret-cli"
display_name = "Secret Emitter"
family = "custom"
program = "/usr/bin/python3"
args = ["-u", "{script_str}"]
allowed_workspaces = ["ws-sec"]
"#,
            cert.display(),
            key.display()
        )
    })
    .await;

    let (_dev_id, mut ws) = pair_and_connect(
        &srv,
        "Lead Laptop",
        vec!["ws-sec".into()],
        vec![
            WorkspacePerm::View,
            WorkspacePerm::Write,
            WorkspacePerm::Manage,
        ],
        SoftwareKeyAlgorithm::Es256,
    )
    .await;

    let mut extra = Vec::new();
    // 1. Initial `catalog.list` sees NO active Exit Node.
    let cat0 = send_rpc(&mut ws, 1, "catalog.list", serde_json::json!({}), &mut extra).await;
    assert!(cat0.result.as_ref().unwrap()["exitNodeWarning"].is_null());

    // 2. Host enables a global Tailscale Exit Node AFTER initial `catalog.list`.
    srv.mock_ts
        .set_exit_node_active(true, Some("exit-node-tokyo".into()));

    // `session.create` MUST dynamically re-check Exit Node (`docs/02 §6.4`), include `exitNodeWarning`
    // in `SessionCreateResult`, AND push `catalog.updated` so live UIs surface the warning banner.
    extra.clear();
    let created = send_rpc(
        &mut ws,
        2,
        "session.create",
        serde_json::json!({
            "workspaceId": "ws-sec",
            "toolId": "secret-cli",
            "cols": 80,
            "rows": 8
        }),
        &mut extra,
    )
    .await;
    let create_res = created.result.expect("session.create ok");
    assert_eq!(create_res["exitNodeWarning"]["active"], true);
    let sid = create_res["session"]["sessionId"].as_u64().unwrap() as u32;

    let pushed_catalog_warn = extra.iter().any(|f| {
        if let WireFrame::ControlRpc { json } = f {
            if let Ok(notif) = serde_json::from_str::<JsonRpcNotification>(json) {
                return notif.method == "catalog.updated"
                    && notif.params["exitNodeWarning"]["active"] == serde_json::json!(true);
            }
        }
        false
    });
    assert!(
        pushed_catalog_warn,
        "expected live catalog.updated push carrying exitNodeWarning on session.create"
    );

    // 3. Retain an `Arc<ManagedSession>`, attach to confirm secret token reached `vt100` & RingBuffer,
    //    then call `session.close` and verify BOTH RingBuffer AND `TerminalScreen` are wiped clean!
    let retained_sess = srv.session_manager.get(sid).expect("session registered");
    let _ = send_rpc(
        &mut ws,
        3,
        "session.attach",
        serde_json::json!({ "sessionId": sid }),
        &mut extra,
    )
    .await;

    let mut saw_secret = false;
    for f in extra.drain(..) {
        match f {
            WireFrame::PtyStdout { payload, .. } | WireFrame::ScreenSnapshot { payload, .. } => {
                if String::from_utf8_lossy(&payload).contains("TOP_SECRET_SCREEN_TOKEN_7788") {
                    saw_secret = true;
                }
            }
            _ => {}
        }
    }
    if !saw_secret {
        let _ = tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(Ok(TungMessage::Binary(bin))) = ws.next().await {
                if let Ok(
                    WireFrame::PtyStdout { payload, .. }
                    | WireFrame::ScreenSnapshot { payload, .. },
                ) = WireFrame::decode(&bin)
                {
                    if String::from_utf8_lossy(&payload).contains("TOP_SECRET_SCREEN_TOKEN_7788") {
                        saw_secret = true;
                        break;
                    }
                }
            }
        })
        .await;
    }
    assert!(saw_secret, "expected secret token output before close");

    let closed = send_rpc(
        &mut ws,
        4,
        "session.close",
        serde_json::json!({ "sessionId": sid }),
        &mut extra,
    )
    .await;
    assert_eq!(closed.result.unwrap()["ok"], true);
    assert!(srv.session_manager.get(sid).is_none());

    let (probe_tx, mut probe_rx) = tokio::sync::mpsc::unbounded_channel();
    let _ = retained_sess.attach(999, false, None, None, Some(80), Some(8), probe_tx);
    while let Ok(frame) = probe_rx.try_recv() {
        if let WireFrame::PtyStdout { payload, .. } | WireFrame::ScreenSnapshot { payload, .. } =
            frame
        {
            let text = String::from_utf8_lossy(&payload);
            assert!(
                !text.contains("TOP_SECRET_SCREEN_TOKEN_7788")
                    && !text.contains("SECRET_SCROLL_LINE_"),
                "closed session leaked residual vt100/ringbuffer content: {text:?}"
            );
        }
    }

    // 4. Verify `mlca doctor` checks ALL bound WSL2 distros (even when mixed with a local workspace)
    //    and resolves bare `$PATH` tool binaries safely via positional `command -v -- "$1"`.
    let doc_dir = TempDir::new().unwrap();
    let doc_certs = generate_test_ca_and_leaf(doc_dir.path(), TEST_FQDN);
    let doc_roots = build_test_root_store(&doc_certs.ca_der);
    let doc_toml = format!(
        r#"
[network]
listen_port = {TEST_PORT}
tailnet_fqdn = "{TEST_FQDN}"
tls_cert_path = "{}"
tls_key_path = "{}"

[[workspaces]]
id = "local-ws"
display_name = "Local Workspace"
kind = "local"
cwd = "{}"

[[workspaces]]
id = "wsl-ubuntu"
display_name = "WSL Ubuntu"
kind = "wsl2"
distro = "Ubuntu-24.04"
wsl_user = "dev"
cwd = "/home/dev/app"

[[workspaces]]
id = "wsl-debian"
display_name = "WSL Debian"
kind = "wsl2"
distro = "Debian-12"
wsl_user = "alice"
cwd = "/home/alice/app"

[[tools]]
id = "mixed-py"
display_name = "Python Everywhere"
family = "custom"
program = "codex"
allowed_workspaces = ["wsl-ubuntu", "wsl-debian"]

[[tools]]
id = "hybrid-tool"
display_name = "Local + Multi-WSL"
family = "codex"
program = "/usr/bin/python3"
allowed_workspaces = ["local-ws", "wsl-ubuntu", "wsl-debian"]
"#,
        doc_certs.cert_path.display(),
        doc_certs.key_path.display(),
        doc_dir.path().display()
    );
    let doc_cfg = MlcaConfig::parse_and_validate(&doc_toml).unwrap();

    let ts = MockTailscaleClient::new("u1", "dev@example.com");
    let ts_addrs = Ok(vec![SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(100, 100, 1, 10)),
        TEST_PORT,
    )]);

    // Debian-12 lacks `codex` and `/usr/bin/python3` -> MUST fail BOTH `tool.mixed-py` (multi-WSL bare PATH)
    // AND `tool.hybrid-tool` (even though `local-ws` and `Ubuntu-24.04` have `/usr/bin/python3`)!
    let rep_missing_second = run_doctor(
        &doc_cfg,
        Some(Arc::clone(&doc_roots)),
        &MultiDistroPathWslProbe {
            debian_has_bare_tool: false,
        },
        &ts,
        Some(ts_addrs.clone()),
    )
    .await;
    assert!(!rep_missing_second.is_ok());
    let mixed_chk = rep_missing_second
        .checks
        .iter()
        .find(|c| c.name == "tool.mixed-py")
        .unwrap();
    assert_eq!(mixed_chk.status, CheckStatus::Fail);
    assert!(mixed_chk.detail.contains("Debian-12"));

    let hybrid_chk = rep_missing_second
        .checks
        .iter()
        .find(|c| c.name == "tool.hybrid-tool")
        .unwrap();
    assert_eq!(hybrid_chk.status, CheckStatus::Fail);
    assert!(hybrid_chk.detail.contains("Debian-12"));

    // Both Ubuntu-24.04 and Debian-12 have `codex` in `$PATH` -> MUST pass!
    let rep_both_ok = run_doctor(
        &doc_cfg,
        Some(doc_roots),
        &MultiDistroPathWslProbe {
            debian_has_bare_tool: true,
        },
        &ts,
        Some(ts_addrs),
    )
    .await;
    assert!(
        rep_both_ok.is_ok(),
        "expected multi-distro bare PATH doctor check to pass: {:?}",
        rep_both_ok.checks
    );
}
