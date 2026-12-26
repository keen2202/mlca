#![deny(warnings)]

use futures_util::{SinkExt, StreamExt};
use mlca_authn_web::{
    is_tailscale_ip, MockTailscaleClient, SoftwareAuthenticator, SoftwareKeyAlgorithm,
    WhoIsIdentity,
};
use mlca_authz::{PairingRequest, UnifiedAuthRegistry};
use mlca_daemon::admin_ipc::{send_admin_request, spawn_admin_ipc_server, AdminRequest, AdminResponse};
use mlca_daemon::load_embedded_assets;
use mlca_daemon::security::enforce_unprivileged_with;
use mlca_daemon::server::{serve_tls_listener, DaemonRuntime};
use mlca_protocol::rpc::error_codes;
use mlca_protocol::{
    InputAckStatus, InputMode, JsonRpcRequest, JsonRpcResponse, MlcaConfig, WireFrame,
    WorkspacePerm, CSRF_HEADER_NAME, CSRF_HEADER_VALUE, FLOW_HIGH_WATERMARK_BYTES,
    WS_CLOSE_DEVICE_REVOKED, WS_CLOSE_SESSION_EXPIRED, WS_SUBPROTOCOL,
};
use mlca_pty::{
    default_platform_driver, PtyDriver, PtyMasterControl, PtyMasterWriter, PtySpawnSpec,
    SessionManager, SpawnedPty, SystemWslProbeRunner, WslCommandOutput, WslProbeError,
    WslProbeRunner,
};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::RootCertStore;
use std::collections::HashMap;
use std::io::{self, ErrorKind, Read};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_tungstenite::tungstenite::handshake::client::Request as WsRequest;
use tokio_tungstenite::tungstenite::Message as TungMessage;
use tokio_tungstenite::WebSocketStream;

const TEST_FQDN: &str = "workstation.tailnet-test.ts.net";
const TEST_PORT: u16 = 8443;
const TEST_ORIGIN: &str = "https://workstation.tailnet-test.ts.net:8443";

struct TestCertBundle {
    ca_der: Vec<u8>,
    cert_path: PathBuf,
    leaf_only_path: PathBuf,
    key_path: PathBuf,
}

fn generate_test_ca_and_leaf(dir: &Path, san: &str) -> TestCertBundle {
    let mut ca_params = CertificateParams::default();
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "MLCA Acceptance Test Root CA");
    ca_params.distinguished_name = ca_dn;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut inter_params = CertificateParams::default();
    let mut inter_dn = DistinguishedName::new();
    inter_dn.push(DnType::CommonName, "MLCA Acceptance Test Intermediate CA");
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
    let leaf_only_path = dir.join("server-leaf-only.crt");
    let key_path = dir.join("server.key");
    // Mirror real Tailscale / Let's Encrypt PEM layout: leaf + intermediate (root lives in trust store).
    std::fs::write(
        &cert_path,
        format!("{}\n{}", leaf_cert.pem(), inter_cert.pem()),
    )
    .unwrap();
    std::fs::write(&leaf_only_path, leaf_cert.pem()).unwrap();
    std::fs::write(&key_path, leaf_key.serialize_pem()).unwrap();

    TestCertBundle {
        ca_der: ca_cert.der().to_vec(),
        cert_path,
        leaf_only_path,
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
    registry: Arc<UnifiedAuthRegistry>,
    session_manager: Arc<SessionManager>,
    tailscale: Arc<MockTailscaleClient>,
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

async fn start_test_server(
    cfg_toml_fn: impl FnOnce(&Path, &Path, &Path) -> String,
    driver: Arc<dyn PtyDriver>,
    wsl_probe: Arc<dyn WslProbeRunner>,
) -> TestServer {
    let tmp = TempDir::new().unwrap();
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    let certs = generate_test_ca_and_leaf(tmp.path(), TEST_FQDN);

    let cfg_str = cfg_toml_fn(&certs.cert_path, &certs.key_path, &data_dir);
    let config = MlcaConfig::parse_and_validate(&cfg_str).unwrap();

    let mock_ts = Arc::new(MockTailscaleClient::new("user-1", "dev@example.com"));
    mock_ts.set_default_identity(WhoIsIdentity {
        stable_node_id: "node-default".into(),
        user_id: "user-1".into(),
        login_name: "dev@example.com".into(),
    });

    let runtime = DaemonRuntime::build_with_root_store(
        config,
        data_dir.clone(),
        driver,
        wsl_probe,
        mock_ts.clone(),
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
        registry,
        session_manager,
        tailscale: mock_ts,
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
    cookie_pair: Option<&str>,
    ticket: Option<&str>,
    origin: Option<&str>,
) -> Result<(TlsWsStream, http::Response<Option<Vec<u8>>>), u16> {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let connector = build_tls_connector(ca_der);
    let sni = ServerName::try_from(TEST_FQDN.to_owned()).unwrap();
    let tls = connector.connect(sni, tcp).await.unwrap();

    let mut builder = WsRequest::builder()
        .uri(format!("wss://{TEST_FQDN}:{TEST_PORT}/v1/ws"))
        .header("Host", format!("{TEST_FQDN}:{TEST_PORT}"))
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==");

    if let Some(org) = origin {
        builder = builder.header("Origin", org);
    }
    if let Some(c) = cookie_pair {
        builder = builder.header("Cookie", c);
    }
    if let Some(t) = ticket {
        builder = builder.header(
            "Sec-WebSocket-Protocol",
            format!("{WS_SUBPROTOCOL}, ticket.{t}"),
        );
    }

    let req = builder.body(()).unwrap();
    match tokio_tungstenite::client_async(req, tls).await {
        Ok(pair) => Ok(pair),
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => Err(resp.status().as_u16()),
        Err(_) => Err(0),
    }
}

async fn pair_and_connect_device(
    srv: &TestServer,
    label: &str,
    workspaces: Vec<String>,
    perms: Vec<WorkspacePerm>,
    alg: SoftwareKeyAlgorithm,
) -> (String, String, SoftwareAuthenticator, TlsWsStream) {
    let pair_info = srv
        .registry
        .start_pairing(PairingRequest {
            label: label.into(),
            allowed_workspaces: workspaces,
            perms,
            replace_device_id: None,
        })
        .unwrap();

    let begin_resp = https_request(
        srv.addr,
        &srv.ca_der,
        "POST",
        "/v1/auth/pair/begin",
        &[
            ("Origin", TEST_ORIGIN),
            (CSRF_HEADER_NAME, CSRF_HEADER_VALUE),
            ("Content-Type", "application/json"),
        ],
        &serde_json::json!({ "pairingCode": pair_info.pairing_code }).to_string(),
    )
    .await;
    assert_eq!(begin_resp.status, 200, "pair/begin failed: {}", begin_resp.body);
    let begin_json: serde_json::Value = serde_json::from_str(&begin_resp.body).unwrap();

    let mut auth = SoftwareAuthenticator::generate(alg, TEST_FQDN, TEST_ORIGIN);
    let finish_payload = auth.make_registration_json(
        begin_json["challengeId"].as_str().unwrap(),
        begin_json["publicKey"]["challenge"].as_str().unwrap(),
    );
    let finish_resp = https_request(
        srv.addr,
        &srv.ca_der,
        "POST",
        "/v1/auth/pair/finish",
        &[
            ("Origin", TEST_ORIGIN),
            (CSRF_HEADER_NAME, CSRF_HEADER_VALUE),
            ("Content-Type", "application/json"),
        ],
        &finish_payload.to_string(),
    )
    .await;
    assert_eq!(
        finish_resp.status, 200,
        "pair/finish failed: {}",
        finish_resp.body
    );

    let set_cookie = finish_resp.headers.get("set-cookie").unwrap();
    assert!(set_cookie.starts_with("__Host-mlca_sid="));
    assert!(set_cookie.contains("Secure"));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    assert!(!set_cookie.contains("Max-Age"));
    assert!(!set_cookie.contains("Expires"));

    let cookie_pair = set_cookie.split(';').next().unwrap().to_owned();
    let finish_json: serde_json::Value = serde_json::from_str(&finish_resp.body).unwrap();
    let device_id = finish_json["deviceId"].as_str().unwrap().to_owned();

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
    let ticket_json: serde_json::Value = serde_json::from_str(&ticket_resp.body).unwrap();
    let ws_ticket = ticket_json["wsTicket"].as_str().unwrap();

    let (ws, http_resp) = connect_ws(
        srv.addr,
        &srv.ca_der,
        Some(&cookie_pair),
        Some(ws_ticket),
        Some(TEST_ORIGIN),
    )
    .await
    .expect("WS upgrade must succeed");
    assert_eq!(http_resp.status().as_u16(), 101);
    assert_eq!(
        http_resp
            .headers()
            .get("sec-websocket-protocol")
            .unwrap()
            .to_str()
            .unwrap(),
        WS_SUBPROTOCOL
    );

    (device_id, cookie_pair, auth, ws)
}

async fn send_rpc_and_wait_response(
    ws: &mut TlsWsStream,
    id: u64,
    method: &str,
    params: serde_json::Value,
    collected_frames: &mut Vec<WireFrame>,
) -> JsonRpcResponse {
    let req = JsonRpcRequest::new(mlca_protocol::JsonRpcId::Number(id), method, params);
    let frame = WireFrame::ControlRpc {
        json: serde_json::to_string(&req).unwrap(),
    };
    ws.send(TungMessage::Binary(frame.encode())).await.unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let remain = deadline.saturating_duration_since(Instant::now());
        let msg = tokio::time::timeout(remain, ws.next())
            .await
            .expect("timed out waiting for RPC response")
            .expect("WS closed unexpectedly")
            .expect("WS error");
        if let TungMessage::Binary(bytes) = msg {
            let decoded = WireFrame::decode(&bytes).unwrap();
            if let WireFrame::ControlRpc { ref json } = decoded {
                if let Ok(resp) = serde_json::from_str::<JsonRpcResponse>(json) {
                    if resp.id == mlca_protocol::JsonRpcId::Number(id) {
                        return resp;
                    }
                }
            }
            collected_frames.push(decoded);
        }
    }
}

// ============================================================================
// ACCEPTANCE GATE 1A: Unprivileged Host & WSL Root Interception
// ============================================================================

struct ConfigurableWslProbe {
    mode: Mutex<WslProbeMode>,
}

#[derive(Clone)]
enum WslProbeMode {
    RootUid,
    UserMissing,
    UsernameMismatch,
    ValidNonRoot { uid: u32, user: String },
}

impl WslProbeRunner for ConfigurableWslProbe {
    fn run_wsl_exec(
        &self,
        _distro: &str,
        _wsl_user: &str,
        exec_args: &[&str],
    ) -> Result<WslCommandOutput, WslProbeError> {
        let mode = self.mode.lock().unwrap().clone();
        match (mode, exec_args) {
            (WslProbeMode::RootUid, ["/usr/bin/id", "-u"]) => Ok(WslCommandOutput {
                exit_code: 0,
                stdout: "0\n".into(),
                stderr: String::new(),
            }),
            (WslProbeMode::RootUid, ["/usr/bin/id", "-un"]) => Ok(WslCommandOutput {
                exit_code: 0,
                stdout: "dev\n".into(),
                stderr: String::new(),
            }),
            (WslProbeMode::UserMissing, _) => Ok(WslCommandOutput {
                exit_code: 1,
                stdout: String::new(),
                stderr: "id: no such user".into(),
            }),
            (WslProbeMode::UsernameMismatch, ["/usr/bin/id", "-u"]) => Ok(WslCommandOutput {
                exit_code: 0,
                stdout: "1000\n".into(),
                stderr: String::new(),
            }),
            (WslProbeMode::UsernameMismatch, ["/usr/bin/id", "-un"]) => Ok(WslCommandOutput {
                exit_code: 0,
                stdout: "otheruser\n".into(),
                stderr: String::new(),
            }),
            (WslProbeMode::ValidNonRoot { uid, .. }, ["/usr/bin/id", "-u"]) => {
                Ok(WslCommandOutput {
                    exit_code: 0,
                    stdout: format!("{uid}\n"),
                    stderr: String::new(),
                })
            }
            (WslProbeMode::ValidNonRoot { user, .. }, ["/usr/bin/id", "-un"]) => {
                Ok(WslCommandOutput {
                    exit_code: 0,
                    stdout: format!("{user}\n"),
                    stderr: String::new(),
                })
            }
            _ => Err(WslProbeError::ExecFailed("unexpected probe args".into())),
        }
    }
}

struct RecordingMockDriver {
    spawns: Mutex<Vec<PtySpawnSpec>>,
    spawn_count: AtomicUsize,
}

impl RecordingMockDriver {
    fn new() -> Self {
        Self {
            spawns: Mutex::new(Vec::new()),
            spawn_count: AtomicUsize::new(0),
        }
    }
}

struct DummyReader;
impl Read for DummyReader {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        std::thread::sleep(Duration::from_millis(200));
        Ok(0)
    }
}
struct DummyWriter;
impl PtyMasterWriter for DummyWriter {
    fn write_some(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(buf.len())
    }
}
struct DummyControl;
impl PtyMasterControl for DummyControl {
    fn resize(&self, _cols: u16, _rows: u16) -> io::Result<()> {
        Ok(())
    }
    fn try_wait(&self) -> io::Result<Option<i32>> {
        Ok(Some(0))
    }
    fn kill(&self) -> io::Result<()> {
        Ok(())
    }
}

impl PtyDriver for RecordingMockDriver {
    fn spawn(&self, spec: &PtySpawnSpec) -> io::Result<SpawnedPty> {
        self.spawn_count.fetch_add(1, Ordering::SeqCst);
        self.spawns.lock().unwrap().push(spec.clone());
        Ok(SpawnedPty {
            reader: Box::new(DummyReader),
            writer: Box::new(DummyWriter),
            control: Arc::new(DummyControl),
        })
    }
}

#[tokio::test]
async fn acceptance_1_unprivileged_host_and_wsl_root_interception() {
    // 1. Host elevated privilege MUST be refused with Exit Code 77.
    let priv_err = enforce_unprivileged_with(true).unwrap_err();
    assert_eq!(priv_err.exit_code(), 77);
    assert!(enforce_unprivileged_with(false).is_ok());

    // 2. Network IP filter MUST exclude 0.0.0.0 / loopback / LAN and accept Tailscale CGNAT/ULA.
    assert!(!is_tailscale_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
    assert!(!is_tailscale_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert!(!is_tailscale_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5))));
    assert!(is_tailscale_ip(IpAddr::V4(Ipv4Addr::new(100, 100, 1, 2))));

    // 3. Live WSL2 precheck enforcement over full HTTPS + WebAuthn + WS RPC:
    let probe = Arc::new(ConfigurableWslProbe {
        mode: Mutex::new(WslProbeMode::RootUid),
    });
    let driver = Arc::new(RecordingMockDriver::new());

    let srv = start_test_server(
        |cert, key, _data| {
            format!(
                r#"
[network]
listen_port = {TEST_PORT}
tailnet_fqdn = "{TEST_FQDN}"
tls_cert_path = "{}"
tls_key_path = "{}"

[[workspaces]]
id = "mlca-wsl"
display_name = "MLCA WSL2"
kind = "wsl2"
distro = "Ubuntu-24.04"
wsl_user = "dev"
cwd = "/home/dev/workspace/mlca"

[[tools]]
id = "codex-wsl"
display_name = "OpenAI Codex CLI"
family = "codex"
program = "/home/dev/.local/bin/codex"
args = []
allowed_workspaces = ["mlca-wsl"]
"#,
                cert.display(),
                key.display()
            )
        },
        driver.clone(),
        probe.clone(),
    )
    .await;

    let (_dev_id, _cookie, _auth, mut ws) = pair_and_connect_device(
        &srv,
        "AdminLaptop",
        vec!["mlca-wsl".into()],
        vec![
            WorkspacePerm::View,
            WorkspacePerm::Write,
            WorkspacePerm::Manage,
        ],
        SoftwareKeyAlgorithm::Es256,
    )
    .await;

    let mut extra = Vec::new();

    // Case A: WSL probe returns UID == 0 -> 100% REJECTED, 0 spawned!
    *probe.mode.lock().unwrap() = WslProbeMode::RootUid;
    let r1 = send_rpc_and_wait_response(
        &mut ws,
        1,
        "session.create",
        serde_json::json!({ "workspaceId": "mlca-wsl", "toolId": "codex-wsl", "cols": 100, "rows": 30 }),
        &mut extra,
    )
    .await;
    assert_eq!(
        r1.error.as_ref().unwrap().code,
        error_codes::WSL_USER_INVALID_OR_ROOT
    );
    assert_eq!(driver.spawn_count.load(Ordering::SeqCst), 0);

    // Case B: WSL user does not exist -> 100% REJECTED, 0 spawned!
    *probe.mode.lock().unwrap() = WslProbeMode::UserMissing;
    let r2 = send_rpc_and_wait_response(
        &mut ws,
        2,
        "session.create",
        serde_json::json!({ "workspaceId": "mlca-wsl", "toolId": "codex-wsl", "cols": 100, "rows": 30 }),
        &mut extra,
    )
    .await;
    assert_eq!(
        r2.error.as_ref().unwrap().code,
        error_codes::WSL_USER_INVALID_OR_ROOT
    );
    assert_eq!(driver.spawn_count.load(Ordering::SeqCst), 0);

    // Case C: WSL username mismatch -> 100% REJECTED, 0 spawned!
    *probe.mode.lock().unwrap() = WslProbeMode::UsernameMismatch;
    let r3 = send_rpc_and_wait_response(
        &mut ws,
        3,
        "session.create",
        serde_json::json!({ "workspaceId": "mlca-wsl", "toolId": "codex-wsl", "cols": 100, "rows": 30 }),
        &mut extra,
    )
    .await;
    assert_eq!(
        r3.error.as_ref().unwrap().code,
        error_codes::WSL_USER_INVALID_OR_ROOT
    );
    assert_eq!(driver.spawn_count.load(Ordering::SeqCst), 0);

    // Case D: Valid non-root uid=1000 & username="dev" -> SUCCEEDS with exact arg array!
    *probe.mode.lock().unwrap() = WslProbeMode::ValidNonRoot {
        uid: 1000,
        user: "dev".into(),
    };
    let r4 = send_rpc_and_wait_response(
        &mut ws,
        4,
        "session.create",
        serde_json::json!({ "workspaceId": "mlca-wsl", "toolId": "codex-wsl", "cols": 100, "rows": 30 }),
        &mut extra,
    )
    .await;
    assert!(r4.error.is_none(), "expected valid launch, got {:?}", r4.error);
    assert_eq!(driver.spawn_count.load(Ordering::SeqCst), 1);

    let spawned_spec = driver.spawns.lock().unwrap()[0].clone();
    assert_eq!(spawned_spec.program, "wsl.exe");
    assert_eq!(
        spawned_spec.args,
        vec![
            "--distribution",
            "Ubuntu-24.04",
            "--user",
            "dev",
            "--cd",
            "/home/dev/workspace/mlca",
            "--exec",
            "/home/dev/.local/bin/codex",
        ]
    );
    assert!(!spawned_spec
        .env
        .iter()
        .any(|(k, _)| k.to_ascii_uppercase().starts_with("MLCA_")));
}

// ============================================================================
// ACCEPTANCE GATE 1B & GATE 2:
// WebAuthn -> WS Negative, Replay, Hard Expiry (4403), Reassert, Concurrent Revoke (4401)
// ============================================================================

#[tokio::test]
async fn acceptance_2_webauthn_negative_replay_expiry_and_concurrent_revocation() {
    // 1. Refuse self-signed TLS cert at daemon startup!
    {
        let tmp = TempDir::new().unwrap();
        let self_signed =
            rcgen::generate_simple_self_signed(vec![TEST_FQDN.to_owned()]).unwrap();
        let cert_p = tmp.path().join("ss.crt");
        let key_p = tmp.path().join("ss.key");
        std::fs::write(&cert_p, self_signed.cert.pem()).unwrap();
        std::fs::write(&key_p, self_signed.key_pair.serialize_pem()).unwrap();
        let cfg = MlcaConfig::parse_and_validate(&format!(
            r#"
[network]
listen_port = {TEST_PORT}
tailnet_fqdn = "{TEST_FQDN}"
tls_cert_path = "{}"
tls_key_path = "{}"

[[workspaces]]
id = "ws1"
display_name = "WS 1"
kind = "local"
cwd = "/tmp"

[[tools]]
id = "t1"
display_name = "Tool 1"
family = "custom"
program = "/bin/cat"
allowed_workspaces = ["ws1"]
"#,
            cert_p.display(),
            key_p.display()
        ))
        .unwrap();
        let ts = Arc::new(MockTailscaleClient::new("u1", "dev@example.com"));
        let res = DaemonRuntime::build(
            cfg,
            tmp.path().to_path_buf(),
            default_platform_driver(),
            Arc::new(SystemWslProbeRunner),
            ts,
            load_embedded_assets(),
        );
        assert!(res.is_err(), "self-signed TLS cert MUST prevent startup");

        // 1b. Untrusted CA cert chain MUST be rejected against default system + WebPKI trust roots!
        let untrusted_bundle = generate_test_ca_and_leaf(tmp.path(), TEST_FQDN);
        let cfg_untrusted = MlcaConfig::parse_and_validate(&format!(
            r#"
[network]
listen_port = {TEST_PORT}
tailnet_fqdn = "{TEST_FQDN}"
tls_cert_path = "{}"
tls_key_path = "{}"

[[workspaces]]
id = "ws1"
display_name = "WS 1"
kind = "local"
cwd = "/tmp"

[[tools]]
id = "t1"
display_name = "Tool 1"
family = "custom"
program = "/bin/cat"
allowed_workspaces = ["ws1"]
"#,
            untrusted_bundle.cert_path.display(),
            untrusted_bundle.key_path.display()
        ))
        .unwrap();
        let res_untrusted = DaemonRuntime::build(
            cfg_untrusted,
            tmp.path().to_path_buf(),
            default_platform_driver(),
            Arc::new(SystemWslProbeRunner),
            Arc::new(MockTailscaleClient::new("u1", "dev@example.com")),
            load_embedded_assets(),
        );
        assert!(
            res_untrusted.is_err(),
            "cert signed by untrusted CA MUST fail full trust-chain startup validation"
        );

        // 1c. Incomplete chain (missing intermediate) MUST be rejected even when root CA is trusted!
        let cfg_missing_inter = MlcaConfig::parse_and_validate(&format!(
            r#"
[network]
listen_port = {TEST_PORT}
tailnet_fqdn = "{TEST_FQDN}"
tls_cert_path = "{}"
tls_key_path = "{}"

[[workspaces]]
id = "ws1"
display_name = "WS 1"
kind = "local"
cwd = "/tmp"

[[tools]]
id = "t1"
display_name = "Tool 1"
family = "custom"
program = "/bin/cat"
allowed_workspaces = ["ws1"]
"#,
            untrusted_bundle.leaf_only_path.display(),
            untrusted_bundle.key_path.display()
        ))
        .unwrap();
        let res_missing_inter = DaemonRuntime::build_with_root_store(
            cfg_missing_inter,
            tmp.path().to_path_buf(),
            default_platform_driver(),
            Arc::new(SystemWslProbeRunner),
            Arc::new(MockTailscaleClient::new("u1", "dev@example.com")),
            load_embedded_assets(),
            build_test_root_store(&untrusted_bundle.ca_der),
        );
        assert!(
            res_missing_inter.is_err(),
            "incomplete TLS chain missing intermediate MUST prevent startup"
        );
    }

    // 2. Start live daemon with short 2s TTL so we test REAL active WebSocket 4403 expiry!
    let srv = start_test_server(
        |cert, key, _data| {
            format!(
                r#"
[security]
session_idle_ttl_secs = 2
session_abs_ttl_secs = 2

[network]
listen_port = {TEST_PORT}
tailnet_fqdn = "{TEST_FQDN}"
tls_cert_path = "{}"
tls_key_path = "{}"

[[workspaces]]
id = "secret-ws"
display_name = "TopSecretRepo"
kind = "local"
cwd = "/tmp"

[[tools]]
id = "cat-cli"
display_name = "Cat"
family = "custom"
program = "/bin/cat"
allowed_workspaces = ["secret-ws"]
"#,
                cert.display(),
                key.display()
            )
        },
        default_platform_driver(),
        Arc::new(SystemWslProbeRunner),
    )
    .await;

    // 2a. Layer 0 WhoIs blocks foreign Tailscale user even on GET /
    srv.tailscale.set_default_identity(WhoIsIdentity {
        stable_node_id: "node-intruder".into(),
        user_id: "user-999".into(),
        login_name: "intruder@evil.com".into(),
    });
    let r_foreign = https_request(srv.addr, &srv.ca_der, "GET", "/", &[], "").await;
    assert_eq!(r_foreign.status, 403);

    // Restore authorized Tailscale user (unpaired device)
    srv.tailscale.set_default_identity(WhoIsIdentity {
        stable_node_id: "node-phone".into(),
        user_id: "user-1".into(),
        login_name: "dev@example.com".into(),
    });

    // 2b. Unpaired node CAN fetch static login shell (no workspace leakage, Cache-Control: no-store)
    let r_shell = https_request(srv.addr, &srv.ca_der, "GET", "/", &[], "").await;
    assert_eq!(r_shell.status, 200);
    assert!(r_shell
        .headers
        .get("cache-control")
        .unwrap()
        .contains("no-store"));
    assert!(!r_shell.body.contains("secret-ws"));
    assert!(!r_shell.body.contains("TopSecretRepo"));

    // 2c. Unpaired node gets 401 on /v1/auth/ws-ticket AND 401 on /v1/ws (NEVER 101!)
    let r_ticket = https_request(
        srv.addr,
        &srv.ca_der,
        "POST",
        "/v1/auth/ws-ticket",
        &[
            ("Origin", TEST_ORIGIN),
            (CSRF_HEADER_NAME, CSRF_HEADER_VALUE),
        ],
        "",
    )
    .await;
    assert_eq!(r_ticket.status, 401);
    let ws_unauth = connect_ws(srv.addr, &srv.ca_der, None, Some("fake-ticket"), Some(TEST_ORIGIN))
        .await
        .unwrap_err();
    assert!(ws_unauth == 401 || ws_unauth == 403);

    // 2d. Pair device with EdDSA, verify ws_ticket replay fails with 401!
    let (dev_id, cookie_pair, mut auth, mut ws1) = pair_and_connect_device(
        &srv,
        "EdDSA-Phone",
        vec!["secret-ws".into()],
        vec![
            WorkspacePerm::View,
            WorkspacePerm::Write,
            WorkspacePerm::Manage,
        ],
        SoftwareKeyAlgorithm::EdDsa,
    )
    .await;

    // Issue a ticket, consume it once, then REPLAY exact same ticket -> MUST get 401!
    let t_resp = https_request(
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
    let t_val: serde_json::Value = serde_json::from_str(&t_resp.body).unwrap();
    let single_ticket = t_val["wsTicket"].as_str().unwrap().to_owned();

    let (mut ws_once, _) = connect_ws(
        srv.addr,
        &srv.ca_der,
        Some(&cookie_pair),
        Some(&single_ticket),
        Some(TEST_ORIGIN),
    )
    .await
    .expect("first consume succeeds");
    let replay_status = connect_ws(
        srv.addr,
        &srv.ca_der,
        Some(&cookie_pair),
        Some(&single_ticket),
        Some(TEST_ORIGIN),
    )
    .await
    .unwrap_err();
    assert_eq!(replay_status, 401, "replayed ws_ticket MUST be rejected");
    let _ = ws_once.close(None).await;

    // 2e. Verify active open WS is PROACTIVELY disconnected at expiry with Close(4403, "session_expired")!
    let expiry_start = Instant::now();
    let mut got_4403 = false;
    let expire_res = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(msg) = ws1.next().await {
            if let Ok(TungMessage::Close(Some(cf))) = msg {
                assert_eq!(u16::from(cf.code), WS_CLOSE_SESSION_EXPIRED);
                assert_eq!(cf.reason, "session_expired");
                got_4403 = true;
                break;
            }
        }
    })
    .await;
    assert!(
        expire_res.is_ok() && got_4403,
        "active WebSocket MUST receive Close(4403) upon session TTL expiry"
    );
    assert!(expiry_start.elapsed() < Duration::from_secs(4));

    // 2f. Re-login via WebAuthn, open WS, call POST /v1/auth/reassert, and verify concurrent revoke!
    let login_begin = https_request(
        srv.addr,
        &srv.ca_der,
        "POST",
        "/v1/auth/login/begin",
        &[
            ("Origin", TEST_ORIGIN),
            (CSRF_HEADER_NAME, CSRF_HEADER_VALUE),
        ],
        "{}",
    )
    .await;
    assert_eq!(login_begin.status, 200);
    let lb_json: serde_json::Value = serde_json::from_str(&login_begin.body).unwrap();
    let assert_body = auth.make_assertion_json(
        lb_json["challengeId"].as_str().unwrap(),
        lb_json["publicKey"]["challenge"].as_str().unwrap(),
    );
    let login_finish = https_request(
        srv.addr,
        &srv.ca_der,
        "POST",
        "/v1/auth/login/finish",
        &[
            ("Origin", TEST_ORIGIN),
            (CSRF_HEADER_NAME, CSRF_HEADER_VALUE),
            ("Content-Type", "application/json"),
        ],
        &assert_body.to_string(),
    )
    .await;
    assert_eq!(login_finish.status, 200);
    let cookie2 = login_finish
        .headers
        .get("set-cookie")
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    // Test real WebAuthn `/v1/auth/reassert` extends session cleanly
    let reassert_begin = https_request(
        srv.addr,
        &srv.ca_der,
        "POST",
        "/v1/auth/reassert",
        &[
            ("Origin", TEST_ORIGIN),
            (CSRF_HEADER_NAME, CSRF_HEADER_VALUE),
            ("Cookie", &cookie2),
            ("Content-Type", "application/json"),
        ],
        "{}",
    )
    .await;
    assert_eq!(reassert_begin.status, 200);
    let rb_json: serde_json::Value = serde_json::from_str(&reassert_begin.body).unwrap();
    let reassert_payload = auth.make_assertion_json(
        rb_json["challengeId"].as_str().unwrap(),
        rb_json["publicKey"]["challenge"].as_str().unwrap(),
    );
    let reassert_finish = https_request(
        srv.addr,
        &srv.ca_der,
        "POST",
        "/v1/auth/reassert",
        &[
            ("Origin", TEST_ORIGIN),
            (CSRF_HEADER_NAME, CSRF_HEADER_VALUE),
            ("Cookie", &cookie2),
            ("Content-Type", "application/json"),
        ],
        &reassert_payload.to_string(),
    )
    .await;
    assert_eq!(reassert_finish.status, 200);

    // Open active WS holding a live managed session + write lock, then race 16 concurrent WS handshakes
    // against `mlca devices revoke` (via Admin IPC)!
    let t2_resp = https_request(
        srv.addr,
        &srv.ca_der,
        "POST",
        "/v1/auth/ws-ticket",
        &[
            ("Origin", TEST_ORIGIN),
            (CSRF_HEADER_NAME, CSRF_HEADER_VALUE),
            ("Cookie", &cookie2),
        ],
        "",
    )
    .await;
    let t2 = serde_json::from_str::<serde_json::Value>(&t2_resp.body).unwrap()["wsTicket"]
        .as_str()
        .unwrap()
        .to_owned();
    let (mut active_ws, _) = connect_ws(
        srv.addr,
        &srv.ca_der,
        Some(&cookie2),
        Some(&t2),
        Some(TEST_ORIGIN),
    )
    .await
    .unwrap();

    // Create a real managed PTY session and acquire write lock on it
    let mut ignored = Vec::new();
    let create_resp = send_rpc_and_wait_response(
        &mut active_ws,
        10,
        "session.create",
        serde_json::json!({ "workspaceId": "secret-ws", "toolId": "cat-cli", "cols": 80, "rows": 24 }),
        &mut ignored,
    )
    .await;
    let sess_id = create_resp.result.unwrap()["session"]["sessionId"]
        .as_u64()
        .unwrap() as u32;
    let _acq = send_rpc_and_wait_response(
        &mut active_ws,
        11,
        "session.acquire_write",
        serde_json::json!({ "sessionId": sess_id, "cols": 80, "rows": 24 }),
        &mut ignored,
    )
    .await;

    // Pre-mint 12 valid tickets right before revocation to simulate mid-flight concurrent WS upgrades!
    let mut pre_tickets = Vec::new();
    for _ in 0..12 {
        let tr = https_request(
            srv.addr,
            &srv.ca_der,
            "POST",
            "/v1/auth/ws-ticket",
            &[
                ("Origin", TEST_ORIGIN),
                (CSRF_HEADER_NAME, CSRF_HEADER_VALUE),
                ("Cookie", &cookie2),
            ],
            "",
        )
        .await;
        let tv: serde_json::Value = serde_json::from_str(&tr.body).unwrap();
        pre_tickets.push(tv["wsTicket"].as_str().unwrap().to_owned());
    }

    // Launch 12 concurrent WS upgrades racing with Admin IPC `DevicesRevoke`!
    let mut race_handles = Vec::new();
    for ticket in pre_tickets {
        let addr = srv.addr;
        let ca = srv.ca_der.clone();
        let ck = cookie2.clone();
        race_handles.push(tokio::spawn(async move {
            match connect_ws(addr, &ca, Some(&ck), Some(&ticket), Some(TEST_ORIGIN)).await {
                Err(_) => true, // cleanly blocked before 101!
                Ok((mut ws, _)) => {
                    // If it grabbed the lock microseconds BEFORE revoke, it MUST receive Close(4401) immediately!
                    let res = tokio::time::timeout(Duration::from_millis(500), async {
                        while let Some(msg) = ws.next().await {
                            if let Ok(TungMessage::Close(Some(cf))) = msg {
                                return u16::from(cf.code) == WS_CLOSE_DEVICE_REVOKED;
                            }
                        }
                        false
                    })
                    .await;
                    matches!(res, Ok(true))
                }
            }
        }));
    }

    // Trigger real local Admin IPC revocation NOW!
    let revoke_t0 = Instant::now();
    let admin_resp = send_admin_request(
        &srv.data_dir,
        &AdminRequest::DevicesRevoke {
            device_id: dev_id.clone(),
        },
    )
    .await
    .unwrap();
    assert!(matches!(admin_resp, AdminResponse::Revoked { .. }));

    // Assert active_ws receives Close(4401, "device_revoked") in milliseconds!
    let ws_close_t0 = Instant::now();
    let mut got_4401 = false;
    let _ = tokio::time::timeout(Duration::from_millis(250), async {
        while let Some(msg) = active_ws.next().await {
            if let Ok(TungMessage::Close(Some(cf))) = msg {
                assert_eq!(u16::from(cf.code), WS_CLOSE_DEVICE_REVOKED);
                assert_eq!(cf.reason, "device_revoked");
                got_4401 = true;
                break;
            }
        }
    })
    .await;
    assert!(got_4401, "active WS MUST close with 4401 upon revoke");
    assert!(
        ws_close_t0.elapsed() < Duration::from_millis(250)
            && revoke_t0.elapsed() < Duration::from_millis(2000),
        "revocation disconnect must happen in milliseconds"
    );

    // Every single concurrent racing handshake MUST either be rejected or immediately closed with 4401!
    for h in race_handles {
        assert!(h.await.unwrap(), "zero leaked connections allowed under concurrent revoke!");
    }

    // Managed PTY session MUST remain alive & uninterrupted after device revocation (`docs/03 §1.1`)!
    let live_sess = srv.session_manager.get(sess_id).expect("managed session stays alive");
    let sum = live_sess.summary_for(9999, true);
    assert_ne!(sum.state, mlca_protocol::SessionState::Exited);
    assert!(!sum.write_lease.has_active_writer, "write lease MUST be freed on revoke");
}

// ============================================================================
// ACCEPTANCE GATE 3A:
// Two-Device Relay Snapshot Barrier + Real Subprocess Stdin Recording
// ============================================================================

#[tokio::test]
async fn acceptance_3a_two_device_relay_screen_gen_barrier_real_subprocess_stdin() {
    let script_dir = TempDir::new().unwrap();
    let stdin_log = script_dir.path().join("recorded_stdin.bin");
    let helper_script = script_dir.path().join("pty_recorder.py");

    // Real subprocess running inside real Unix PTY:
    // - Turns off TTY echo so stdin bytes are read cleanly in raw mode
    // - Records EVERY SINGLE stdin byte verbatim into `recorded_stdin.bin`
    // - Emits clear-screen + alternate-screen when receiving command bytes
    std::fs::write(
        &helper_script,
        format!(
            r#"
import os, sys, termios, tty

log_path = {log_path:?}
fd = sys.stdin.fileno()
tty.setraw(fd)

# Initial output + clear screen + enter/exit alternate screen, then stay quiet!
sys.stdout.buffer.write(b"BOOT_BANNER\r\n\x1b[2J\x1b[HAFTER_CLEAR_LINE\r\n\x1b[?1049hALT_TUI\x1b[?1049lSTABLE_FINAL\r\n")
sys.stdout.buffer.flush()

with open(log_path, "ab", buffering=0) as f:
    while True:
        data = os.read(fd, 4096)
        if not data:
            break
        f.write(data)
        f.flush()
        if b"QUIT_NOW" in data:
            break
"#,
            log_path = stdin_log.to_string_lossy()
        ),
    )
    .unwrap();

    let srv = start_test_server(
        |cert, key, _data| {
            format!(
                r#"
[network]
listen_port = {TEST_PORT}
tailnet_fqdn = "{TEST_FQDN}"
tls_cert_path = "{}"
tls_key_path = "{}"

[[workspaces]]
id = "ws-relay"
display_name = "Relay WS"
kind = "local"
cwd = "{}"

[[tools]]
id = "recorder"
display_name = "Stdin Recorder"
family = "custom"
program = "/usr/bin/python3"
args = ["{}"]
allowed_workspaces = ["ws-relay"]
"#,
                cert.display(),
                key.display(),
                script_dir.path().display(),
                helper_script.display()
            )
        },
        default_platform_driver(),
        Arc::new(SystemWslProbeRunner),
    )
    .await;

    let (_dev_a, _ck_a, _auth_a, mut ws_desktop) = pair_and_connect_device(
        &srv,
        "Desktop",
        vec!["ws-relay".into()],
        vec![
            WorkspacePerm::View,
            WorkspacePerm::Write,
            WorkspacePerm::Manage,
        ],
        SoftwareKeyAlgorithm::Es256,
    )
    .await;

    let (_dev_b, _ck_b, _auth_b, mut ws_mobile) = pair_and_connect_device(
        &srv,
        "Mobile",
        vec!["ws-relay".into()],
        vec![WorkspacePerm::View, WorkspacePerm::Write],
        SoftwareKeyAlgorithm::EdDsa,
    )
    .await;

    let mut frames_desktop = Vec::new();
    let create_resp = send_rpc_and_wait_response(
        &mut ws_desktop,
        1,
        "session.create",
        serde_json::json!({ "workspaceId": "ws-relay", "toolId": "recorder", "cols": 120, "rows": 40 }),
        &mut frames_desktop,
    )
    .await;
    let sess_id = create_resp.result.unwrap()["session"]["sessionId"]
        .as_u64()
        .unwrap() as u32;

    // Wait briefly so subprocess emits clear-screen + alt-screen + STABLE_FINAL and becomes quiet.
    tokio::time::sleep(Duration::from_millis(250)).await;

    // Desktop checks current session summary (screen_gen has bumped due to \x1b[2J and \x1b[?1049h/l!)
    let list_resp = send_rpc_and_wait_response(
        &mut ws_desktop,
        2,
        "session.list",
        serde_json::json!({}),
        &mut frames_desktop,
    )
    .await;
    let current_gen = list_resp.result.unwrap()["sessions"][0]["screenGen"]
        .as_u64()
        .unwrap();
    assert!(
        current_gen > 1,
        "screen_gen MUST have bumped after clear-screen & alt-screen"
    );

    // Mobile attaches with stale screenGen=1 -> MUST force mode="snapshot" and deliver 0x03 SCREEN_SNAPSHOT!
    let mut frames_mobile = Vec::new();
    let attach_resp = send_rpc_and_wait_response(
        &mut ws_mobile,
        10,
        "session.attach",
        serde_json::json!({
            "sessionId": sess_id,
            "lastSeenPtyOffset": 0,
            "lastSeenScreenGen": 1,
            "viewCols": 120,
            "viewRows": 40
        }),
        &mut frames_mobile,
    )
    .await;
    assert_eq!(attach_resp.result.unwrap()["mode"], "snapshot");

    // Mobile calls `session.acquire_write` with new dimensions (88x34):
    // MUST enter `sync_pending` and receive fresh `0x03 SCREEN_SNAPSHOT(wire_seq == syncWireSeq)`!
    let acq_resp = send_rpc_and_wait_response(
        &mut ws_mobile,
        11,
        "session.acquire_write",
        serde_json::json!({ "sessionId": sess_id, "cols": 88, "rows": 34 }),
        &mut frames_mobile,
    )
    .await;
    let acq_val = acq_resp.result.unwrap();
    let lease_epoch = acq_val["leaseEpoch"].as_u64().unwrap();
    let sync_wire_seq = acq_val["syncWireSeq"].as_u64().unwrap();
    assert_eq!(acq_val["writerState"], "sync_pending");

    // Verify mobile actually received the 0x03 SCREEN_SNAPSHOT matching syncWireSeq & 88x34!
    let mut saw_barrier_snap = frames_mobile.iter().any(|f| {
        matches!(
            f,
            WireFrame::ScreenSnapshot {
                wire_seq,
                cols: 88,
                rows: 34,
                ..
            } if *wire_seq == sync_wire_seq
        )
    });
    while !saw_barrier_snap {
        let msg = tokio::time::timeout(Duration::from_secs(2), ws_mobile.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if let TungMessage::Binary(b) = msg {
            if let WireFrame::ScreenSnapshot {
                wire_seq,
                cols: 88,
                rows: 34,
                ..
            } = WireFrame::decode(&b).unwrap()
            {
                if wire_seq == sync_wire_seq {
                    saw_barrier_snap = true;
                }
            }
        }
    }
    assert!(saw_barrier_snap);

    // BEFORE sending `0x04 FLOW_ACK(>= syncWireSeq)`, mobile tries to race `0x02 PTY_STDIN`:
    // MUST receive `0x05 INPUT_ACK(RejectedSyncPending)` AND real subprocess MUST record 0 bytes!
    let early_stdin = WireFrame::PtyStdin {
        session_id: sess_id,
        lease_epoch,
        client_input_id: 1,
        input_mode: InputMode::RawBytes,
        payload: b"FORBIDDEN_BEFORE_ACK\n".to_vec(),
    };
    ws_mobile
        .send(TungMessage::Binary(early_stdin.encode()))
        .await
        .unwrap();

    let mut got_sync_pending_reject = false;
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(Ok(TungMessage::Binary(b))) = ws_mobile.next().await {
            if let WireFrame::InputAck {
                client_input_id: 1,
                status,
                ..
            } = WireFrame::decode(&b).unwrap()
            {
                assert_eq!(status, InputAckStatus::RejectedSyncPending);
                got_sync_pending_reject = true;
                break;
            }
        }
    })
    .await;
    assert!(got_sync_pending_reject);

    tokio::time::sleep(Duration::from_millis(80)).await;
    let logged_before_ack = std::fs::read(&stdin_log).unwrap_or_default();
    assert!(
        logged_before_ack.is_empty(),
        "real subprocess stdin MUST receive 0 bytes before FLOW_ACK, got {:?}",
        String::from_utf8_lossy(&logged_before_ack)
    );

    // Now Mobile completes xterm.js render and sends `0x04 FLOW_ACK(sync_wire_seq)`:
    let flow_ack = WireFrame::FlowAck {
        session_id: sess_id,
        acked_wire_bytes: sync_wire_seq,
    };
    ws_mobile
        .send(TungMessage::Binary(flow_ack.encode()))
        .await
        .unwrap();

    // Send verified input -> MUST be Delivered AND recorded verbatim in subprocess stdin log!
    let safe_stdin = WireFrame::PtyStdin {
        session_id: sess_id,
        lease_epoch,
        client_input_id: 2,
        input_mode: InputMode::RawBytes,
        payload: b"VERIFIED_AFTER_ACK_".to_vec(),
    };
    ws_mobile
        .send(TungMessage::Binary(safe_stdin.encode()))
        .await
        .unwrap();

    let mut got_delivered = false;
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(Ok(TungMessage::Binary(b))) = ws_mobile.next().await {
            if let WireFrame::InputAck {
                client_input_id: 2,
                status,
                ..
            } = WireFrame::decode(&b).unwrap()
            {
                assert_eq!(status, InputAckStatus::Delivered);
                got_delivered = true;
                break;
            }
        }
    })
    .await;
    assert!(got_delivered);

    // Resize by current writer -> MUST re-lock SyncPending & emit a fresh snapshot until acked!
    let mut resize_extra = Vec::new();
    let resize_resp = send_rpc_and_wait_response(
        &mut ws_mobile,
        12,
        "session.resize",
        serde_json::json!({
            "sessionId": sess_id,
            "leaseEpoch": lease_epoch,
            "cols": 96,
            "rows": 36,
            "pixelW": 0,
            "pixelH": 0
        }),
        &mut resize_extra,
    )
    .await;
    let resize_val = resize_resp.result.unwrap();
    assert_eq!(resize_val["writerState"], "sync_pending");
    let resize_sync_seq = resize_val["syncWireSeq"].as_u64().unwrap();
    assert!(resize_sync_seq > sync_wire_seq);

    // Attempting stdin after resize BEFORE acking the new resize snapshot MUST be rejected!
    ws_mobile
        .send(TungMessage::Binary(
            WireFrame::PtyStdin {
                session_id: sess_id,
                lease_epoch,
                client_input_id: 3,
                input_mode: InputMode::RawBytes,
                payload: b"FORBIDDEN_AFTER_RESIZE\n".to_vec(),
            }
            .encode(),
        ))
        .await
        .unwrap();
    let mut got_resize_reject = false;
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(Ok(TungMessage::Binary(b))) = ws_mobile.next().await {
            if let WireFrame::InputAck {
                client_input_id: 3,
                status,
                ..
            } = WireFrame::decode(&b).unwrap()
            {
                assert_eq!(status, InputAckStatus::RejectedSyncPending);
                got_resize_reject = true;
                break;
            }
        }
    })
    .await;
    assert!(got_resize_reject);

    // Now ACK the resize snapshot and send QUIT_NOW to finish cleanly!
    ws_mobile
        .send(TungMessage::Binary(
            WireFrame::FlowAck {
                session_id: sess_id,
                acked_wire_bytes: resize_sync_seq,
            }
            .encode(),
        ))
        .await
        .unwrap();
    ws_mobile
        .send(TungMessage::Binary(
            WireFrame::PtyStdin {
                session_id: sess_id,
                lease_epoch,
                client_input_id: 4,
                input_mode: InputMode::RawBytes,
                payload: b"QUIT_NOW\n".to_vec(),
            }
            .encode(),
        ))
        .await
        .unwrap();
    let mut got_final_delivered = false;
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(Ok(TungMessage::Binary(b))) = ws_mobile.next().await {
            if let WireFrame::InputAck {
                client_input_id: 4,
                status,
                ..
            } = WireFrame::decode(&b).unwrap()
            {
                assert_eq!(status, InputAckStatus::Delivered);
                got_final_delivered = true;
                break;
            }
        }
    })
    .await;
    assert!(got_final_delivered);

    tokio::time::sleep(Duration::from_millis(120)).await;
    let logged_final = std::fs::read(&stdin_log).unwrap();
    assert_eq!(logged_final, b"VERIFIED_AFTER_ACK_QUIT_NOW\n");
}

// ============================================================================
// ACCEPTANCE GATE 3B:
// PTY Write Boundary Queue Truncation on Preemption & Partial Write `AmbiguousPartial`
// ============================================================================

struct StepPlan {
    hold: bool,
    max_chunk: Option<usize>,
}

struct GatedPartialDriver {
    recorded_stdin: Arc<Mutex<Vec<u8>>>,
    gate: Arc<(Mutex<StepPlan>, Condvar)>,
}

struct GatedWriter {
    recorded_stdin: Arc<Mutex<Vec<u8>>>,
    gate: Arc<(Mutex<StepPlan>, Condvar)>,
}

impl PtyMasterWriter for GatedWriter {
    fn write_some(&mut self, buf: &[u8]) -> io::Result<usize> {
        let (lock, cv) = &*self.gate;
        let mut plan = lock.lock().unwrap();
        while plan.hold {
            plan = cv.wait(plan).unwrap();
        }
        let n = plan.max_chunk.map(|m| m.min(buf.len())).unwrap_or(buf.len());
        self.recorded_stdin
            .lock()
            .unwrap()
            .extend_from_slice(&buf[..n]);
        // Re-arm hold before the second chunk so preemption can happen strictly mid-frame!
        plan.hold = true;
        Ok(n)
    }
}

struct NeverEndingReader;
impl Read for NeverEndingReader {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        std::thread::sleep(Duration::from_secs(30));
        Err(io::Error::new(ErrorKind::Interrupted, "sleep"))
    }
}

impl PtyDriver for GatedPartialDriver {
    fn spawn(&self, _spec: &PtySpawnSpec) -> io::Result<SpawnedPty> {
        Ok(SpawnedPty {
            reader: Box::new(NeverEndingReader),
            writer: Box::new(GatedWriter {
                recorded_stdin: Arc::clone(&self.recorded_stdin),
                gate: Arc::clone(&self.gate),
            }),
            control: Arc::new(DummyControl),
        })
    }
}

#[tokio::test]
async fn acceptance_3b_pty_boundary_queue_truncation_and_ambiguous_partial() {
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let gate = Arc::new((
        Mutex::new(StepPlan {
            hold: true,
            // Each write_some accepts only 4 bytes; BracketedPaste payload is 35 bytes total.
            // Call 0 writes 4 bytes (`\x1b[20`), Call 1 blocks mid-write while ConnB preempts
            // and drains Frames #102/#103; after Call 1 completes its 4-byte syscall (`0~AA`),
            // Check-at-Sink sees preemption and ABORTS the remaining 27 bytes with AmbiguousPartial!
            max_chunk: Some(4),
        }),
        Condvar::new(),
    ));
    let driver = Arc::new(GatedPartialDriver {
        recorded_stdin: Arc::clone(&recorded),
        gate: Arc::clone(&gate),
    });

    let srv = start_test_server(
        |cert, key, _data| {
            format!(
                r#"
[network]
listen_port = {TEST_PORT}
tailnet_fqdn = "{TEST_FQDN}"
tls_cert_path = "{}"
tls_key_path = "{}"

[[workspaces]]
id = "ws-gate"
display_name = "Gate WS"
kind = "local"
cwd = "/tmp"

[[tools]]
id = "gate-cli"
display_name = "Gate CLI"
family = "custom"
program = "/bin/cat"
allowed_workspaces = ["ws-gate"]
"#,
                cert.display(),
                key.display()
            )
        },
        driver,
        Arc::new(SystemWslProbeRunner),
    )
    .await;

    let (_dev_a, _ck_a, _auth_a, mut ws_a) = pair_and_connect_device(
        &srv,
        "ConnA",
        vec!["ws-gate".into()],
        vec![
            WorkspacePerm::View,
            WorkspacePerm::Write,
            WorkspacePerm::Manage,
        ],
        SoftwareKeyAlgorithm::Es256,
    )
    .await;
    let (dev_b, _ck_b, _auth_b, mut ws_b) = pair_and_connect_device(
        &srv,
        "ConnB",
        vec!["ws-gate".into()],
        vec![WorkspacePerm::View, WorkspacePerm::Write],
        SoftwareKeyAlgorithm::EdDsa,
    )
    .await;

    let mut extra_a = Vec::new();
    let create_r = send_rpc_and_wait_response(
        &mut ws_a,
        1,
        "session.create",
        serde_json::json!({ "workspaceId": "ws-gate", "toolId": "gate-cli", "cols": 80, "rows": 24 }),
        &mut extra_a,
    )
    .await;
    let sess_id = create_r.result.unwrap()["session"]["sessionId"]
        .as_u64()
        .unwrap() as u32;

    // ConnA acquires write & unlocks SyncPending via FLOW_ACK
    let acq_a = send_rpc_and_wait_response(
        &mut ws_a,
        2,
        "session.acquire_write",
        serde_json::json!({ "sessionId": sess_id, "cols": 80, "rows": 24 }),
        &mut extra_a,
    )
    .await
    .result
    .unwrap();
    let epoch_a = acq_a["leaseEpoch"].as_u64().unwrap();
    let sync_a = acq_a["syncWireSeq"].as_u64().unwrap();
    ws_a.send(TungMessage::Binary(
        WireFrame::FlowAck {
            session_id: sess_id,
            acked_wire_bytes: sync_a,
        }
        .encode(),
    ))
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    // ConnA sends Frame #101 (BracketedPaste: `\x1b[200~` + 23 bytes + `\x1b[201~` = 35 bytes)
    // followed by queued Frames #102 & #103.
    ws_a.send(TungMessage::Binary(
        WireFrame::PtyStdin {
            session_id: sess_id,
            lease_epoch: epoch_a,
            client_input_id: 101,
            input_mode: InputMode::BracketedPaste,
            payload: b"AA_REST_MUST_NOT_WRITE!".to_vec(),
        }
        .encode(),
    ))
    .await
    .unwrap();
    ws_a.send(TungMessage::Binary(
        WireFrame::PtyStdin {
            session_id: sess_id,
            lease_epoch: epoch_a,
            client_input_id: 102,
            input_mode: InputMode::RawBytes,
            payload: b"QUEUED_FRAME_102".to_vec(),
        }
        .encode(),
    ))
    .await
    .unwrap();
    ws_a.send(TungMessage::Binary(
        WireFrame::PtyStdin {
            session_id: sess_id,
            lease_epoch: epoch_a,
            client_input_id: 103,
            input_mode: InputMode::RawBytes,
            payload: b"QUEUED_FRAME_103".to_vec(),
        }
        .encode(),
    ))
    .await
    .unwrap();

    // Release gate ONCE so Frame #101 writes chunk 0 (4 bytes: `\x1b[20`), then pauses on chunk 1!
    tokio::time::sleep(Duration::from_millis(40)).await;
    {
        let (lock, cv) = &*gate;
        lock.lock().unwrap().hold = false;
        cv.notify_all();
    }
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(&*recorded.lock().unwrap(), b"\x1b[20");

    // NOW ConnB requests write-lock handover while Frame #101 chunk 1 is blocked inside `write_some`
    // and Frames #102/#103 are queued! Handover MUST wait for the in-flight write to exit before
    // confirming, so ZERO bytes from ConnA can ever land AFTER ConnB receives its acquire_write response!
    let mut extra_b = Vec::new();
    let req_b = JsonRpcRequest::new(
        mlca_protocol::JsonRpcId::Number(20),
        "session.acquire_write",
        serde_json::json!({ "sessionId": sess_id, "cols": 80, "rows": 24 }),
    );
    ws_b.send(TungMessage::Binary(
        WireFrame::ControlRpc {
            json: serde_json::to_string(&req_b).unwrap(),
        }
        .encode(),
    ))
    .await
    .unwrap();

    // Confirm handover has NOT returned while chunk 1 is still in-flight!
    assert!(
        tokio::time::timeout(Duration::from_millis(80), ws_b.next())
            .await
            .is_err(),
        "acquire_write must NOT confirm handover before ConnA's in-flight write_some exits"
    );

    // Unblock chunk 1 (4 bytes `0~AA`). Once chunk 1 exits `write_some`:
    // - ConnB's handover finishes and returns `session.acquire_write` result
    // - Synchronized Check-at-Sink detects preemption before chunk 2, ABORTS remaining 27 bytes,
    //   and reports AmbiguousPartial!
    {
        let (lock, cv) = &*gate;
        lock.lock().unwrap().hold = false;
        cv.notify_all();
    }

    let acq_b_resp = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let msg = ws_b.next().await.unwrap().unwrap();
            if let TungMessage::Binary(bytes) = msg {
                let decoded = WireFrame::decode(&bytes).unwrap();
                if let WireFrame::ControlRpc { ref json } = decoded {
                    if let Ok(resp) = serde_json::from_str::<JsonRpcResponse>(json) {
                        if resp.id == mlca_protocol::JsonRpcId::Number(20) {
                            return resp;
                        }
                    }
                }
                extra_b.push(decoded);
            }
        }
    })
    .await
    .expect("handover should complete once in-flight write exits");
    let len_at_handover_confirm = recorded.lock().unwrap().len();
    let acq_b = acq_b_resp.result.unwrap();
    let epoch_b = acq_b["leaseEpoch"].as_u64().unwrap();
    let sync_b = acq_b["syncWireSeq"].as_u64().unwrap();

    let mut acks = HashMap::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while acks.len() < 3 {
            if let Some(Ok(TungMessage::Binary(b))) = ws_a.next().await {
                if let WireFrame::InputAck {
                    client_input_id,
                    status,
                    ..
                } = WireFrame::decode(&b).unwrap()
                {
                    if (101..=103).contains(&client_input_id) {
                        acks.insert(client_input_id, status);
                    }
                }
            }
        }
    })
    .await;

    assert_eq!(acks.get(&101), Some(&InputAckStatus::AmbiguousPartial));
    assert_eq!(acks.get(&102), Some(&InputAckStatus::RejectedNotWriter));
    assert_eq!(acks.get(&103), Some(&InputAckStatus::RejectedNotWriter));

    // Verify exact OS PTY bytes: ONLY chunks 0+1 (`\x1b[200~AA`), ZERO bytes written AFTER handover confirm,
    // ZERO remaining 27 tail bytes, ZERO queued bytes!
    let captured = recorded.lock().unwrap().clone();
    assert_eq!(
        captured.len(),
        len_at_handover_confirm,
        "ZERO bytes from ConnA may be written AFTER handover confirmation!"
    );
    assert_eq!(captured, b"\x1b[200~AA");
    assert!(!captured.windows(4).any(|w| w == b"REST"));
    assert!(!captured.windows(6).any(|w| w == b"QUEUED"));

    // Bonus check: online `mlca devices update` downgrading ConnB from `view,write` -> `view`
    // immediately strips ConnB's write lease and rejects subsequent stdin with RejectedViewOnly!
    ws_b.send(TungMessage::Binary(
        WireFrame::FlowAck {
            session_id: sess_id,
            acked_wire_bytes: sync_b,
        }
        .encode(),
    ))
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    let upd = send_admin_request(
        &srv.data_dir,
        &AdminRequest::DevicesUpdate {
            device_id: dev_b,
            workspaces: vec!["ws-gate".into()],
            perms: vec![WorkspacePerm::View],
        },
    )
    .await
    .unwrap();
    assert!(matches!(upd, AdminResponse::Updated { .. }));
    tokio::time::sleep(Duration::from_millis(40)).await;

    ws_b.send(TungMessage::Binary(
        WireFrame::PtyStdin {
            session_id: sess_id,
            lease_epoch: epoch_b,
            client_input_id: 201,
            input_mode: InputMode::RawBytes,
            payload: b"SHOULD_BE_VIEW_ONLY".to_vec(),
        }
        .encode(),
    ))
    .await
    .unwrap();

    let mut got_view_only = false;
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(Ok(TungMessage::Binary(b))) = ws_b.next().await {
            if let WireFrame::InputAck {
                client_input_id: 201,
                status,
                ..
            } = WireFrame::decode(&b).unwrap()
            {
                assert_eq!(status, InputAckStatus::RejectedViewOnly);
                got_view_only = true;
                break;
            }
        }
    })
    .await;
    assert!(got_view_only);
    assert_eq!(&*recorded.lock().unwrap(), b"\x1b[200~AA");
}

// ============================================================================
// ACCEPTANCE GATE 3C & GATE 4:
// High-Throughput Backpressure Coalescing Recovery + Ctrl+C + Zero Plaintext on Disk
// ============================================================================

#[tokio::test]
async fn acceptance_4_high_throughput_coalescing_ctrl_c_and_zero_plaintext_on_disk() {
    const ZERO_TRACE_SENTINEL: &str = "MLCA_ZERO_TRACE_SENTINEL_7a4e9b2c1d";

    let script_dir = TempDir::new().unwrap();
    let flood_script = script_dir.path().join("flood_ctrl_c.py");
    std::fs::write(
        &flood_script,
        format!(
            r#"
import signal, sys, time

stop = False
def on_sigint(signum, frame):
    global stop
    stop = True

signal.signal(signal.SIGINT, on_sigint)
sys.stdout.write("{ZERO_TRACE_SENTINEL}\r\n")
sys.stdout.flush()

line = ("X" * 1020 + "\r\n") * 64  # ~64 KiB chunk
chunks = 0
# Emit at least 6 MiB (far exceeding 256 KiB watermark), and keep running until Ctrl+C arrives.
while not stop and chunks < 400:
    sys.stdout.write(line)
    sys.stdout.flush()
    chunks += 1
    if chunks >= 80:
        time.sleep(0.02)

sys.stdout.write("\r\n\x1b[2J\x1b[HAFTER_CTRL_C_RECOVERED_MARKER\r\n")
sys.stdout.flush()
time.sleep(5)
"#
        ),
    )
    .unwrap();

    let srv = start_test_server(
        |cert, key, _data| {
            format!(
                r#"
[network]
listen_port = {TEST_PORT}
tailnet_fqdn = "{TEST_FQDN}"
tls_cert_path = "{}"
tls_key_path = "{}"

[[workspaces]]
id = "ws-flood"
display_name = "Flood WS"
kind = "local"
cwd = "{}"

[[tools]]
id = "flooder"
display_name = "Flooder"
family = "custom"
program = "/usr/bin/python3"
args = ["{}"]
allowed_workspaces = ["ws-flood"]
"#,
                cert.display(),
                key.display(),
                script_dir.path().display(),
                flood_script.display()
            )
        },
        default_platform_driver(),
        Arc::new(SystemWslProbeRunner),
    )
    .await;

    let (_dev, _ck, _auth, mut ws) = pair_and_connect_device(
        &srv,
        "SlowMobile",
        vec!["ws-flood".into()],
        vec![
            WorkspacePerm::View,
            WorkspacePerm::Write,
            WorkspacePerm::Manage,
        ],
        SoftwareKeyAlgorithm::Es256,
    )
    .await;

    let mut extra = Vec::new();
    let create_r = send_rpc_and_wait_response(
        &mut ws,
        1,
        "session.create",
        serde_json::json!({ "workspaceId": "ws-flood", "toolId": "flooder", "cols": 80, "rows": 24 }),
        &mut extra,
    )
    .await;
    let sess_id = create_r.result.unwrap()["session"]["sessionId"]
        .as_u64()
        .unwrap() as u32;

    // Acquire write & complete initial snapshot barrier FIRST so we can send Ctrl+C during coalescing!
    let acq = send_rpc_and_wait_response(
        &mut ws,
        2,
        "session.acquire_write",
        serde_json::json!({ "sessionId": sess_id, "cols": 80, "rows": 24 }),
        &mut extra,
    )
    .await
    .result
    .unwrap();
    let lease_epoch = acq["leaseEpoch"].as_u64().unwrap();
    let sync_wire_seq = acq["syncWireSeq"].as_u64().unwrap();
    ws.send(TungMessage::Binary(
        WireFrame::FlowAck {
            session_id: sess_id,
            acked_wire_bytes: sync_wire_seq,
        }
        .encode(),
    ))
    .await
    .unwrap();

    // Now INTENTIONALLY WITHHOLD FLOW_ACK while subprocess floods > 5 MiB:
    // Collect incoming 0x01 frames until server stops sending (entered Coalescing once in_flight > 256 KiB)!
    let mut last_wire_seq = sync_wire_seq;
    let mut received_stdout_bytes = 0u64;
    let flood_window_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if Instant::now() >= flood_window_deadline {
            break;
        }
        match tokio::time::timeout(Duration::from_millis(250), ws.next()).await {
            Ok(Some(Ok(TungMessage::Binary(b)))) => {
                if let WireFrame::PtyStdout {
                    wire_seq, payload, ..
                } = WireFrame::decode(&b).unwrap()
                {
                    last_wire_seq = wire_seq;
                    received_stdout_bytes += payload.len() as u64;
                }
            }
            Err(_) => {
                // Stream paused because server entered Coalescing!
                if received_stdout_bytes > FLOW_HIGH_WATERMARK_BYTES {
                    break;
                }
            }
            _ => break,
        }
    }
    assert!(
        received_stdout_bytes > FLOW_HIGH_WATERMARK_BYTES,
        "server should have sent > 256 KiB before entering Coalescing, got {received_stdout_bytes}"
    );
    assert!(
        received_stdout_bytes < 1024 * 1024,
        "server MUST coalesce instead of flooding slow client (sent {received_stdout_bytes} bytes)"
    );

    // While in Coalescing, send Ctrl+C (`\x03`) -> MUST NOT be blocked by downlink backpressure!
    ws.send(TungMessage::Binary(
        WireFrame::PtyStdin {
            session_id: sess_id,
            lease_epoch,
            client_input_id: 77,
            input_mode: InputMode::RawBytes,
            payload: vec![0x03],
        }
        .encode(),
    ))
    .await
    .unwrap();

    let mut ctrl_c_delivered = false;
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(Ok(TungMessage::Binary(b))) = ws.next().await {
            if let WireFrame::InputAck {
                client_input_id: 77,
                status,
                ..
            } = WireFrame::decode(&b).unwrap()
            {
                assert_eq!(status, InputAckStatus::Delivered);
                ctrl_c_delivered = true;
                break;
            }
        }
    })
    .await;
    assert!(ctrl_c_delivered, "Ctrl+C MUST succeed immediately during Coalescing");

    // Wait briefly for subprocess SIGINT handler to print AFTER_CTRL_C_RECOVERED_MARKER
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Now client sends `0x04 FLOW_ACK(last_wire_seq)` -> in_flight drops to 0 <= 64 KiB ->
    // server MUST immediately exit Coalescing (NO DEADLOCK!) and emit a fresh 0x03 SCREEN_SNAPSHOT!
    ws.send(TungMessage::Binary(
        WireFrame::FlowAck {
            session_id: sess_id,
            acked_wire_bytes: last_wire_seq,
        }
        .encode(),
    ))
    .await
    .unwrap();

    let mut recovered_snapshot_text = String::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(Ok(TungMessage::Binary(b))) = ws.next().await {
            if let WireFrame::ScreenSnapshot { payload, .. } = WireFrame::decode(&b).unwrap() {
                recovered_snapshot_text = String::from_utf8_lossy(&payload).into_owned();
                break;
            }
        }
    })
    .await;
    assert!(
        recovered_snapshot_text.contains("AFTER_CTRL_C_RECOVERED_MARKER"),
        "recovery snapshot MUST contain latest post-Ctrl+C screen (got: {recovered_snapshot_text:?})"
    );

    // Close session cleanly (zeroizing in-memory RingBuffer!)
    let close_r = send_rpc_and_wait_response(
        &mut ws,
        99,
        "session.close",
        serde_json::json!({ "sessionId": sess_id }),
        &mut extra,
    )
    .await;
    assert!(close_r.error.is_none());

    // === GATE 4: Zero Terminal Plaintext on Disk & Zero Browser Storage APIs ===
    let data_dir = srv.data_dir.clone();
    drop(ws);
    drop(srv);

    // Recursively inspect every file in daemon data_dir: ZERO terminal plaintext!
    if data_dir.exists() {
        scan_dir_for_forbidden_bytes(&data_dir, ZERO_TRACE_SENTINEL.as_bytes());
        scan_dir_for_forbidden_bytes(&data_dir, b"AFTER_CTRL_C_RECOVERED_MARKER");
    }

    // Statically verify web/pwa-client/src NEVER accesses localStorage / sessionStorage / indexedDB!
    let pwa_src = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("web")
        .join("pwa-client")
        .join("src");
    assert!(pwa_src.is_dir());
    for entry in std::fs::read_dir(&pwa_src).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) == Some("ts") {
            let content = std::fs::read_to_string(&path).unwrap();
            // Strip comment lines so explanatory docs comments don't false-positive, check all executable code!
            let code_only: String = content
                .lines()
                .filter(|l| !l.trim_start().starts_with("//"))
                .collect::<Vec<_>>()
                .join("\n");
            assert!(
                !code_only.contains("localStorage"),
                "localStorage forbidden in {}",
                path.display()
            );
            assert!(
                !code_only.contains("sessionStorage"),
                "sessionStorage forbidden in {}",
                path.display()
            );
            assert!(
                !code_only.contains("indexedDB"),
                "indexedDB forbidden in {}",
                path.display()
            );
        }
    }
}

fn scan_dir_for_forbidden_bytes(dir: &Path, needle: &[u8]) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            scan_dir_for_forbidden_bytes(&path, needle);
        } else if path.is_file() {
            let bytes = std::fs::read(&path).unwrap_or_default();
            assert!(
                !bytes.windows(needle.len()).any(|w| w == needle),
                "TERMINAL PLAINTEXT LEAKED TO DISK in {}",
                path.display()
            );
        }
    }
}
