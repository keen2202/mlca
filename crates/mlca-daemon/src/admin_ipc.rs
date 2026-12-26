use mlca_authz::{PairingCodeInfo, PairingRequest, TrustedDeviceView, UnifiedAuthRegistry};
use mlca_protocol::{MlcaConfig, SessionSummary, WorkspacePerm};
use mlca_pty::SessionManager;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tracing::warn;

const MAX_ADMIN_IPC_LINE_BYTES: u64 = 64 * 1024;
const ADMIN_IPC_IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum AdminRequest {
    Pair {
        label: String,
        workspaces: Vec<String>,
        perms: Vec<WorkspacePerm>,
        replace_device_id: Option<String>,
    },
    DevicesList,
    DevicesUpdate {
        device_id: String,
        workspaces: Vec<String>,
        perms: Vec<WorkspacePerm>,
    },
    DevicesRevoke {
        device_id: String,
    },
    SessionsList,
    SessionCreate {
        workspace_id: String,
        tool_id: String,
        cols: u16,
        rows: u16,
    },
    SessionClose {
        session_id: u32,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AdminResponse {
    Paired {
        info: PairingCodeInfo,
        pair_url: String,
    },
    Devices {
        devices: Vec<TrustedDeviceView>,
    },
    Updated {
        device: TrustedDeviceView,
    },
    Revoked {
        device_id: String,
        kicked_connections: usize,
    },
    Sessions {
        sessions: Vec<SessionSummary>,
    },
    SessionCreated {
        session: SessionSummary,
    },
    SessionClosed {
        session_id: u32,
    },
    Error {
        message: String,
    },
}

/// Computes the deterministic local-only Admin IPC endpoint for a daemon's `data_dir`.
/// - Unix: `<data_dir>/admin.sock` (mode `0600`)
/// - Windows: `\\.\pipe\mlca-admin-<sha256-prefix>`
pub fn admin_ipc_endpoint(data_dir: &Path) -> String {
    #[cfg(unix)]
    {
        data_dir.join("admin.sock").to_string_lossy().into_owned()
    }
    #[cfg(windows)]
    {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(data_dir.to_string_lossy().as_bytes());
        let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
        format!(r"\\.\pipe\mlca-admin-{hex}")
    }
}

/// Resolves daemon state directory (`security.data_dir` or default alongside config/user profile).
pub fn resolve_data_dir(config: &MlcaConfig, config_path: Option<&Path>) -> PathBuf {
    if let Some(ref custom) = config.security.data_dir {
        return custom.clone();
    }
    if let Some(cfg_p) = config_path {
        if let Some(parent) = cfg_p.parent() {
            if !parent.as_os_str().is_empty() {
                return parent.to_path_buf();
            }
        }
    }
    if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
        return PathBuf::from(home).join(".config").join("mlca");
    }
    PathBuf::from(".mlca")
}

async fn handle_admin_request(
    config: &MlcaConfig,
    registry: &UnifiedAuthRegistry,
    session_manager: &SessionManager,
    req: AdminRequest,
) -> AdminResponse {
    match req {
        AdminRequest::Pair {
            label,
            workspaces,
            perms,
            replace_device_id,
        } => match registry.start_pairing(PairingRequest {
            label,
            allowed_workspaces: workspaces,
            perms,
            replace_device_id,
        }) {
            Ok(info) => {
                let origin = config.network.expected_origin();
                let pair_url = format!("{origin}/?pair={}", info.pairing_code);
                AdminResponse::Paired { info, pair_url }
            }
            Err(err) => AdminResponse::Error {
                message: err.to_string(),
            },
        },
        AdminRequest::DevicesList => AdminResponse::Devices {
            devices: registry.list_devices(),
        },
        AdminRequest::DevicesUpdate {
            device_id,
            workspaces,
            perms,
        } => match registry.update_device(&device_id, workspaces.clone(), perms.clone()) {
            Ok(device) => {
                // Wait for any in-flight PTY write on downgraded/removed workspaces to exit before confirming!
                session_manager
                    .enforce_updated_permissions_for_device(&device_id, &workspaces, &perms)
                    .await;
                AdminResponse::Updated { device }
            }
            Err(err) => AdminResponse::Error {
                message: err.to_string(),
            },
        },
        AdminRequest::DevicesRevoke { device_id } => match registry.revoke_device(&device_id) {
            Ok(kicked_connections) => {
                // Wait for any in-flight PTY write from the revoked device to exit before confirming!
                session_manager.revoke_device_writers(&device_id).await;
                AdminResponse::Revoked {
                    device_id,
                    kicked_connections,
                }
            }
            Err(err) => AdminResponse::Error {
                message: err.to_string(),
            },
        },
        AdminRequest::SessionsList => AdminResponse::Sessions {
            sessions: session_manager.list_all_admin(),
        },
        AdminRequest::SessionCreate {
            workspace_id,
            tool_id,
            cols,
            rows,
        } => match session_manager.create_session(&workspace_id, &tool_id, cols, rows) {
            Ok(sess) => AdminResponse::SessionCreated {
                session: sess.summary_for(0, false),
            },
            Err(err) => AdminResponse::Error {
                message: err.to_string(),
            },
        },
        AdminRequest::SessionClose { session_id } => {
            match session_manager.close_session(session_id) {
                Ok(()) => AdminResponse::SessionClosed { session_id },
                Err(err) => AdminResponse::Error {
                    message: err.to_string(),
                },
            }
        }
    }
}

async fn serve_single_admin_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    config: Arc<MlcaConfig>,
    registry: Arc<UnifiedAuthRegistry>,
    session_manager: Arc<SessionManager>,
) {
    let read_res = tokio::time::timeout(ADMIN_IPC_IO_TIMEOUT, async {
        let mut reader = BufReader::new((&mut stream).take(MAX_ADMIN_IPC_LINE_BYTES));
        let mut line = String::new();
        reader.read_line(&mut line).await.map(|_| line)
    })
    .await;
    let Ok(Ok(line)) = read_res else {
        return;
    };
    if line.trim().is_empty() {
        return;
    }
    let resp = match serde_json::from_str::<AdminRequest>(line.trim()) {
        Ok(req) => handle_admin_request(&config, &registry, &session_manager, req).await,
        Err(err) => AdminResponse::Error {
            message: format!("invalid admin IPC request: {err}"),
        },
    };
    if let Ok(mut json) = serde_json::to_string(&resp) {
        json.push('\n');
        let _ = tokio::time::timeout(ADMIN_IPC_IO_TIMEOUT, async {
            let _ = stream.write_all(json.as_bytes()).await;
            let _ = stream.flush().await;
        })
        .await;
    }
}

/// Removes the Unix admin IPC socket file cleanly on graceful daemon shutdown.
pub fn cleanup_admin_ipc_endpoint(data_dir: &Path) {
    #[cfg(unix)]
    {
        let sock_path = PathBuf::from(admin_ipc_endpoint(data_dir));
        let _ = std::fs::remove_file(sock_path);
    }
    #[cfg(not(unix))]
    {
        let _ = data_dir;
    }
}

/// Spawns the local-only Admin IPC server task for the running `mlca-daemon`.
pub fn spawn_admin_ipc_server(
    data_dir: &Path,
    config: Arc<MlcaConfig>,
    registry: Arc<UnifiedAuthRegistry>,
    session_manager: Arc<SessionManager>,
) -> std::io::Result<tokio::task::JoinHandle<()>> {
    std::fs::create_dir_all(data_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Restrict state directory to owner-only so other local users cannot reach `admin.sock` or `devices.json`.
        let _ = std::fs::set_permissions(data_dir, std::fs::Permissions::from_mode(0o700));
    }
    let endpoint = admin_ipc_endpoint(data_dir);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sock_path = PathBuf::from(&endpoint);
        if sock_path.exists() {
            let _ = std::fs::remove_file(&sock_path);
        }
        let listener = tokio::net::UnixListener::bind(&sock_path)?;
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))?;
        let handle = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => {
                        let cfg = Arc::clone(&config);
                        let reg = Arc::clone(&registry);
                        let sm = Arc::clone(&session_manager);
                        tokio::spawn(async move {
                            serve_single_admin_stream(stream, cfg, reg, sm).await;
                        });
                    }
                    Err(err) => {
                        warn!(error = %err, "admin IPC accept failed");
                        break;
                    }
                }
            }
        });
        Ok(handle)
    }

    #[cfg(windows)]
    {
        use tokio::net::windows::named_pipe::ServerOptions;
        let pipe_name = endpoint;
        // Pre-bind first pipe instance to validate name immediately.
        let mut server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&pipe_name)?;
        let handle = tokio::spawn(async move {
            loop {
                if let Err(err) = server.connect().await {
                    warn!(error = %err, "admin named pipe connect failed");
                    break;
                }
                let connected = server;
                let cfg = Arc::clone(&config);
                let reg = Arc::clone(&registry);
                let sm = Arc::clone(&session_manager);
                tokio::spawn(async move {
                    serve_single_admin_stream(connected, cfg, reg, sm).await;
                });
                match ServerOptions::new().create(&pipe_name) {
                    Ok(next) => server = next,
                    Err(err) => {
                        warn!(error = %err, "admin named pipe re-create failed");
                        break;
                    }
                }
            }
        });
        Ok(handle)
    }
}

/// Sends a single local Admin IPC request from `mlca pair` / `mlca devices ...` to the running daemon.
pub async fn send_admin_request(
    data_dir: &Path,
    req: &AdminRequest,
) -> anyhow::Result<AdminResponse> {
    let endpoint = admin_ipc_endpoint(data_dir);
    let mut json = serde_json::to_string(req)?;
    json.push('\n');

    #[cfg(unix)]
    let stream = tokio::net::UnixStream::connect(&endpoint).await.map_err(|e| {
        anyhow::anyhow!(
            "cannot connect to running mlca-daemon admin socket '{}': {e}",
            endpoint
        )
    })?;

    #[cfg(windows)]
    let stream = tokio::net::windows::named_pipe::ClientOptions::new()
        .open(&endpoint)
        .map_err(|e| {
            anyhow::anyhow!(
                "cannot connect to running mlca-daemon admin pipe '{}': {e}",
                endpoint
            )
        })?;

    let mut reader = BufReader::new(stream);
    reader.get_mut().write_all(json.as_bytes()).await?;
    reader.get_mut().flush().await?;

    let mut resp_line = String::new();
    reader.read_line(&mut resp_line).await?;
    let resp: AdminResponse = serde_json::from_str(resp_line.trim())?;
    Ok(resp)
}
