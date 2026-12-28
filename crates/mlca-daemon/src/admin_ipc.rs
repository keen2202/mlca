use mlca_authz::{
    DeviceAuthKind, PairingCodeInfo, PairingRequest, TrustedDeviceView, UnifiedAuthRegistry,
};
use mlca_protocol::{
    DesktopWindowInfo, MlcaConfig, SessionSummary, WindowGrantSummary, WorkspacePerm,
};
use mlca_pty::SessionManager;
use mlca_stream_single_window::SingleWindowController;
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
        #[serde(default)]
        auth_kind: DeviceAuthKind,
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
    WindowList,
    WindowGrantsList,
    WindowGrant {
        workspace_id: String,
        window_id: String,
        #[serde(default)]
        window_title: Option<String>,
        #[serde(default)]
        width: Option<u32>,
        #[serde(default)]
        height: Option<u32>,
        allow_clipboard: bool,
        allow_click: bool,
    },
    WindowRevoke {
        workspace_id: String,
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
    DesktopWindows {
        windows: Vec<DesktopWindowInfo>,
    },
    WindowGrants {
        grants: Vec<WindowGrantSummary>,
    },
    WindowGranted {
        grant: WindowGrantSummary,
    },
    WindowRevoked {
        workspace_id: String,
        revoked: bool,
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
    window_controller: Option<&SingleWindowController>,
    req: AdminRequest,
) -> AdminResponse {
    match req {
        AdminRequest::Pair {
            label,
            workspaces,
            perms,
            replace_device_id,
            auth_kind,
        } => {
            if auth_kind == DeviceAuthKind::NativeKey && !config.extensions.native_app_client {
                return AdminResponse::Error {
                    message: "extensions.native_app_client is disabled in config.toml; enable it before pairing native clients".into(),
                };
            }
            match registry.start_pairing_for_kind(
                PairingRequest {
                    label,
                    allowed_workspaces: workspaces,
                    perms,
                    replace_device_id,
                },
                auth_kind,
            ) {
                Ok(info) => {
                    let pair_url = match auth_kind {
                        DeviceAuthKind::WebAuthn => {
                            let origin = config.network.expected_origin();
                            format!("{origin}/?pair={}", info.pairing_code)
                        }
                        DeviceAuthKind::NativeKey => format!(
                            "mlca-native://{}:{}?code={}",
                            config.network.tailnet_fqdn,
                            config.network.listen_port,
                            info.pairing_code
                        ),
                    };
                    AdminResponse::Paired { info, pair_url }
                }
                Err(err) => AdminResponse::Error {
                    message: err.to_string(),
                },
            }
        }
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
        AdminRequest::WindowList => {
            let Some(wc) = window_controller else {
                return AdminResponse::Error {
                    message: "extensions.single_window_preview is disabled on this host".into(),
                };
            };
            match wc.list_host_windows() {
                Ok(windows) => AdminResponse::DesktopWindows { windows },
                Err(err) => AdminResponse::Error {
                    message: err.to_string(),
                },
            }
        }
        AdminRequest::WindowGrantsList => {
            let Some(wc) = window_controller else {
                return AdminResponse::Error {
                    message: "extensions.single_window_preview is disabled on this host".into(),
                };
            };
            AdminResponse::WindowGrants {
                grants: wc.list_local_grants(),
            }
        }
        AdminRequest::WindowGrant {
            workspace_id,
            window_id,
            window_title,
            width,
            height,
            allow_clipboard,
            allow_click,
        } => {
            let Some(wc) = window_controller else {
                return AdminResponse::Error {
                    message: "extensions.single_window_preview is disabled on this host".into(),
                };
            };
            if config.workspace(&workspace_id).is_none() {
                return AdminResponse::Error {
                    message: format!("unknown pre-registered workspace '{workspace_id}'"),
                };
            }
            match wc.grant_local_window_auto(
                workspace_id,
                window_id,
                window_title,
                width,
                height,
                allow_clipboard,
                allow_click,
            ) {
                Ok(grant) => AdminResponse::WindowGranted { grant },
                Err(err) => AdminResponse::Error {
                    message: err.to_string(),
                },
            }
        }
        AdminRequest::WindowRevoke { workspace_id } => {
            let Some(wc) = window_controller else {
                return AdminResponse::Error {
                    message: "extensions.single_window_preview is disabled on this host".into(),
                };
            };
            let revoked = wc.revoke_local_window(&workspace_id);
            AdminResponse::WindowRevoked {
                workspace_id,
                revoked,
            }
        }
    }
}

async fn serve_single_admin_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    config: Arc<MlcaConfig>,
    registry: Arc<UnifiedAuthRegistry>,
    session_manager: Arc<SessionManager>,
    window_controller: Option<Arc<SingleWindowController>>,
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
        Ok(req) => {
            handle_admin_request(
                &config,
                &registry,
                &session_manager,
                window_controller.as_deref(),
                req,
            )
            .await
        }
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
    spawn_admin_ipc_server_with_window(data_dir, config, registry, session_manager, None)
}

/// Spawns the local-only Admin IPC server task including optional Stage 3 host-local window grant control.
pub fn spawn_admin_ipc_server_with_window(
    data_dir: &Path,
    config: Arc<MlcaConfig>,
    registry: Arc<UnifiedAuthRegistry>,
    session_manager: Arc<SessionManager>,
    window_controller: Option<Arc<SingleWindowController>>,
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
                        let wc = window_controller.clone();
                        tokio::spawn(async move {
                            serve_single_admin_stream(stream, cfg, reg, sm, wc).await;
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
        let pipe_name = endpoint;
        let owner_sd = win_pipe_acl::OwnerSecurityDescriptor::for_current_user()?;
        // Pre-bind first pipe instance with strict current-user-only DACL & remote client rejection.
        let mut server =
            win_pipe_acl::create_owner_only_pipe_instance(&pipe_name, true, &owner_sd)?;
        let handle = tokio::spawn(async move {
            let owner_sd = owner_sd;
            loop {
                if let Err(err) = server.connect().await {
                    warn!(error = %err, "admin named pipe connect failed");
                    break;
                }
                let connected = server;
                let cfg = Arc::clone(&config);
                let reg = Arc::clone(&registry);
                let sm = Arc::clone(&session_manager);
                let wc = window_controller.clone();
                tokio::spawn(async move {
                    serve_single_admin_stream(connected, cfg, reg, sm, wc).await;
                });
                match win_pipe_acl::create_owner_only_pipe_instance(&pipe_name, false, &owner_sd) {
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

#[cfg(windows)]
mod win_pipe_acl {
    use std::ffi::{c_void, OsStr};
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null_mut;
    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
        TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    /// RAII wrapper around a Win32 security descriptor granting access strictly to the current user SID.
    pub(super) struct OwnerSecurityDescriptor(PSECURITY_DESCRIPTOR);

    // SAFETY: The underlying Win32 `SECURITY_DESCRIPTOR` buffer is immutable after creation
    // and freed once on `Drop` via `LocalFree`.
    unsafe impl Send for OwnerSecurityDescriptor {}
    unsafe impl Sync for OwnerSecurityDescriptor {}

    impl Drop for OwnerSecurityDescriptor {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: freeing SDDL-allocated security descriptor via LocalFree.
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    impl OwnerSecurityDescriptor {
        pub(super) fn for_current_user() -> io::Result<Self> {
            let mut token: HANDLE = null_mut();
            // SAFETY: opening current process token with TOKEN_QUERY.
            if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
                return Err(io::Error::last_os_error());
            }

            let mut needed: u32 = 0;
            // SAFETY: probing required buffer size for TokenUser.
            unsafe {
                let _ = GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed);
            }
            if needed == 0 {
                let err = io::Error::last_os_error();
                unsafe {
                    CloseHandle(token);
                }
                return Err(err);
            }

            let mut buf = vec![0u8; needed as usize];
            // SAFETY: retrieving TokenUser into properly sized buffer.
            let got = unsafe {
                GetTokenInformation(
                    token,
                    TokenUser,
                    buf.as_mut_ptr() as *mut _,
                    needed,
                    &mut needed,
                )
            };
            unsafe {
                CloseHandle(token);
            }
            if got == 0 {
                return Err(io::Error::last_os_error());
            }

            let sid_str = unsafe {
                let token_user = &*(buf.as_ptr() as *const TOKEN_USER);
                let mut raw_sid_w: *mut u16 = null_mut();
                if ConvertSidToStringSidW(token_user.User.Sid, &mut raw_sid_w) == 0
                    || raw_sid_w.is_null()
                {
                    return Err(io::Error::last_os_error());
                }
                let mut len = 0usize;
                while *raw_sid_w.add(len) != 0 {
                    len += 1;
                }
                let slice = std::slice::from_raw_parts(raw_sid_w, len);
                let rendered = String::from_utf16_lossy(slice);
                LocalFree(raw_sid_w as *mut _);
                rendered
            };

            // Protected DACL granting Generic All strictly to the current user SID (matching Unix 0600).
            let sddl = format!("D:P(A;;GA;;;{sid_str})");
            let sddl_wide: Vec<u16> = OsStr::new(&sddl)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let mut sd: PSECURITY_DESCRIPTOR = null_mut();
            // SAFETY: converting valid NUL-terminated SDDL string into a Win32 security descriptor.
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl_wide.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    null_mut(),
                )
            };
            if ok == 0 || sd.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(sd))
        }
    }

    pub(super) fn create_owner_only_pipe_instance(
        pipe_name: &str,
        first_instance: bool,
        owner_sd: &OwnerSecurityDescriptor,
    ) -> io::Result<NamedPipeServer> {
        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: owner_sd.0,
            bInheritHandle: 0,
        };
        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first_instance)
            .reject_remote_clients(true);
        // SAFETY: `sa` points to a valid `SECURITY_ATTRIBUTES` referencing `owner_sd.0` for the duration of `CreateNamedPipeW`.
        unsafe {
            opts.create_with_security_attributes_raw(
                pipe_name,
                &mut sa as *mut SECURITY_ATTRIBUTES as *mut c_void,
            )
        }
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
