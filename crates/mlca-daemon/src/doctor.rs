use mlca_authn_web::{
    enumerate_tailscale_bind_addrs, load_and_validate_certified_key,
    load_and_validate_certified_key_with_roots, TailscaleClient,
};
use mlca_protocol::{MlcaConfig, WorkspaceKind};
use mlca_pty::{verify_wsl_non_root_user, WslProbeRunner};
use rustls::RootCertStore;
use serde::Serialize;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use crate::admin_ipc::resolve_data_dir;
use crate::security::enforce_unprivileged_execution;

const CERT_RENEWAL_WARN_SECS: i64 = 14 * 24 * 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

impl CheckStatus {
    pub fn tag(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DoctorCheck {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DoctorReport {
    pub ready: bool,
    pub fail_count: usize,
    pub warn_count: usize,
    pub checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    fn from_checks(checks: Vec<DoctorCheck>) -> Self {
        let fail_count = checks
            .iter()
            .filter(|c| c.status == CheckStatus::Fail)
            .count();
        let warn_count = checks
            .iter()
            .filter(|c| c.status == CheckStatus::Warn)
            .count();
        Self {
            ready: fail_count == 0,
            fail_count,
            warn_count,
            checks,
        }
    }

    pub fn is_ok(&self) -> bool {
        self.ready
    }

    pub fn fail_count(&self) -> usize {
        self.fail_count
    }

    pub fn warn_count(&self) -> usize {
        self.warn_count
    }
}

/// Runs all Stage 1 / Stage 2 preflight deployment checks (`docs/02`, `docs/04`, `docs/06`):
/// 1. Host unprivileged execution gate (non-root / non-Administrator)
/// 2. `config.toml` schema & invariants validation
/// 3. Full WebPKI + OS root TLS certificate trust-chain, SAN & expiry validation
/// 4. Tailscale private interface (`100.64.0.0/10` / `fd7a:115c:a1e0::/48`) presence
/// 5. Local `tailscaled` LocalAPI reachability & global Exit Node hygiene warning
/// 6. Workspace checks: WSL2 non-root `id -u`/`id -un` precheck or Local `cwd` existence
/// 7. Pre-registered tool executable availability checks (for local workspaces)
pub async fn run_doctor(
    config: &MlcaConfig,
    custom_root_store: Option<Arc<RootCertStore>>,
    wsl_probe: &dyn WslProbeRunner,
    tailscale: &dyn TailscaleClient,
    bind_addrs_override: Option<Result<Vec<SocketAddr>, String>>,
) -> DoctorReport {
    run_doctor_with_config_path(
        config,
        None,
        custom_root_store,
        wsl_probe,
        tailscale,
        bind_addrs_override,
    )
    .await
}

/// Extended preflight diagnostics that additionally audit local file permissions on `config.toml`,
/// `tls_key_path`, and `devices.json` (`docs/02 §1.2`) and probe WSL2 workspace directories/binaries.
pub async fn run_doctor_with_config_path(
    config: &MlcaConfig,
    config_path: Option<&Path>,
    custom_root_store: Option<Arc<RootCertStore>>,
    wsl_probe: &dyn WslProbeRunner,
    tailscale: &dyn TailscaleClient,
    bind_addrs_override: Option<Result<Vec<SocketAddr>, String>>,
) -> DoctorReport {
    let mut checks = Vec::new();

    // 1. Host privilege check
    match enforce_unprivileged_execution() {
        Ok(()) => checks.push(DoctorCheck {
            name: "host.privilege".into(),
            status: CheckStatus::Pass,
            detail: "running as non-privileged user".into(),
        }),
        Err(err) => checks.push(DoctorCheck {
            name: "host.privilege".into(),
            status: CheckStatus::Fail,
            detail: err.to_string(),
        }),
    }

    // 2. Config validation
    match config.validate() {
        Ok(()) => checks.push(DoctorCheck {
            name: "config.validate".into(),
            status: CheckStatus::Pass,
            detail: format!(
                "{} workspace(s), {} tool(s), origin={}",
                config.workspaces.len(),
                config.tools.len(),
                config.network.expected_origin()
            ),
        }),
        Err(err) => checks.push(DoctorCheck {
            name: "config.validate".into(),
            status: CheckStatus::Fail,
            detail: err.to_string(),
        }),
    }

    // 3. Trusted TLS certificate chain validation
    let tls_res = match custom_root_store {
        Some(roots) => load_and_validate_certified_key_with_roots(
            &config.network.tls_cert_path,
            &config.network.tls_key_path,
            &config.network.tailnet_fqdn,
            roots,
        ),
        None => load_and_validate_certified_key(
            &config.network.tls_cert_path,
            &config.network.tls_key_path,
            &config.network.tailnet_fqdn,
        ),
    };
    match tls_res {
        Ok((_, info)) => {
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            let remaining = info.not_after_unix.saturating_sub(now_secs);
            if remaining < CERT_RENEWAL_WARN_SECS {
                checks.push(DoctorCheck {
                    name: "network.tls_cert".into(),
                    status: CheckStatus::Warn,
                    detail: format!(
                        "valid chain for '{}', but expires in {} day(s); consider renewing soon",
                        info.matched_fqdn,
                        (remaining / 86400).max(0)
                    ),
                });
            } else {
                checks.push(DoctorCheck {
                    name: "network.tls_cert".into(),
                    status: CheckStatus::Pass,
                    detail: format!(
                        "trusted full chain verified for '{}' ({} day(s) remaining)",
                        info.matched_fqdn,
                        remaining / 86400
                    ),
                });
            }
        }
        Err(err) => checks.push(DoctorCheck {
            name: "network.tls_cert".into(),
            status: CheckStatus::Fail,
            detail: err.to_string(),
        }),
    }

    // 4. Tailscale private interface check
    let addrs_res = match bind_addrs_override {
        Some(ov) => ov,
        None => enumerate_tailscale_bind_addrs(config.network.listen_port)
            .map_err(|e| e.to_string()),
    };
    match addrs_res {
        Ok(addrs) if !addrs.is_empty() => {
            let list: Vec<String> = addrs.iter().map(ToString::to_string).collect();
            checks.push(DoctorCheck {
                name: "network.tailscale_ifaces".into(),
                status: CheckStatus::Pass,
                detail: format!("Tailnet bind address(es): {}", list.join(", ")),
            });
        }
        Ok(_) => checks.push(DoctorCheck {
            name: "network.tailscale_ifaces".into(),
            status: CheckStatus::Fail,
            detail: "no Tailscale private interface IP found".into(),
        }),
        Err(err) => checks.push(DoctorCheck {
            name: "network.tailscale_ifaces".into(),
            status: CheckStatus::Fail,
            detail: err,
        }),
    }

    // 5. Tailscale LocalAPI + Exit Node hygiene
    match tailscale.status().await {
        Ok(st) => {
            let user_desc = if !st.self_login_name.is_empty() {
                st.self_login_name.clone()
            } else if !st.self_user_id.is_empty() {
                st.self_user_id.clone()
            } else {
                "unknown".into()
            };
            checks.push(DoctorCheck {
                name: "tailscale.localapi".into(),
                status: CheckStatus::Pass,
                detail: format!("LocalAPI reachable (host user: {user_desc})"),
            });
            if config.hygiene.warn_on_tailscale_exit_node && st.exit_node_active {
                checks.push(DoctorCheck {
                    name: "hygiene.exit_node".into(),
                    status: CheckStatus::Warn,
                    detail: format!(
                        "global Tailscale Exit Node is active ({}); AI CLI outbound IP may change",
                        st.exit_node_id.as_deref().unwrap_or("active")
                    ),
                });
            } else {
                checks.push(DoctorCheck {
                    name: "hygiene.exit_node".into(),
                    status: CheckStatus::Pass,
                    detail: "no global Tailscale Exit Node active".into(),
                });
            }
        }
        Err(err) => checks.push(DoctorCheck {
            name: "tailscale.localapi".into(),
            status: CheckStatus::Fail,
            detail: err.to_string(),
        }),
    }

    // 6. Workspace checks (WSL2 non-root precheck or Local cwd existence)
    for ws in &config.workspaces {
        let check_name = format!("workspace.{}", ws.id);
        match ws.kind {
            WorkspaceKind::Wsl2 => {
                let distro = ws.distro.as_deref().unwrap_or("");
                let user = ws.wsl_user.as_deref().unwrap_or("");
                match verify_wsl_non_root_user(wsl_probe, &ws.id, distro, user) {
                    Ok(verified) => {
                        let mut detail = format!(
                            "wsl2:{} verified non-root user '{}' (uid={})",
                            verified.distro, verified.username, verified.uid
                        );
                        let mut status = CheckStatus::Pass;
                        if wsl_probe.supports_path_checks() {
                            match wsl_probe.run_wsl_exec(
                                distro,
                                user,
                                &["/usr/bin/test", "-d", &ws.cwd],
                            ) {
                                Ok(out) if out.exit_code == 0 => {
                                    detail.push_str(&format!(", cwd '{}' exists", ws.cwd));
                                }
                                Ok(_) => {
                                    status = CheckStatus::Fail;
                                    detail.push_str(&format!(
                                        ", but cwd '{}' does not exist inside WSL2",
                                        ws.cwd
                                    ));
                                }
                                Err(err) => {
                                    status = CheckStatus::Warn;
                                    detail.push_str(&format!(", cwd probe skipped ({err})"));
                                }
                            }
                        }
                        checks.push(DoctorCheck {
                            name: check_name,
                            status,
                            detail,
                        });
                    }
                    Err(err) => checks.push(DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Fail,
                        detail: err.to_string(),
                    }),
                }
            }
            WorkspaceKind::Local => {
                let cwd_path = Path::new(&ws.cwd);
                if cwd_path.is_dir() {
                    checks.push(DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Pass,
                        detail: format!("local directory exists: {}", ws.cwd),
                    });
                } else {
                    checks.push(DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Fail,
                        detail: format!("local workspace directory does not exist: {}", ws.cwd),
                    });
                }
            }
        }
    }

    // 7. Pre-registered tool executable checks across ALL bound local & WSL2 workspaces
    for tool in &config.tools {
        let check_name = format!("tool.{}", tool.id);
        let targets_local = tool.allowed_workspaces.iter().any(|ws_id| {
            config
                .workspace(ws_id)
                .map(|w| w.kind == WorkspaceKind::Local)
                .unwrap_or(false)
        });

        let mut wsl_targets: Vec<(String, String)> = Vec::new();
        for ws_id in &tool.allowed_workspaces {
            if let Some(ws) = config
                .workspace(ws_id)
                .filter(|w| w.kind == WorkspaceKind::Wsl2)
            {
                if let (Some(distro), Some(user)) = (ws.distro.as_deref(), ws.wsl_user.as_deref()) {
                    let pair = (distro.to_owned(), user.to_owned());
                    if !wsl_targets.contains(&pair) {
                        wsl_targets.push(pair);
                    }
                }
            }
        }

        let mut agg_status = CheckStatus::Pass;
        let mut details: Vec<String> = Vec::new();

        if targets_local {
            match check_local_executable(&tool.program) {
                Ok(resolved) => {
                    details.push(format!("executable ready ({:?}): {resolved}", tool.family));
                }
                Err(reason) => {
                    agg_status = CheckStatus::Fail;
                    details.push(format!("local tool '{}' unusable: {reason}", tool.program));
                }
            }
        }

        for (distro, user) in &wsl_targets {
            if wsl_probe.supports_path_checks() {
                let probe_res = if tool.program.contains('/') {
                    wsl_probe.run_wsl_exec(distro, user, &["/usr/bin/test", "-x", &tool.program])
                } else {
                    // Bare `$PATH` executable name (`wsl.exe --exec` searches Linux `$PATH`):
                    // pass `tool.program` strictly as positional `$1` with zero shell interpolation.
                    wsl_probe.run_wsl_exec(
                        distro,
                        user,
                        &[
                            "/bin/sh",
                            "-lc",
                            "command -v -- \"$1\" >/dev/null 2>&1",
                            "mlca-probe",
                            &tool.program,
                        ],
                    )
                };
                match probe_res {
                    Ok(out) if out.exit_code == 0 => {
                        details.push(format!(
                            "WSL2 executable ready ({:?}) in {distro}: {}",
                            tool.family, tool.program
                        ));
                    }
                    Ok(_) => {
                        agg_status = CheckStatus::Fail;
                        details.push(format!(
                            "WSL2 tool '{}' not found or not executable in distro '{distro}'",
                            tool.program
                        ));
                    }
                    Err(err) => {
                        if agg_status != CheckStatus::Fail {
                            agg_status = CheckStatus::Warn;
                        }
                        details.push(format!(
                            "WSL2 tool '{}' probe skipped in '{distro}' ({err})",
                            tool.program
                        ));
                    }
                }
            } else {
                details.push(format!(
                    "WSL2-scoped tool ({:?} in {distro}); binary '{}' validated inside WSL at launch",
                    tool.family, tool.program
                ));
            }
        }

        if details.is_empty() {
            details.push(format!(
                "pre-registered tool ({:?}): {}",
                tool.family, tool.program
            ));
        }

        checks.push(DoctorCheck {
            name: check_name,
            status: agg_status,
            detail: details.join("; "),
        });
    }

    // 8. Secret & config file permission hygiene (`docs/02 §1.2`) when auditing a host config file
    if let Some(cfg_p) = config_path {
        audit_unix_file_permissions(config, cfg_p, &mut checks);
    }

    // 9. Stage 3 Gate-1 transcript adapter, Gate-2A DSH Web upstream, Gate-2B single-window backend, & Gate-3 kernel sandbox / plugins
    if config.extensions.readonly_transcript_adapter {
        checks.push(DoctorCheck {
            name: "extension.readonly_transcript".into(),
            status: CheckStatus::Pass,
            detail: format!(
                "read-only 0x20 transcript slicing enabled (max_read_bytes={}, supports local & non-root wsl2 workspaces; zero PTY writeback)",
                config.transcript_adapter.max_read_bytes
            ),
        });
    }

    if config.extensions.dsh_official_web_forward {
        if let Some(ref up) = config.dsh_web.upstream_addr {
            let origin = config
                .dsh_web
                .expected_origin(&config.network.tailnet_fqdn)
                .unwrap_or_default();
            checks.push(DoctorCheck {
                name: "extension.dsh_web_origin".into(),
                status: CheckStatus::Pass,
                detail: format!("isolated Web Origin '{origin}' -> loopback '{up}'"),
            });
        }
    }

    if config.extensions.single_window_preview {
        let (ok, detail) = mlca_stream_single_window::describe_native_window_backend();
        checks.push(DoctorCheck {
            name: "extension.single_window_backend".into(),
            status: if ok {
                CheckStatus::Pass
            } else {
                CheckStatus::Warn
            },
            detail,
        });
    }

    let (gate3_ok, gate3_detail) = mlca_plugin_sandbox::describe_gate3_kernel_sandbox();
    if config.extensions.external_third_party_plugins {
        checks.push(DoctorCheck {
            name: "sandbox.gate3_kernel".into(),
            status: if gate3_ok {
                CheckStatus::Pass
            } else {
                CheckStatus::Fail
            },
            detail: gate3_detail,
        });
        for (plug_id, outcome) in mlca_plugin_sandbox::audit_plugins_for_doctor(config) {
            match outcome {
                Ok(detail) => checks.push(DoctorCheck {
                    name: format!("plugin.{plug_id}"),
                    status: CheckStatus::Pass,
                    detail,
                }),
                Err(err) => checks.push(DoctorCheck {
                    name: format!("plugin.{plug_id}"),
                    status: CheckStatus::Fail,
                    detail: err,
                }),
            }
        }
    } else if gate3_ok {
        checks.push(DoctorCheck {
            name: "sandbox.gate3_kernel".into(),
            status: CheckStatus::Pass,
            detail: gate3_detail,
        });
    }

    if config.extensions.native_app_client {
        checks.push(DoctorCheck {
            name: "extension.native_app_client".into(),
            status: CheckStatus::Pass,
            detail: format!(
                "hermetic /v1/native/* keystore authn enabled (idle_ttl={}s, abs_ttl={}s, challenge_ttl={}s; Origin/Cookie rejected)",
                config.effective_native_idle_ttl_secs(),
                config.effective_native_abs_ttl_secs(),
                config.native_client.challenge_ttl_secs
            ),
        });
    }

    DoctorReport::from_checks(checks)
}

#[cfg(unix)]
fn audit_unix_file_permissions(
    config: &MlcaConfig,
    cfg_p: &Path,
    checks: &mut Vec<DoctorCheck>,
) {
    use std::os::unix::fs::PermissionsExt;

    if let Ok(meta) = std::fs::metadata(&config.network.tls_key_path) {
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            checks.push(DoctorCheck {
                name: "security.tls_key_perms".into(),
                status: CheckStatus::Warn,
                detail: format!(
                    "TLS private key '{}' has permissive mode {:04o}; recommend chmod 0600",
                    config.network.tls_key_path.display(),
                    mode
                ),
            });
        } else {
            checks.push(DoctorCheck {
                name: "security.tls_key_perms".into(),
                status: CheckStatus::Pass,
                detail: format!("TLS private key permissions restricted ({mode:04o})"),
            });
        }
    }

    if let Ok(meta) = std::fs::metadata(cfg_p) {
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o022) != 0 {
            checks.push(DoctorCheck {
                name: "security.config_perms".into(),
                status: CheckStatus::Warn,
                detail: format!(
                    "config file '{}' is group/world-writable (mode {:04o}); recommend chmod 0600 or 0644 owned by admin",
                    cfg_p.display(),
                    mode
                ),
            });
        } else {
            checks.push(DoctorCheck {
                name: "security.config_perms".into(),
                status: CheckStatus::Pass,
                detail: format!("config file permissions safe ({mode:04o})"),
            });
        }
    }

    let data_dir = resolve_data_dir(config, Some(cfg_p));
    let devices_path = data_dir.join("devices.json");
    if let Ok(meta) = std::fs::metadata(&devices_path) {
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            checks.push(DoctorCheck {
                name: "security.devices_perms".into(),
                status: CheckStatus::Warn,
                detail: format!(
                    "devices registry '{}' has permissive mode {:04o}; recommend chmod 0600",
                    devices_path.display(),
                    mode
                ),
            });
        }
    }
}

#[cfg(not(unix))]
fn audit_unix_file_permissions(
    _config: &MlcaConfig,
    _cfg_p: &Path,
    _checks: &mut Vec<DoctorCheck>,
) {
}

fn check_local_executable(program: &str) -> Result<String, String> {
    let p = Path::new(program);
    if p.is_absolute() || program.contains(std::path::MAIN_SEPARATOR) || program.contains('/') {
        verify_exec_file(p)?;
        return Ok(p.display().to_string());
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join(program);
            if verify_exec_file(&candidate).is_ok() {
                return Ok(candidate.display().to_string());
            }
            #[cfg(windows)]
            {
                for ext in [".exe", ".cmd", ".bat"] {
                    let with_ext = dir.join(format!("{program}{ext}"));
                    if verify_exec_file(&with_ext).is_ok() {
                        return Ok(with_ext.display().to_string());
                    }
                }
            }
        }
    }
    Err("not found in filesystem or PATH".into())
}

fn verify_exec_file(path: &Path) -> Result<(), String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("cannot stat: {e}"))?;
    if !meta.is_file() {
        return Err("path is not a regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o111) == 0 {
            return Err("file does not have execute permission bit".into());
        }
    }
    Ok(())
}
