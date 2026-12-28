#![deny(warnings)]

use clap::{Parser, Subcommand, ValueEnum};
use mlca_authn_web::{LocalTailscaledClient, StaticAssetStore};
use mlca_authz::{Catalog, DeviceAuthKind, UnifiedAuthRegistry};
use mlca_daemon::admin_ipc::{resolve_data_dir, send_admin_request, AdminRequest, AdminResponse};
use mlca_daemon::config_init::{
    render_starter_config, write_starter_config, StarterConfigOptions, StarterMode,
};
use mlca_daemon::doctor::run_doctor_with_config_path;
use mlca_daemon::load_embedded_assets;
use mlca_daemon::security::{enforce_unprivileged_execution, harden_process_memory};
use mlca_daemon::server::DaemonRuntime;
use mlca_protocol::{MlcaConfig, SessionSummary, WorkspacePerm};
use mlca_pty::{default_platform_driver, SystemWslProbeRunner};
use qrcode::render::unicode;
use qrcode::QrCode;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "mlca",
    version,
    about = "MLCA — Private-Tailnet Coding-Agent Bridge Daemon & CLI"
)]
struct Cli {
    /// Path to host config.toml (defaults to ~/.config/mlca/config.toml)
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Start the unprivileged Tailnet HTTPS mlca-daemon
    Start {
        /// Optional external web/pwa-client/dist directory (defaults to embedded assets)
        #[arg(long)]
        web_dist: Option<PathBuf>,
    },
    /// Open a 60-second single-use pairing window and render a terminal QR code
    Pair {
        /// Human-readable device label (e.g. "iPhone 16 Pro")
        #[arg(long)]
        label: String,
        /// Comma-separated list of pre-registered workspace IDs
        #[arg(long)]
        workspaces: String,
        /// Comma-separated roles: view | view,write | view,write,manage
        #[arg(long)]
        perms: String,
        /// Atomically replace and revoke an existing device ID upon pairing completion
        #[arg(long)]
        replace: Option<String>,
        /// Open a Stage 3 native client keystore pairing window instead of browser WebAuthn (requires extensions.native_app_client = true)
        #[arg(long)]
        native: bool,
    },
    /// Manage paired devices (list / update / revoke)
    Devices {
        #[command(subcommand)]
        action: DevicesAction,
    },
    /// Manage host-managed PTY sessions via local Admin IPC (`docs/01 §2.1`)
    Sessions {
        #[command(subcommand)]
        action: SessionsAction,
    },
    /// Run host preflight diagnostics (unprivileged check, TLS chain, Tailscale, WSL2 non-root, tools)
    Doctor {
        /// Output structured JSON report for automation/CI
        #[arg(long)]
        json: bool,
    },
    /// Generate or validate host config.toml
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Host-local physical consent management for Stage 3 single-window preview (`docs/04 §4.3`)
    Window {
        #[command(subcommand)]
        action: WindowAction,
    },
}

#[derive(ValueEnum, Debug, Clone, Copy)]
enum InitModeArg {
    Local,
    Wsl2,
}

#[derive(Subcommand, Debug)]
enum ConfigAction {
    /// Generate a spec-compliant starter config.toml (refuses to overwrite unless --force)
    Init {
        /// Tailnet MagicDNS FQDN matching your trusted TLS cert SAN
        #[arg(long, default_value = "workstation.tailnet-example.ts.net")]
        fqdn: String,
        /// HTTPS listen port on Tailscale private interfaces
        #[arg(long, default_value_t = 8443)]
        port: u16,
        /// Host workspace mode (defaults to wsl2 on Windows, local on Unix)
        #[arg(long)]
        mode: Option<InitModeArg>,
        /// WSL2 distribution name (used when --mode wsl2)
        #[arg(long, default_value = "Ubuntu-24.04")]
        distro: String,
        /// Non-root Linux username inside WSL2 (used when --mode wsl2; never "root")
        #[arg(long)]
        wsl_user: Option<String>,
        /// Workspace working directory path
        #[arg(long)]
        cwd: Option<String>,
        /// Pre-registered starter CLI binary path
        #[arg(long)]
        program: Option<String>,
        /// Overwrite existing config.toml if present
        #[arg(long)]
        force: bool,
    },
    /// Parse and validate config.toml against all security & schema invariants
    Validate,
}

#[derive(Subcommand, Debug)]
enum SessionsAction {
    /// List all currently managed PTY sessions on this host
    List {
        /// Output JSON array
        #[arg(long)]
        json: bool,
    },
    /// Launch a new pre-registered managed PTY session on this host
    Create {
        /// Pre-registered workspace ID from config.toml
        #[arg(long)]
        workspace: String,
        /// Pre-registered tool ID from config.toml
        #[arg(long)]
        tool: String,
        /// Initial terminal columns
        #[arg(long, default_value_t = 100)]
        cols: u16,
        /// Initial terminal rows
        #[arg(long, default_value_t = 30)]
        rows: u16,
    },
    /// Close and terminate a managed PTY session (zeroizing memory buffers)
    Close { session_id: u32 },
}

#[derive(Subcommand, Debug)]
enum DevicesAction {
    /// List all paired devices and their active connection counts
    List {
        /// Output JSON array
        #[arg(long)]
        json: bool,
    },
    /// Online immediate permission/workspace update for an existing device
    Update {
        device_id: String,
        #[arg(long)]
        workspaces: String,
        #[arg(long)]
        perms: String,
    },
    /// Immediately revoke a device and disconnect all its active WebSocket connections
    Revoke { device_id: String },
}

#[derive(Subcommand, Debug)]
enum WindowAction {
    /// Enumerate eligible non-fullscreen desktop windows on this host
    List {
        /// Output JSON array
        #[arg(long)]
        json: bool,
    },
    /// List active host-local single-window preview grants
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Grant single-window preview locally on this host (read-only by default; separate flags for clipboard/click)
    Grant {
        #[arg(long)]
        workspace: String,
        /// Interactively pick an eligible host window & confirm staged consent on this machine
        #[arg(long)]
        interactive: bool,
        /// Target single-window ID from `mlca window list` (required when not using --interactive)
        #[arg(long)]
        window_id: Option<String>,
        /// Optional window title override (auto-queried from OS backend when omitted)
        #[arg(long)]
        title: Option<String>,
        /// Optional client width override (auto-queried from OS backend when omitted)
        #[arg(long)]
        width: Option<u32>,
        /// Optional client height override (auto-queried from OS backend when omitted)
        #[arg(long)]
        height: Option<u32>,
        /// Independent Step-2 local switch: allow bounded clipboard text delivery (never sends Ctrl+V)
        #[arg(long)]
        allow_clipboard: bool,
        /// Independent Step-3 high-risk local switch: allow window-relative [0.0, 1.0] verified click
        #[arg(long)]
        allow_click: bool,
    },
    /// Immediately revoke the single-window grant for a workspace
    Revoke {
        #[arg(long)]
        workspace: String,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    match cli.command {
        Commands::Start { web_dist } => {
            // MANDATORY FIRST GATE: Refuse root / elevated Windows Administrator with Exit Code 77 (`docs/02 §1.1`).
            if let Err(err) = enforce_unprivileged_execution() {
                eprintln!("ERROR: {err}");
                std::process::exit(err.exit_code());
            }
            // Zero-trace OS hardening: RLIMIT_CORE=0 & PR_SET_DUMPABLE=0 (`docs/02 §5`).
            harden_process_memory();

            tracing_subscriber::fmt()
                .with_env_filter(
                    EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
                )
                .init();

            let cfg_path = resolve_config_path(cli.config.as_deref());
            let config = match MlcaConfig::from_file(&cfg_path) {
                Ok(c) => c,
                Err(err) => {
                    eprintln!("ERROR: failed to load config '{}': {err}", cfg_path.display());
                    std::process::exit(2);
                }
            };
            let data_dir = resolve_data_dir(&config, Some(&cfg_path));
            let assets = load_assets(web_dist.as_deref());

            let runtime = match DaemonRuntime::build(
                config,
                data_dir,
                default_platform_driver(),
                Arc::new(SystemWslProbeRunner),
                Arc::new(LocalTailscaledClient::default()),
                assets,
            ) {
                Ok(rt) => rt,
                Err(err) => {
                    eprintln!("ERROR: daemon startup rejected: {err}");
                    std::process::exit(1);
                }
            };

            if let Err(err) = runtime.run_production().await {
                eprintln!("ERROR: daemon runtime failed: {err}");
                std::process::exit(1);
            }
        }
        Commands::Pair {
            label,
            workspaces,
            perms,
            replace,
            native,
        } => {
            let cfg_path = resolve_config_path(cli.config.as_deref());
            let config = load_config_or_exit(&cfg_path);
            let data_dir = resolve_data_dir(&config, Some(&cfg_path));
            let ws_list = parse_csv_ids(&workspaces);
            let perm_list = match WorkspacePerm::parse_csv(&perms) {
                Ok(p) => p,
                Err(err) => {
                    eprintln!("ERROR: {err}");
                    std::process::exit(2);
                }
            };

            let req = AdminRequest::Pair {
                label,
                workspaces: ws_list,
                perms: perm_list,
                replace_device_id: replace,
                auth_kind: if native {
                    DeviceAuthKind::NativeKey
                } else {
                    DeviceAuthKind::WebAuthn
                },
            };
            match send_admin_request(&data_dir, &req).await {
                Ok(AdminResponse::Paired { info, pair_url }) => {
                    if info.auth_kind == DeviceAuthKind::NativeKey {
                        println!(
                            "=== MLCA One-Time Native Client Pairing (Valid 60s, Single-Use) ==="
                        );
                        println!("Label      : {}", info.label);
                        println!("Workspaces : {}", info.allowed_workspaces.join(", "));
                        println!(
                            "Perms      : {}",
                            info.perms
                                .iter()
                                .map(|p| p.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        );
                        println!(
                            "Host       : {}:{}",
                            config.network.tailnet_fqdn, config.network.listen_port
                        );
                        println!("Code       : {}", info.pairing_code);
                        println!(
                            "Command    : mlca-native pair --host {}:{} --code {}",
                            config.network.tailnet_fqdn,
                            config.network.listen_port,
                            info.pairing_code
                        );
                        println!();
                        println!("Note: Native pairing codes are rejected on browser WebAuthn routes.");
                        println!("Note: Code expires in 60 seconds or after 3 incorrect attempts.");
                    } else {
                        println!("=== MLCA One-Time Device Pairing (Valid 60s, Single-Use) ===");
                        println!("Label      : {}", info.label);
                        println!("Workspaces : {}", info.allowed_workspaces.join(", "));
                        println!(
                            "Perms      : {}",
                            info.perms
                                .iter()
                                .map(|p| p.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        );
                        println!("Code       : {}", info.pairing_code);
                        println!("URL        : {pair_url}");
                        println!();
                        if let Ok(qr) = QrCode::new(pair_url.as_bytes()) {
                            let rendered = qr
                                .render::<unicode::Dense1x2>()
                                .dark_color(unicode::Dense1x2::Light)
                                .light_color(unicode::Dense1x2::Dark)
                                .build();
                            println!("{rendered}");
                        }
                        println!("Note: Code expires in 60 seconds or after 3 incorrect attempts.");
                    }
                }
                Ok(AdminResponse::Error { message }) => {
                    eprintln!("ERROR: {message}");
                    std::process::exit(1);
                }
                Ok(_) => {
                    eprintln!("ERROR: unexpected daemon response");
                    std::process::exit(1);
                }
                Err(err) => {
                    eprintln!("ERROR: {err}");
                    std::process::exit(1);
                }
            }
        }
        Commands::Devices { action } => {
            let cfg_path = resolve_config_path(cli.config.as_deref());
            let config = load_config_or_exit(&cfg_path);
            let data_dir = resolve_data_dir(&config, Some(&cfg_path));

            match action {
                DevicesAction::List { json } => {
                    let devices = match send_admin_request(&data_dir, &AdminRequest::DevicesList).await {
                        Ok(AdminResponse::Devices { devices }) => devices,
                        Ok(AdminResponse::Error { message }) => {
                            eprintln!("ERROR: {message}");
                            std::process::exit(1);
                        }
                        Err(_) => {
                            // Offline fallback reading local devices.json cleanly.
                            match UnifiedAuthRegistry::load_or_create(
                                Catalog::from_config(&config),
                                data_dir.join("devices.json"),
                                config.security.session_idle_ttl_secs,
                                config.security.session_abs_ttl_secs,
                            ) {
                                Ok(reg) => reg.list_devices(),
                                Err(err) => {
                                    eprintln!("ERROR: {err}");
                                    std::process::exit(1);
                                }
                            }
                        }
                        _ => Vec::new(),
                    };
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&devices).unwrap_or_else(|_| "[]".into())
                        );
                    } else {
                        print_devices(&devices);
                    }
                }
                DevicesAction::Update {
                    device_id,
                    workspaces,
                    perms,
                } => {
                    let ws_list = parse_csv_ids(&workspaces);
                    let perm_list = match WorkspacePerm::parse_csv(&perms) {
                        Ok(p) => p,
                        Err(err) => {
                            eprintln!("ERROR: {err}");
                            std::process::exit(2);
                        }
                    };
                    let req = AdminRequest::DevicesUpdate {
                        device_id: device_id.clone(),
                        workspaces: ws_list.clone(),
                        perms: perm_list.clone(),
                    };
                    match send_admin_request(&data_dir, &req).await {
                        Ok(AdminResponse::Updated { device }) => {
                            println!(
                                "Updated device {} ({}) online: workspaces=[{}], perms=[{}], active_conns={}",
                                device.device_id,
                                device.label,
                                device.allowed_workspaces.join(","),
                                device.perms.iter().map(|p| p.as_str()).collect::<Vec<_>>().join(","),
                                device.active_connections
                            );
                        }
                        Ok(AdminResponse::Error { message }) => {
                            eprintln!("ERROR: {message}");
                            std::process::exit(1);
                        }
                        Err(_) => {
                            // Daemon not running: update persisted devices.json directly.
                            match UnifiedAuthRegistry::load_or_create(
                                Catalog::from_config(&config),
                                data_dir.join("devices.json"),
                                config.security.session_idle_ttl_secs,
                                config.security.session_abs_ttl_secs,
                            )
                            .and_then(|reg| reg.update_device(&device_id, ws_list, perm_list))
                            {
                                Ok(device) => println!(
                                    "Updated device {} ({}) (daemon offline)",
                                    device.device_id, device.label
                                ),
                                Err(err) => {
                                    eprintln!("ERROR: {err}");
                                    std::process::exit(1);
                                }
                            }
                        }
                        _ => {}
                    }
                }
                DevicesAction::Revoke { device_id } => {
                    let req = AdminRequest::DevicesRevoke {
                        device_id: device_id.clone(),
                    };
                    match send_admin_request(&data_dir, &req).await {
                        Ok(AdminResponse::Revoked {
                            device_id,
                            kicked_connections,
                        }) => {
                            println!(
                                "Revoked device {device_id} immediately (disconnected {kicked_connections} active WebSocket connection(s))."
                            );
                        }
                        Ok(AdminResponse::Error { message }) => {
                            eprintln!("ERROR: {message}");
                            std::process::exit(1);
                        }
                        Err(_) => {
                            match UnifiedAuthRegistry::load_or_create(
                                Catalog::from_config(&config),
                                data_dir.join("devices.json"),
                                config.security.session_idle_ttl_secs,
                                config.security.session_abs_ttl_secs,
                            )
                            .and_then(|reg| reg.revoke_device(&device_id))
                            {
                                Ok(_) => println!("Revoked device {device_id} (daemon offline)."),
                                Err(err) => {
                                    eprintln!("ERROR: {err}");
                                    std::process::exit(1);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        Commands::Sessions { action } => {
            let cfg_path = resolve_config_path(cli.config.as_deref());
            let config = load_config_or_exit(&cfg_path);
            let data_dir = resolve_data_dir(&config, Some(&cfg_path));

            match action {
                SessionsAction::List { json } => {
                    match send_admin_request(&data_dir, &AdminRequest::SessionsList).await {
                        Ok(AdminResponse::Sessions { sessions }) => {
                            if json {
                                println!(
                                    "{}",
                                    serde_json::to_string_pretty(&sessions)
                                        .unwrap_or_else(|_| "[]".into())
                                );
                            } else {
                                print_sessions(&sessions);
                            }
                        }
                        Ok(AdminResponse::Error { message }) => {
                            eprintln!("ERROR: {message}");
                            std::process::exit(1);
                        }
                        Ok(_) => {
                            eprintln!("ERROR: unexpected daemon response");
                            std::process::exit(1);
                        }
                        Err(err) => {
                            eprintln!("ERROR: {err}");
                            std::process::exit(1);
                        }
                    }
                }
                SessionsAction::Create {
                    workspace,
                    tool,
                    cols,
                    rows,
                } => {
                    let req = AdminRequest::SessionCreate {
                        workspace_id: workspace,
                        tool_id: tool,
                        cols,
                        rows,
                    };
                    match send_admin_request(&data_dir, &req).await {
                        Ok(AdminResponse::SessionCreated { session }) => {
                            println!(
                                "Started managed session #{} ({} in workspace '{}', {}x{}).",
                                session.session_id,
                                session.title,
                                session.workspace_id,
                                session.cols,
                                session.rows
                            );
                        }
                        Ok(AdminResponse::Error { message }) => {
                            eprintln!("ERROR: {message}");
                            std::process::exit(1);
                        }
                        Ok(_) => {
                            eprintln!("ERROR: unexpected daemon response");
                            std::process::exit(1);
                        }
                        Err(err) => {
                            eprintln!("ERROR: {err}");
                            std::process::exit(1);
                        }
                    }
                }
                SessionsAction::Close { session_id } => {
                    let req = AdminRequest::SessionClose { session_id };
                    match send_admin_request(&data_dir, &req).await {
                        Ok(AdminResponse::SessionClosed { session_id }) => {
                            println!("Closed managed session #{session_id} and zeroized buffers.");
                        }
                        Ok(AdminResponse::Error { message }) => {
                            eprintln!("ERROR: {message}");
                            std::process::exit(1);
                        }
                        Ok(_) => {
                            eprintln!("ERROR: unexpected daemon response");
                            std::process::exit(1);
                        }
                        Err(err) => {
                            eprintln!("ERROR: {err}");
                            std::process::exit(1);
                        }
                    }
                }
            }
        }
        Commands::Doctor { json } => {
            let cfg_path = resolve_config_path(cli.config.as_deref());
            let config = load_config_or_exit(&cfg_path);
            let wsl_probe = SystemWslProbeRunner;
            let tailscale = LocalTailscaledClient::default();
            let report =
                run_doctor_with_config_path(&config, Some(&cfg_path), None, &wsl_probe, &tailscale, None)
                    .await;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into())
                );
            } else {
                println!("=== MLCA Host Preflight Diagnostics ===");
                for chk in &report.checks {
                    println!("[{}] {:<28} {}", chk.status.tag(), chk.name, chk.detail);
                }
                println!();
                if report.is_ok() {
                    println!(
                        "Result: READY ({} check(s), {} warning(s)).",
                        report.checks.len(),
                        report.warn_count()
                    );
                } else {
                    eprintln!(
                        "Result: FAILED ({} failure(s), {} warning(s)). Fix failed checks before running `mlca start`.",
                        report.fail_count(),
                        report.warn_count()
                    );
                }
            }
            if !report.is_ok() {
                std::process::exit(1);
            }
        }
        Commands::Config { action } => {
            let cfg_path = resolve_config_path(cli.config.as_deref());
            match action {
                ConfigAction::Init {
                    fqdn,
                    port,
                    mode,
                    distro,
                    wsl_user,
                    cwd,
                    program,
                    force,
                } => {
                    let resolved_mode = match mode {
                        Some(InitModeArg::Local) => StarterMode::Local,
                        Some(InitModeArg::Wsl2) => StarterMode::Wsl2,
                        None => {
                            if cfg!(windows) {
                                StarterMode::Wsl2
                            } else {
                                StarterMode::Local
                            }
                        }
                    };
                    let default_user = std::env::var("USER")
                        .or_else(|_| std::env::var("USERNAME"))
                        .ok()
                        .filter(|u| !u.eq_ignore_ascii_case("root") && !u.is_empty())
                        .unwrap_or_else(|| "dev".to_owned());
                    let wsl_user = wsl_user.unwrap_or_else(|| default_user.clone());
                    let default_cwd = match resolved_mode {
                        StarterMode::Wsl2 => format!("/home/{wsl_user}/workspace"),
                        StarterMode::Local => std::env::current_dir()
                            .ok()
                            .map(|p| p.to_string_lossy().into_owned())
                            .unwrap_or_else(|| format!("/home/{default_user}/workspace")),
                    };
                    let cert_dir = cfg_path
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .map(|p| p.join("certs").to_string_lossy().into_owned())
                        .unwrap_or_else(|| "certs".to_owned());
                    let default_program = match resolved_mode {
                        StarterMode::Wsl2 => format!("/home/{wsl_user}/.local/bin/codex"),
                        StarterMode::Local => {
                            if cfg!(windows) {
                                "codex.exe".to_owned()
                            } else {
                                format!("/home/{default_user}/.local/bin/codex")
                            }
                        }
                    };

                    let content = match render_starter_config(&StarterConfigOptions {
                        mode: resolved_mode,
                        fqdn,
                        listen_port: port,
                        distro,
                        wsl_user,
                        cwd: cwd.unwrap_or(default_cwd),
                        cert_dir,
                        tool_program: program.unwrap_or(default_program),
                    }) {
                        Ok(c) => c,
                        Err(err) => {
                            eprintln!("ERROR: invalid starter config options: {err}");
                            std::process::exit(2);
                        }
                    };
                    if let Err(err) = write_starter_config(&cfg_path, &content, force) {
                        eprintln!("ERROR: {err}");
                        std::process::exit(1);
                    }
                    println!("Wrote starter MLCA config to '{}'.", cfg_path.display());
                    println!("Next steps:");
                    println!("  1. Update tailnet_fqdn, workspaces, and tool paths in '{}'", cfg_path.display());
                    println!("  2. Issue a trusted Tailscale TLS cert with `tailscale cert`");
                    println!("  3. Run `mlca doctor --config '{}'` before `mlca start`", cfg_path.display());
                }
                ConfigAction::Validate => {
                    let config = load_config_or_exit(&cfg_path);
                    println!(
                        "Config '{}' is VALID ({} workspace(s), {} tool(s), origin={}).",
                        cfg_path.display(),
                        config.workspaces.len(),
                        config.tools.len(),
                        config.network.expected_origin()
                    );
                }
            }
        }
        Commands::Window { action } => {
            let cfg_path = resolve_config_path(cli.config.as_deref());
            let config = load_config_or_exit(&cfg_path);
            let data_dir = resolve_data_dir(&config, Some(&cfg_path));
            match action {
                WindowAction::List { json } => {
                    let windows = match send_admin_request(&data_dir, &AdminRequest::WindowList).await
                    {
                        Ok(AdminResponse::DesktopWindows { windows }) => windows,
                        Ok(AdminResponse::Error { message }) => {
                            eprintln!("ERROR: {message}");
                            std::process::exit(1);
                        }
                        Err(_) => {
                            // Allow previewing local windows even before `mlca start` is running.
                            match mlca_stream_single_window::default_native_window_backend()
                                .enumerate_windows()
                            {
                                Ok(w) => w,
                                Err(err) => {
                                    eprintln!("ERROR: {err}");
                                    std::process::exit(1);
                                }
                            }
                        }
                        _ => Vec::new(),
                    };
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&windows).unwrap_or_else(|_| "[]".into())
                        );
                    } else {
                        print_desktop_windows(&windows);
                    }
                }
                WindowAction::Status { json } => {
                    match send_admin_request(&data_dir, &AdminRequest::WindowGrantsList).await {
                        Ok(AdminResponse::WindowGrants { grants }) => {
                            if json {
                                println!(
                                    "{}",
                                    serde_json::to_string_pretty(&grants)
                                        .unwrap_or_else(|_| "[]".into())
                                );
                            } else if grants.is_empty() {
                                println!("No active host-local single-window grants.");
                            } else {
                                for g in grants {
                                    println!(
                                        "workspace={} window={} ({:?}, {}x{}) clipboard={} click={}",
                                        g.workspace_id,
                                        g.window_id,
                                        g.window_title,
                                        g.width,
                                        g.height,
                                        g.allow_clipboard,
                                        g.allow_click
                                    );
                                }
                            }
                        }
                        Ok(AdminResponse::Error { message }) => {
                            eprintln!("ERROR: {message}");
                            std::process::exit(1);
                        }
                        Ok(_) => {
                            eprintln!("ERROR: unexpected daemon response");
                            std::process::exit(1);
                        }
                        Err(err) => {
                            eprintln!("ERROR: {err}");
                            std::process::exit(1);
                        }
                    }
                }
                WindowAction::Grant {
                    workspace,
                    interactive,
                    window_id,
                    title,
                    width,
                    height,
                    allow_clipboard,
                    allow_click,
                } => {
                    let req = if interactive {
                        let windows = match send_admin_request(&data_dir, &AdminRequest::WindowList).await {
                            Ok(AdminResponse::DesktopWindows { windows }) => windows,
                            Ok(AdminResponse::Error { message }) => {
                                eprintln!("ERROR: {message}");
                                std::process::exit(1);
                            }
                            Err(err) => {
                                eprintln!("ERROR: {err}");
                                std::process::exit(1);
                            }
                            _ => Vec::new(),
                        };
                        if windows.is_empty() {
                            eprintln!("ERROR: no eligible non-fullscreen desktop windows found on this host.");
                            std::process::exit(1);
                        }
                        print_desktop_windows(&windows);
                        let picked = prompt_select_window(&windows);
                        let final_clipboard = allow_clipboard
                            || prompt_yes_no(
                                "Step 2 — Allow controlled host clipboard writes (never sends Ctrl+V)? [y/N]: ",
                            );
                        let final_click = allow_click
                            || prompt_yes_no(
                                "Step 3 (High Risk) — Allow occlusion-verified relative window clicks? [y/N]: ",
                            );
                        let consent_summary = format!(
                            "Workspace : {workspace}\nWindow    : {} ({}, {}x{}, PID {})\nClipboard : {}\nClick     : {}\n\nAllow remote devices with workspace permission to access ONLY this single window?",
                            picked.title,
                            picked.window_id,
                            picked.width,
                            picked.height,
                            picked.pid,
                            if final_clipboard { "ENABLED (clipboard write only)" } else { "DISABLED" },
                            if final_click { "ENABLED (verified relative click)" } else { "DISABLED" }
                        );
                        match mlca_stream_single_window::confirm_local_physical_consent(&consent_summary) {
                            Ok(true) => {}
                            Ok(false) => {
                                println!("Cancelled: host-local physical consent was declined.");
                                std::process::exit(0);
                            }
                            Err(err) => {
                                eprintln!("ERROR: local consent confirmation failed: {err}");
                                std::process::exit(1);
                            }
                        }
                        AdminRequest::WindowGrant {
                            workspace_id: workspace,
                            window_id: picked.window_id.clone(),
                            window_title: Some(picked.title.clone()),
                            width: Some(picked.width),
                            height: Some(picked.height),
                            allow_clipboard: final_clipboard,
                            allow_click: final_click,
                        }
                    } else {
                        let Some(win_id) = window_id else {
                            eprintln!("ERROR: either --interactive or --window-id <ID> is required");
                            std::process::exit(2);
                        };
                        AdminRequest::WindowGrant {
                            workspace_id: workspace,
                            window_id: win_id,
                            window_title: title,
                            width,
                            height,
                            allow_clipboard,
                            allow_click,
                        }
                    };
                    match send_admin_request(&data_dir, &req).await {
                        Ok(AdminResponse::WindowGranted { grant }) => {
                            println!(
                                "Granted single-window preview for workspace '{}': window='{}' ({:?}, {}x{}, clipboard={}, click={}).",
                                grant.workspace_id,
                                grant.window_id,
                                grant.window_title,
                                grant.width,
                                grant.height,
                                grant.allow_clipboard,
                                grant.allow_click
                            );
                        }
                        Ok(AdminResponse::Error { message }) => {
                            eprintln!("ERROR: {message}");
                            std::process::exit(1);
                        }
                        Ok(_) => {
                            eprintln!("ERROR: unexpected daemon response");
                            std::process::exit(1);
                        }
                        Err(err) => {
                            eprintln!("ERROR: {err}");
                            std::process::exit(1);
                        }
                    }
                }
                WindowAction::Revoke { workspace } => {
                    let req = AdminRequest::WindowRevoke {
                        workspace_id: workspace,
                    };
                    match send_admin_request(&data_dir, &req).await {
                        Ok(AdminResponse::WindowRevoked {
                            workspace_id,
                            revoked,
                        }) => {
                            println!(
                                "Single-window grant for workspace '{workspace_id}' revoked={revoked}."
                            );
                        }
                        Ok(AdminResponse::Error { message }) => {
                            eprintln!("ERROR: {message}");
                            std::process::exit(1);
                        }
                        Ok(_) => {
                            eprintln!("ERROR: unexpected daemon response");
                            std::process::exit(1);
                        }
                        Err(err) => {
                            eprintln!("ERROR: {err}");
                            std::process::exit(1);
                        }
                    }
                }
            }
        }
    }
}

fn resolve_config_path(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
        return PathBuf::from(home)
            .join(".config")
            .join("mlca")
            .join("config.toml");
    }
    PathBuf::from("config.toml")
}

fn load_config_or_exit(path: &Path) -> MlcaConfig {
    match MlcaConfig::from_file(path) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("ERROR: failed to load config '{}': {err}", path.display());
            std::process::exit(2);
        }
    }
}

fn parse_csv_ids(csv: &str) -> Vec<String> {
    csv.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn load_assets(explicit_dist: Option<&Path>) -> StaticAssetStore {
    if let Some(dir) = explicit_dist {
        if let Ok(store) = StaticAssetStore::load_from_dir(dir) {
            if store.get("index.html").is_some() {
                return store;
            }
        }
    }
    let embedded = load_embedded_assets();
    if embedded.get("index.html").is_some() {
        return embedded;
    }
    // Development fallback relative to repo root
    let dev_dist = Path::new("web/pwa-client/dist");
    StaticAssetStore::load_from_dir(dev_dist).unwrap_or_default()
}

fn print_devices(devices: &[mlca_authz::TrustedDeviceView]) {
    if devices.is_empty() {
        println!("No paired devices.");
        return;
    }
    println!(
        "{:<36}  {:<18}  {:<24}  {:<16}  {:<22}  {:<18}  ACTIVE",
        "DEVICE_ID", "LABEL", "AUTH_KIND", "TAILSCALE_NODE", "WORKSPACES", "PERMS"
    );
    for d in devices {
        let perms = d
            .perms
            .iter()
            .map(|p| p.as_str())
            .collect::<Vec<_>>()
            .join(",");
        let kind_str = match (&d.auth_kind, d.keystore_backend.as_deref()) {
            (DeviceAuthKind::NativeKey, Some(ks)) => format!("native({ks})"),
            (DeviceAuthKind::NativeKey, None) => "native".to_owned(),
            (DeviceAuthKind::WebAuthn, _) => "webauthn".to_owned(),
        };
        println!(
            "{:<36}  {:<18}  {:<24}  {:<16}  {:<22}  {:<18}  {}",
            d.device_id,
            d.label,
            kind_str,
            d.bound_tailscale_node_id,
            d.allowed_workspaces.join(","),
            perms,
            d.active_connections
        );
    }
}

fn print_sessions(sessions: &[SessionSummary]) {
    if sessions.is_empty() {
        println!("No active managed sessions.");
        return;
    }
    println!(
        "{:<6}  {:<18}  {:<16}  {:<8}  {:<10}  {:<12}  WRITER",
        "ID", "WORKSPACE", "TOOL", "SIZE", "STATE", "HINT"
    );
    for s in sessions {
        let size = format!("{}x{}", s.cols, s.rows);
        let state = format!("{:?}", s.state).to_ascii_lowercase();
        let hint = match s.attention_hint {
            mlca_protocol::AttentionHint::None => "none",
            mlca_protocol::AttentionHint::MaybeWaitingInput => "maybe_attn",
        };
        let writer = if s.write_lease.has_active_writer {
            format!("epoch={}", s.write_lease.lease_epoch)
        } else {
            "none".into()
        };
        println!(
            "{:<6}  {:<18}  {:<16}  {:<8}  {:<10}  {:<12}  {}",
            s.session_id, s.workspace_id, s.tool_id, size, state, hint, writer
        );
    }
}

fn print_desktop_windows(windows: &[mlca_protocol::DesktopWindowInfo]) {
    if windows.is_empty() {
        println!("No eligible non-fullscreen desktop windows found.");
        return;
    }
    println!(
        "{:<4}  {:<16}  {:<11}  {:<8}  TITLE",
        "#", "WINDOW_ID", "CLIENT_SIZE", "PID"
    );
    for (idx, w) in windows.iter().enumerate() {
        let size = format!("{}x{}", w.width, w.height);
        println!(
            "{:<4}  {:<16}  {:<11}  {:<8}  {}",
            idx + 1,
            w.window_id,
            size,
            w.pid,
            w.title
        );
    }
}

fn prompt_select_window(
    windows: &[mlca_protocol::DesktopWindowInfo],
) -> &mlca_protocol::DesktopWindowInfo {
    use std::io::Write;
    loop {
        print!("Select window number [1-{}]: ", windows.len());
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line).is_err() {
            eprintln!("ERROR: failed to read selection from stdin");
            std::process::exit(1);
        }
        if let Ok(n) = line.trim().parse::<usize>() {
            if n >= 1 && n <= windows.len() {
                return &windows[n - 1];
            }
        }
        eprintln!("Invalid choice, please enter a number between 1 and {}.", windows.len());
    }
}

fn prompt_yes_no(prompt: &str) -> bool {
    use std::io::Write;
    print!("{prompt}");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}
