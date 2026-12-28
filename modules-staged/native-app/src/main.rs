#![deny(warnings)]

//! `mlca-native` — Stage 3 Independent Multi-Node Native Client CLI (`modules-staged/native-app`).

use clap::{Parser, Subcommand, ValueEnum};
use mlca_native_app::tty::{prompt_passphrase_no_echo, run_interactive_attach};
use mlca_native_app::{
    default_native_config_dir, describe_platform_keystore, harden_native_client_process,
    parse_host_authority, try_open_os_native_keystore, AutoRenewPolicy,
    EncryptedFileVaultKeystore, HostStore, MultiNodeManager, NativeAuthClient, NativeKeystore,
    NativeSessionClient, NativeTlsConfig,
};
use mlca_protocol::{AttentionHint, NativeKeyAlgorithm};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

#[derive(Parser, Debug)]
#[command(
    name = "mlca-native",
    version,
    about = "MLCA Independent Multi-Node Native Client (OS Keystore PoP Authn + Wire Protocol v1)"
)]
struct Cli {
    /// Custom native client configuration & keystore directory (defaults to ~/.config/mlca-native)
    #[arg(long, global = true)]
    config_dir: Option<PathBuf>,

    /// Force local AES-256-GCM encrypted file vault even when an OS keyring is available
    #[arg(long, global = true)]
    vault: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(ValueEnum, Debug, Clone, Copy)]
enum KeyAlgArg {
    Es256,
    Eddsa,
}

impl From<KeyAlgArg> for NativeKeyAlgorithm {
    fn from(v: KeyAlgArg) -> Self {
        match v {
            KeyAlgArg::Es256 => NativeKeyAlgorithm::Es256,
            KeyAlgArg::Eddsa => NativeKeyAlgorithm::EdDsa,
        }
    }
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Pair this native client with a Tailnet mlca-daemon using a one-time `mlca pair --native` code
    Pair {
        /// Host Tailnet FQDN and optional port (e.g. workstation.tailnet.ts.net:8443)
        #[arg(long)]
        host: String,
        /// One-time 60s native pairing code printed by `mlca pair --native` on the host
        #[arg(long)]
        code: String,
        /// Short local alias for this host (defaults to the first DNS label of --host)
        #[arg(long)]
        alias: Option<String>,
        /// Asymmetric keystore algorithm (es256 P-256 default, or eddsa Ed25519)
        #[arg(long, value_enum, default_value_t = KeyAlgArg::Es256)]
        alg: KeyAlgArg,
    },
    /// Manage paired Tailnet host profiles (multi-node registry)
    Hosts {
        #[command(subcommand)]
        action: HostsAction,
    },
    /// List, create, or close managed PTY sessions across one or all paired Tailnet hosts
    Sessions {
        #[command(subcommand)]
        action: SessionsAction,
    },
    /// Attach interactively to a managed PTY session in raw terminal mode (Ctrl+] shortcuts)
    Attach {
        /// Paired host alias from `mlca-native hosts list`
        #[arg(long)]
        host: String,
        /// Managed session ID
        session_id: u32,
        /// Request single-writer lease immediately upon attach (waits for snapshot render barrier)
        #[arg(long)]
        write: bool,
    },
    /// Stage 3 Gate-1 read-only session transcript inspection (`0x20` unidirectional)
    Transcript {
        #[command(subcommand)]
        action: TranscriptAction,
    },
    /// Stage 3 Gate-2B single-window preview inspection (`0x20` PNG)
    Window {
        #[command(subcommand)]
        action: WindowAction,
    },
    /// Stage 3 Gate-3 sandboxed external plugin listing & execution (`0x20` read-only)
    Plugin {
        #[command(subcommand)]
        action: PluginAction,
    },
    /// Show active OS keystore backend and protection level on this machine
    Keystore {
        #[command(subcommand)]
        action: KeystoreAction,
    },
}

#[derive(Subcommand, Debug)]
enum HostsAction {
    /// List locally paired host profiles (zero secrets / zero terminal content)
    List {
        #[arg(long)]
        json: bool,
    },
    /// Concurrently query health, workspaces, Exit Node warnings & sessions across ALL paired hosts
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Remove a paired host profile and delete its local keystore keypair
    Remove { alias: String },
}

#[derive(Subcommand, Debug)]
enum SessionsAction {
    /// List sessions on a specific `--host`, or concurrently across ALL paired hosts when omitted
    List {
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Create a pre-registered managed PTY session on `--host` (requires workspace `manage` role)
    Create {
        #[arg(long)]
        host: String,
        #[arg(long)]
        workspace: String,
        #[arg(long)]
        tool: String,
        #[arg(long, default_value_t = 100)]
        cols: u16,
        #[arg(long, default_value_t = 30)]
        rows: u16,
    },
    /// Close a managed PTY session on `--host` (requires workspace `manage` role)
    Close {
        #[arg(long)]
        host: String,
        session_id: u32,
    },
}

#[derive(Subcommand, Debug)]
enum TranscriptAction {
    List {
        #[arg(long)]
        host: String,
        #[arg(long)]
        workspace: String,
        #[arg(long)]
        json: bool,
    },
    Read {
        #[arg(long)]
        host: String,
        #[arg(long)]
        workspace: String,
        #[arg(long)]
        path: String,
        #[arg(long, default_value_t = 0)]
        offset: u64,
        #[arg(long)]
        max_bytes: Option<usize>,
    },
}

#[derive(Subcommand, Debug)]
enum WindowAction {
    Status {
        #[arg(long)]
        host: String,
        #[arg(long)]
        workspace: String,
        #[arg(long)]
        json: bool,
    },
    Capture {
        #[arg(long)]
        host: String,
        #[arg(long)]
        workspace: String,
        /// File path where the single-window PNG frame will be written
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
enum PluginAction {
    List {
        #[arg(long)]
        host: String,
        #[arg(long)]
        workspace: String,
        #[arg(long)]
        json: bool,
    },
    Run {
        #[arg(long)]
        host: String,
        #[arg(long)]
        workspace: String,
        #[arg(long)]
        plugin: String,
        #[arg(long)]
        action: Option<String>,
        /// Optional JSON string passed as plugin input
        #[arg(long, default_value = "{}")]
        input: String,
    },
}

#[derive(Subcommand, Debug)]
enum KeystoreAction {
    /// Display detected OS keystore backend and protection level
    Info {
        #[arg(long)]
        json: bool,
    },
}

#[tokio::main]
async fn main() {
    // Zero-trace client hardening: RLIMIT_CORE=0 & PR_SET_DUMPABLE=0 (`docs/02 §5`).
    harden_native_client_process();

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .init();

    let cli = Cli::parse();
    let config_dir = cli.config_dir.unwrap_or_else(default_native_config_dir);
    let keys_dir = config_dir.join("keys");
    let store = HostStore::new(&config_dir);

    if let Err(err) = run(cli.command, &store, &keys_dir, cli.vault).await {
        eprintln!("ERROR: {err}");
        std::process::exit(1);
    }
}

async fn run(
    command: Commands,
    store: &HostStore,
    keys_dir: &Path,
    force_vault: bool,
) -> anyhow::Result<()> {
    match command {
        Commands::Keystore {
            action: KeystoreAction::Info { json },
        } => {
            let info = describe_platform_keystore();
            if json {
                println!("{}", serde_json::to_string_pretty(&info)?);
            } else {
                println!("=== MLCA Native Client Keystore Info ===");
                println!("OS                : {}", info.os);
                println!("Preferred Backend : {}", info.preferred_backend);
                println!("OS Keyring Ready  : {}", info.os_keyring_available);
                println!("Local Vault Ready : {}", info.fallback_vault_available);
                println!("Detail            : {}", info.detail);
            }
            Ok(())
        }
        Commands::Pair {
            host,
            code,
            alias,
            alg,
        } => {
            let (fqdn, port) = parse_host_authority(&host).map_err(anyhow::Error::msg)?;
            let resolved_alias = alias.unwrap_or_else(|| {
                fqdn.split('.').next().unwrap_or("host").to_ascii_lowercase()
            });
            let keystore = open_keystore_interactive(keys_dir, force_vault)?;
            let tls = NativeTlsConfig::default_trusted()?;
            let auth = NativeAuthClient::new(fqdn, port, None, tls);
            let (profile, token, resp) = auth
                .pair(&resolved_alias, &code, alg.into(), keystore.as_ref())
                .await?;
            // Immediately log out the initial pairing session token so no idle token lingers after CLI exit.
            let _ = auth.logout(&token).await;
            store.upsert(profile.clone())?;
            println!(
                "Paired native client with '{}' ({}:{}) as device {} ({})",
                profile.alias, profile.fqdn, profile.port, resp.device_id, resp.label
            );
            println!(
                "Keystore: {} | Algorithm: {} | Key Alias: {}",
                profile.keystore_backend,
                profile.algorithm.as_str(),
                profile.key_alias
            );
            Ok(())
        }
        Commands::Hosts { action } => match action {
            HostsAction::List { json } => {
                let hosts = store.list()?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&hosts)?);
                } else if hosts.is_empty() {
                    println!("No paired hosts. Run `mlca pair --native ...` on the host, then `mlca-native pair`.");
                } else {
                    println!(
                        "{:<18}  {:<34}  {:<10}  {:<22}  DEVICE_ID",
                        "ALIAS", "AUTHORITY", "ALG", "KEYSTORE"
                    );
                    for h in hosts {
                        println!(
                            "{:<18}  {:<34}  {:<10}  {:<22}  {}",
                            h.alias,
                            h.authority(),
                            h.algorithm.as_str(),
                            h.keystore_backend,
                            h.device_id
                        );
                    }
                }
                Ok(())
            }
            HostsAction::Status { json } => {
                let keystore = open_keystore_interactive(keys_dir, force_vault)?;
                let tls = NativeTlsConfig::default_trusted()?;
                let mgr = MultiNodeManager::new(keystore, tls);
                let overview = mgr.fetch_overview_from_store(store).await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&overview)?);
                } else {
                    println!(
                        "=== MLCA Multi-Node Overview ({}/{} online, {} session(s)) ===",
                        overview.online_hosts, overview.total_hosts, overview.total_sessions
                    );
                    for node in &overview.hosts {
                        let st = if node.online { "ONLINE" } else { "OFFLINE" };
                        println!(
                            "- [{}] {} ({}:{}) — {} session(s){}",
                            st,
                            node.alias,
                            node.fqdn,
                            node.port,
                            node.sessions.len(),
                            node.error
                                .as_deref()
                                .map(|e| format!(" | err: {e}"))
                                .unwrap_or_default()
                        );
                        if let Some(ref cat) = node.catalog {
                            if let Some(ref warn) = cat.exit_node_warning {
                                println!("    ! Exit Node Warning: {}", warn.message);
                            }
                        }
                        for s in &node.sessions {
                            let hint = match s.attention_hint {
                                AttentionHint::None => "none",
                                AttentionHint::MaybeWaitingInput => "maybe_attention",
                            };
                            println!(
                                "    #{} [{}] {} ({}x{}, {:?}, hint={})",
                                s.session_id, s.workspace_id, s.title, s.cols, s.rows, s.state, hint
                            );
                        }
                    }
                }
                Ok(())
            }
            HostsAction::Remove { alias } => {
                let Some(removed) = store.remove(&alias)? else {
                    anyhow::bail!("host alias '{alias}' not found");
                };
                if let Ok(ks) = open_keystore_interactive(keys_dir, force_vault) {
                    let _ = ks.delete_key(&removed.key_alias);
                }
                println!(
                    "Removed host '{}' ({}) and purged local keystore key '{}'.",
                    removed.alias,
                    removed.authority(),
                    removed.key_alias
                );
                Ok(())
            }
        },
        Commands::Sessions { action } => match action {
            SessionsAction::List { host, json } => {
                let keystore = open_keystore_interactive(keys_dir, force_vault)?;
                let tls = NativeTlsConfig::default_trusted()?;
                if let Some(alias) = host {
                    let profile = store.get(&alias)?;
                    let (client, token, _) = connect_authenticated(&profile, &keystore, tls.clone()).await?;
                    let res = client.session_list().await?;
                    client.close();
                    let _ = NativeAuthClient::from_profile(&profile, tls).logout(&token).await;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res.sessions)?);
                    } else if res.sessions.is_empty() {
                        println!("No active managed sessions on '{alias}'.");
                    } else {
                        for s in res.sessions {
                            println!(
                                "#{} [{}] {} ({}x{}, {:?})",
                                s.session_id, s.workspace_id, s.title, s.cols, s.rows, s.state
                            );
                        }
                    }
                } else {
                    let mgr = MultiNodeManager::new(keystore, tls);
                    let overview = mgr.fetch_overview_from_store(store).await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&overview)?);
                    } else {
                        for h in overview.hosts {
                            if !h.online {
                                println!(
                                    "[OFFLINE] {} ({}): {}",
                                    h.alias,
                                    h.fqdn,
                                    h.error.unwrap_or_default()
                                );
                                continue;
                            }
                            for s in h.sessions {
                                println!(
                                    "{} #{} [{}] {} ({}x{}, {:?})",
                                    h.alias,
                                    s.session_id,
                                    s.workspace_id,
                                    s.title,
                                    s.cols,
                                    s.rows,
                                    s.state
                                );
                            }
                        }
                    }
                }
                Ok(())
            }
            SessionsAction::Create {
                host,
                workspace,
                tool,
                cols,
                rows,
            } => {
                let profile = store.get(&host)?;
                let keystore = open_keystore_interactive(keys_dir, force_vault)?;
                let tls = NativeTlsConfig::default_trusted()?;
                let (client, token, _) = connect_authenticated(&profile, &keystore, tls.clone()).await?;
                let res = client.session_create(&workspace, &tool, cols, rows).await?;
                if let Some(ref w) = res.exit_node_warning {
                    eprintln!("WARNING: {}", w.message);
                }
                println!(
                    "Created session #{} ({}) on '{}' ({}x{}).",
                    res.session.session_id, res.session.title, host, res.session.cols, res.session.rows
                );
                client.close();
                let _ = NativeAuthClient::from_profile(&profile, tls).logout(&token).await;
                Ok(())
            }
            SessionsAction::Close { host, session_id } => {
                let profile = store.get(&host)?;
                let keystore = open_keystore_interactive(keys_dir, force_vault)?;
                let tls = NativeTlsConfig::default_trusted()?;
                let (client, token, _) = connect_authenticated(&profile, &keystore, tls.clone()).await?;
                client.session_close(session_id).await?;
                println!("Closed session #{session_id} on '{host}'.");
                client.close();
                let _ = NativeAuthClient::from_profile(&profile, tls).logout(&token).await;
                Ok(())
            }
        },
        Commands::Attach {
            host,
            session_id,
            write,
        } => {
            let profile = store.get(&host)?;
            let keystore = open_keystore_interactive(keys_dir, force_vault)?;
            let tls = NativeTlsConfig::default_trusted()?;
            let (client, token, mut events) =
                connect_authenticated(&profile, &keystore, tls.clone()).await?;
            let reason = run_interactive_attach(&client, &mut events, session_id, write).await?;
            client.close();
            let _ = NativeAuthClient::from_profile(&profile, tls).logout(&token).await;
            if reason.requires_relogin() {
                eprintln!("Session expired (4403); run attach again to re-authenticate.");
            }
            Ok(())
        }
        Commands::Transcript { action } => match action {
            TranscriptAction::List {
                host,
                workspace,
                json,
            } => {
                let profile = store.get(&host)?;
                let keystore = open_keystore_interactive(keys_dir, force_vault)?;
                let tls = NativeTlsConfig::default_trusted()?;
                let (client, token, _) = connect_authenticated(&profile, &keystore, tls.clone()).await?;
                let res = client.transcript_list(&workspace).await?;
                client.close();
                let _ = NativeAuthClient::from_profile(&profile, tls).logout(&token).await;
                if json {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else {
                    for e in res.entries {
                        println!("{} ({} bytes)", e.relative_path, e.size_bytes);
                    }
                }
                Ok(())
            }
            TranscriptAction::Read {
                host,
                workspace,
                path,
                offset,
                max_bytes,
            } => {
                let profile = store.get(&host)?;
                let keystore = open_keystore_interactive(keys_dir, force_vault)?;
                let tls = NativeTlsConfig::default_trusted()?;
                let (client, token, _) = connect_authenticated(&profile, &keystore, tls.clone()).await?;
                let (_meta, data) = client
                    .transcript_read(&workspace, &path, Some(offset), max_bytes)
                    .await?;
                client.close();
                let _ = NativeAuthClient::from_profile(&profile, tls).logout(&token).await;
                use std::io::Write;
                std::io::stdout().write_all(&data)?;
                Ok(())
            }
        },
        Commands::Window { action } => match action {
            WindowAction::Status {
                host,
                workspace,
                json,
            } => {
                let profile = store.get(&host)?;
                let keystore = open_keystore_interactive(keys_dir, force_vault)?;
                let tls = NativeTlsConfig::default_trusted()?;
                let (client, token, _) = connect_authenticated(&profile, &keystore, tls.clone()).await?;
                let res = client.window_status(&workspace).await?;
                client.close();
                let _ = NativeAuthClient::from_profile(&profile, tls).logout(&token).await;
                if json {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else {
                    println!("{res:#?}");
                }
                Ok(())
            }
            WindowAction::Capture {
                host,
                workspace,
                out,
            } => {
                let profile = store.get(&host)?;
                let keystore = open_keystore_interactive(keys_dir, force_vault)?;
                let tls = NativeTlsConfig::default_trusted()?;
                let (client, token, _) = connect_authenticated(&profile, &keystore, tls.clone()).await?;
                let (meta, png) = client.window_capture(&workspace).await?;
                client.close();
                let _ = NativeAuthClient::from_profile(&profile, tls).logout(&token).await;
                std::fs::write(&out, &png)?;
                println!(
                    "Saved single-window preview ({}x{}, {} bytes) to {}",
                    meta.width,
                    meta.height,
                    png.len(),
                    out.display()
                );
                Ok(())
            }
        },
        Commands::Plugin { action } => match action {
            PluginAction::List {
                host,
                workspace,
                json,
            } => {
                let profile = store.get(&host)?;
                let keystore = open_keystore_interactive(keys_dir, force_vault)?;
                let tls = NativeTlsConfig::default_trusted()?;
                let (client, token, _) = connect_authenticated(&profile, &keystore, tls.clone()).await?;
                let res = client.plugin_list(&workspace).await?;
                client.close();
                let _ = NativeAuthClient::from_profile(&profile, tls).logout(&token).await;
                if json {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else {
                    for p in res.plugins {
                        println!("{} — {} ({})", p.plugin_id, p.display_name, p.version);
                    }
                }
                Ok(())
            }
            PluginAction::Run {
                host,
                workspace,
                plugin,
                action,
                input,
            } => {
                let profile = store.get(&host)?;
                let keystore = open_keystore_interactive(keys_dir, force_vault)?;
                let tls = NativeTlsConfig::default_trusted()?;
                let input_val: serde_json::Value = serde_json::from_str(&input)?;
                let (client, token, _) = connect_authenticated(&profile, &keystore, tls.clone()).await?;
                let (_meta, data) = client
                    .plugin_run(&workspace, &plugin, action, input_val)
                    .await?;
                client.close();
                let _ = NativeAuthClient::from_profile(&profile, tls).logout(&token).await;
                use std::io::Write;
                std::io::stdout().write_all(&data)?;
                Ok(())
            }
        },
    }
}

fn open_keystore_interactive(
    keys_dir: &Path,
    force_vault: bool,
) -> anyhow::Result<Arc<dyn NativeKeystore>> {
    if !force_vault {
        if let Some(os_ks) = try_open_os_native_keystore(keys_dir)? {
            return Ok(os_ks);
        }
    }
    let passphrase = prompt_passphrase_no_echo("MLCA Native Vault Passphrase: ")?;
    Ok(EncryptedFileVaultKeystore::open(keys_dir, passphrase)?)
}

async fn connect_authenticated(
    profile: &mlca_native_app::HostProfile,
    keystore: &Arc<dyn NativeKeystore>,
    tls: NativeTlsConfig,
) -> anyhow::Result<(
    NativeSessionClient,
    Zeroizing<String>,
    tokio::sync::mpsc::UnboundedReceiver<mlca_native_app::NativeClientEvent>,
)> {
    let auth = NativeAuthClient::from_profile(profile, tls.clone());
    let (token, _) = auth.login(profile, keystore.as_ref()).await?;
    let (client, events) = NativeSessionClient::connect(
        profile.clone(),
        token.clone(),
        tls,
        AutoRenewPolicy::AutoWithKeystore(Arc::clone(keystore)),
    )
    .await?;
    Ok((client, token, events))
}
