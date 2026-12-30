use axum::extract::ConnectInfo;
use axum::Router;
use hyper::body::Incoming;
use hyper::Request;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use mlca_adapter_readonly_transcript::{ReadonlyTranscriptAdapter, WslReadonlyRunner};
use mlca_authn_web::{
    build_router, enumerate_tailscale_bind_addrs, load_default_root_store, AuthWebState,
    HotReloadCertResolver, NativeAuthService, PluginViewError, PluginViewProvider,
    StaticAssetStore, TailscaleClient, WebAuthnService,
};
use mlca_authz::{Catalog, UnifiedAuthRegistry};
use mlca_bridge_dsh_web::DshWebBridge;
use mlca_notify_status_only::{AbstractStatus, StatusNotifierHandle};
use mlca_plugin_sandbox::{
    ExternalPluginHost, PluginHostError, PLUGIN_VIEW_HTTP_CSP,
};
use mlca_protocol::{format_server_authority, MlcaConfig};
use mlca_pty::{PtyDriver, SessionEvent, SessionManager, WslProbeRunner};
use mlca_stream_single_window::{
    default_native_window_backend, SingleWindowController, WindowBackend,
};
#[cfg(any(test, feature = "test-support"))]
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::Service;
use tracing::{info, warn};

use crate::admin_ipc::{cleanup_admin_ipc_endpoint, spawn_admin_ipc_server_with_window};
use crate::ws_session::MlcaWsHandler;

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);

/// RAII runtime guard for the optional Stage 3 Gate-1 status-only notification module.
/// Allocated ONLY when `extensions.status_only_notification = true` (`docs/05 §3.1`, `§4`).
pub struct StatusNotifierRuntime {
    handle: StatusNotifierHandle,
    bridge_task: tokio::task::JoinHandle<()>,
}

impl Drop for StatusNotifierRuntime {
    fn drop(&mut self) {
        self.bridge_task.abort();
        self.handle.abort();
    }
}

struct PluginHostViewBridge(Arc<ExternalPluginHost>);

impl PluginViewProvider for PluginHostViewBridge {
    fn allowed_workspaces(&self, plugin_id: &str) -> Option<Vec<String>> {
        self.0.allowed_workspaces_for(plugin_id)
    }

    fn load_verified_view_html(&self, plugin_id: &str) -> Result<String, PluginViewError> {
        self.0.load_verified_view_html(plugin_id).map_err(|e| match e {
            PluginHostError::NotFound(m) => PluginViewError::NotFound(m),
            PluginHostError::ViewNotDeclared(m) => PluginViewError::ViewNotDeclared(m),
            other => PluginViewError::IntegrityFailed(other.to_string()),
        })
    }

    fn http_csp_header(&self) -> &'static str {
        PLUGIN_VIEW_HTTP_CSP
    }
}

/// Assembled MLCA daemon runtime holding shared auth registry, PTY session manager, TLS resolver, and router.
pub struct DaemonRuntime {
    pub config: Arc<MlcaConfig>,
    pub data_dir: PathBuf,
    pub registry: Arc<UnifiedAuthRegistry>,
    pub session_manager: Arc<SessionManager>,
    pub tailscale: Arc<dyn TailscaleClient>,
    pub cert_resolver: Arc<HotReloadCertResolver>,
    pub router: Router,
    pub status_notifier: Option<Arc<StatusNotifierRuntime>>,
    pub window_controller: Option<Arc<SingleWindowController>>,
    pub dsh_bridge: Option<Arc<DshWebBridge>>,
    pub plugin_host: Option<Arc<ExternalPluginHost>>,
    pub native_auth: Option<Arc<NativeAuthService>>,
}

impl DaemonRuntime {
    pub fn build(
        config: MlcaConfig,
        data_dir: PathBuf,
        driver: Arc<dyn PtyDriver>,
        wsl_probe: Arc<dyn WslProbeRunner>,
        tailscale: Arc<dyn TailscaleClient>,
        assets: StaticAssetStore,
    ) -> anyhow::Result<Self> {
        // Validate full TLS certificate trust chain, SAN == tailnet_fqdn, expiry, and non-self-signed BEFORE starting (`docs/02 §2.2`).
        let (cert_resolver, cert_info) = HotReloadCertResolver::load(
            config.network.tls_cert_path.clone(),
            config.network.tls_key_path.clone(),
            config.network.tailnet_fqdn.clone(),
        )?;
        let root_store = Arc::new(load_default_root_store()?);
        Self::build_with_resolver(
            config,
            data_dir,
            driver,
            wsl_probe,
            tailscale,
            assets,
            cert_resolver,
            cert_info,
            root_store,
            None,
            None,
        )
    }

    /// Constructor accepting an explicit `RootCertStore` (e.g. private CA roots or ephemeral test CAs),
    /// while still executing full WebPKI trust-chain verification (`leaf -> intermediate -> root`).
    pub fn build_with_root_store(
        config: MlcaConfig,
        data_dir: PathBuf,
        driver: Arc<dyn PtyDriver>,
        wsl_probe: Arc<dyn WslProbeRunner>,
        tailscale: Arc<dyn TailscaleClient>,
        assets: StaticAssetStore,
        root_store: Arc<rustls::RootCertStore>,
    ) -> anyhow::Result<Self> {
        Self::build_with_root_store_and_window_backend(
            config,
            data_dir,
            driver,
            wsl_probe,
            tailscale,
            assets,
            root_store,
            None,
        )
    }

    /// Extended constructor allowing automated acceptance harnesses to inject a deterministic
    /// `WindowBackend` (e.g. `MockTestWindowBackend`) without requiring a live GUI desktop.
    #[allow(clippy::too_many_arguments)]
    pub fn build_with_root_store_and_window_backend(
        config: MlcaConfig,
        data_dir: PathBuf,
        driver: Arc<dyn PtyDriver>,
        wsl_probe: Arc<dyn WslProbeRunner>,
        tailscale: Arc<dyn TailscaleClient>,
        assets: StaticAssetStore,
        root_store: Arc<rustls::RootCertStore>,
        window_backend_override: Option<Arc<dyn WindowBackend>>,
    ) -> anyhow::Result<Self> {
        Self::build_with_root_store_and_overrides(
            config,
            data_dir,
            driver,
            wsl_probe,
            tailscale,
            assets,
            root_store,
            window_backend_override,
            None,
        )
    }

    /// Extended constructor allowing automated acceptance suites to inject deterministic
    /// `WindowBackend` and/or `WslReadonlyRunner` implementations.
    #[allow(clippy::too_many_arguments)]
    pub fn build_with_root_store_and_overrides(
        config: MlcaConfig,
        data_dir: PathBuf,
        driver: Arc<dyn PtyDriver>,
        wsl_probe: Arc<dyn WslProbeRunner>,
        tailscale: Arc<dyn TailscaleClient>,
        assets: StaticAssetStore,
        root_store: Arc<rustls::RootCertStore>,
        window_backend_override: Option<Arc<dyn WindowBackend>>,
        wsl_transcript_runner_override: Option<Arc<dyn WslReadonlyRunner>>,
    ) -> anyhow::Result<Self> {
        let (cert_resolver, cert_info) = HotReloadCertResolver::load_with_roots(
            config.network.tls_cert_path.clone(),
            config.network.tls_key_path.clone(),
            config.network.tailnet_fqdn.clone(),
            Arc::clone(&root_store),
        )?;
        Self::build_with_resolver(
            config,
            data_dir,
            driver,
            wsl_probe,
            tailscale,
            assets,
            cert_resolver,
            cert_info,
            root_store,
            window_backend_override,
            wsl_transcript_runner_override,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_with_resolver(
        config: MlcaConfig,
        data_dir: PathBuf,
        driver: Arc<dyn PtyDriver>,
        wsl_probe: Arc<dyn WslProbeRunner>,
        tailscale: Arc<dyn TailscaleClient>,
        assets: StaticAssetStore,
        cert_resolver: Arc<HotReloadCertResolver>,
        cert_info: mlca_authn_web::ValidatedCertInfo,
        root_store: Arc<rustls::RootCertStore>,
        window_backend_override: Option<Arc<dyn WindowBackend>>,
        wsl_transcript_runner_override: Option<Arc<dyn WslReadonlyRunner>>,
    ) -> anyhow::Result<Self> {
        info!(
            fqdn = %cert_info.matched_fqdn,
            not_after = cert_info.not_after_unix,
            "validated trusted TLS certificate chain"
        );

        let config = Arc::new(config);
        let catalog = Catalog::from_config(&config);
        let devices_path = data_dir.join("devices.json");
        let registry = UnifiedAuthRegistry::load_or_create(
            catalog,
            devices_path,
            config.security.session_idle_ttl_secs,
            config.security.session_abs_ttl_secs,
        )?;
        let session_manager = SessionManager::new(
            driver,
            wsl_probe,
            Arc::clone(&registry),
            config.privacy.memory_ring_buffer_bytes,
        );
        // Stage 3 Gate-1 Optional Modules (`docs/05 §3–§4`):
        // Cold zero-overhead when disabled (`false`): 0 allocations, 0 tasks, 0 watchers.
        let transcript_adapter = if config.extensions.readonly_transcript_adapter {
            Some(Arc::new(match wsl_transcript_runner_override {
                Some(runner) => ReadonlyTranscriptAdapter::with_wsl_runner(
                    config.transcript_adapter.max_read_bytes,
                    runner,
                ),
                None => ReadonlyTranscriptAdapter::new(config.transcript_adapter.max_read_bytes),
            }))
        } else {
            None
        };

        let status_notifier = if config.extensions.status_only_notification {
            let url = config
                .notification
                .webhook_url
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("missing notification.webhook_url"))?;
            let handle = StatusNotifierHandle::spawn(url, root_store)?;
            let mut events_rx = session_manager.subscribe_events();
            let sm_for_notify = Arc::clone(&session_manager);
            // Spawn closed-type event bridge: reads ONLY `(session_id, ToolFamily, AbstractStatus)`.
            let notify_runtime = Arc::<StatusNotifierRuntime>::new_cyclic(|weak_rt| {
                let weak_rt = weak_rt.clone();
                let bridge_task = tokio::spawn(async move {
                    loop {
                        match events_rx.recv().await {
                            Ok(SessionEvent::Updated { session_id, .. }) => {
                                let Some(rt) = weak_rt.upgrade() else {
                                    break;
                                };
                                if let Some(sess) = sm_for_notify.get(session_id) {
                                    let (fam, st, hint) = sess.abstract_state_snapshot();
                                    let abs = AbstractStatus::from_session_enums(st, hint);
                                    rt.handle.notify_transition(session_id, fam, abs);
                                }
                            }
                            Ok(SessionEvent::Closed {
                                session_id,
                                tool_family,
                                ..
                            }) => {
                                let Some(rt) = weak_rt.upgrade() else {
                                    break;
                                };
                                rt.handle.notify_transition(
                                    session_id,
                                    tool_family,
                                    AbstractStatus::Exited,
                                );
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        }
                    }
                });
                StatusNotifierRuntime {
                    handle,
                    bridge_task,
                }
            });
            Some(notify_runtime)
        } else {
            None
        };

        // Stage 3 Gate-2 Optional Modules (`docs/04 §4.1, §4.3`, `docs/05 §2`):
        // Cold zero-overhead when disabled (`false`). Uses real OS native backend in production.
        let window_controller = if config.extensions.single_window_preview {
            let backend = window_backend_override.unwrap_or_else(default_native_window_backend);
            Some(Arc::new(SingleWindowController::new(
                config.window_preview.max_frame_bytes,
                backend,
            )))
        } else {
            None
        };

        // Stage 3 Gate-3 External Sandboxed Plugins (`docs/05 §5`):
        // Cold zero-overhead when disabled (`false`); when enabled, enforces mandatory OS kernel
        // isolation (`supports_full_gate3_kernel_isolation()`) + startup SHA-256 verification.
        let plugin_host = if config.extensions.external_third_party_plugins {
            Some(Arc::new(ExternalPluginHost::load_and_verify(&config)?))
        } else {
            None
        };
        let plugin_views: Option<Arc<dyn PluginViewProvider>> = plugin_host
            .as_ref()
            .map(|h| Arc::new(PluginHostViewBridge(Arc::clone(h))) as Arc<dyn PluginViewProvider>);

        let dsh_bridge = if config.extensions.dsh_official_web_forward {
            let dsh_port = config
                .dsh_web
                .listen_port
                .ok_or_else(|| anyhow::anyhow!("missing dsh_web.listen_port"))?;
            let upstream: std::net::SocketAddr = config
                .dsh_web
                .upstream_addr
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("missing dsh_web.upstream_addr"))?
                .parse()?;
            Some(DshWebBridge::new(
                config.network.listen_port,
                dsh_port,
                upstream,
                config.network.allowed_tailscale_users.clone(),
                Arc::clone(&tailscale),
            )?)
        } else {
            None
        };

        // Stage 3 Independent Native Client Authn (`docs/02 §3.4`):
        // Cold zero-overhead when disabled (`false`); when enabled, configures tighter native TTLs
        // and mounts hermetic `/v1/native/*` routes.
        let native_auth = if config.extensions.native_app_client {
            registry.configure_native_ttls(
                config.effective_native_idle_ttl_secs(),
                config.effective_native_abs_ttl_secs(),
            );
            Some(Arc::new(NativeAuthService::new(
                format_server_authority(&config.network.tailnet_fqdn, config.network.listen_port),
                config.native_client.challenge_ttl_secs,
            )))
        } else {
            None
        };

        let webauthn = Arc::new(WebAuthnService::new(
            config.network.tailnet_fqdn.clone(),
            config.network.expected_origin(),
        ));
        let ws_handler = Arc::new(MlcaWsHandler {
            config: Arc::clone(&config),
            auth_registry: Arc::clone(&registry),
            tailscale: Arc::clone(&tailscale),
            session_manager: Arc::clone(&session_manager),
            transcript_adapter,
            window_controller: window_controller.clone(),
            plugin_host: plugin_host.clone(),
        });

        let auth_web_state = Arc::new(AuthWebState {
            config: Arc::clone(&config),
            registry: Arc::clone(&registry),
            tailscale: Arc::clone(&tailscale),
            webauthn,
            assets: Arc::new(assets),
            ws_handler,
            plugin_views,
            native_auth: native_auth.clone(),
        });
        let router = build_router(auth_web_state);

        Ok(Self {
            config,
            data_dir,
            registry,
            session_manager,
            tailscale,
            cert_resolver,
            router,
            status_notifier,
            window_controller,
            dsh_bridge,
            plugin_host,
            native_auth,
        })
    }

    /// Runs the production HTTPS + WebSocket daemon bound STRICTLY to Tailscale private interfaces
    /// (`100.64.0.0/10` / `fd7a:115c:a1e0::/48`) — NEVER `0.0.0.0` or LAN (`docs/02 §2.1`).
    pub async fn run_production(self) -> anyhow::Result<()> {
        let bind_addrs = enumerate_tailscale_bind_addrs(self.config.network.listen_port)?;
        let tls_cfg = self.cert_resolver.build_server_config()?;
        let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

        let cert_watcher = self
            .cert_resolver
            .spawn_reload_watcher(Duration::from_secs(30));
        let admin_ipc = spawn_admin_ipc_server_with_window(
            &self.data_dir,
            Arc::clone(&self.config),
            Arc::clone(&self.registry),
            Arc::clone(&self.session_manager),
            self.window_controller.clone(),
        )?;
        let _dsh_bridge_handle = match self.dsh_bridge {
            Some(ref br) => Some(br.spawn_on_tailnet(acceptor.clone()).await?),
            None => None,
        };

        let mut listeners = Vec::with_capacity(bind_addrs.len());
        for addr in bind_addrs {
            let listener = TcpListener::bind(addr).await?;
            info!(
                listen_addr = %addr,
                origin = %self.config.network.expected_origin(),
                "MLCA HTTPS daemon listening strictly on Tailnet interface"
            );
            listeners.push(listener);
        }

        let mut server_handles = Vec::new();
        for listener in listeners {
            let router = self.router.clone();
            let acc = acceptor.clone();
            server_handles.push(tokio::spawn(async move {
                serve_tls_listener(listener, acc, router).await;
            }));
        }

        // Wait for SIGINT (Ctrl+C) or SIGTERM (systemd / service stop) and zeroize all session buffers.
        wait_for_shutdown_signal().await;
        info!("shutting down mlca-daemon and zeroizing all PTY memory buffers");
        self.session_manager.close_all();
        cert_watcher.abort();
        admin_ipc.abort();
        for h in server_handles {
            h.abort();
        }
        cleanup_admin_ipc_endpoint(&self.data_dir);
        Ok(())
    }

    /// Controlled loopback HTTPS + TLS test harness gated strictly to `#[cfg(any(test, feature = "test-support"))]`.
    /// Never exposed as a CLI or config switch in production binaries (`docs/02 §2.1`).
    #[cfg(any(test, feature = "test-support"))]
    pub async fn spawn_test_https_server(
        self,
    ) -> anyhow::Result<(
        SocketAddr,
        Arc<UnifiedAuthRegistry>,
        Arc<SessionManager>,
        tokio::task::JoinHandle<()>,
    )> {
        let tls_cfg = self.cert_resolver.build_server_config()?;
        let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let local_addr = listener.local_addr()?;
        let registry = Arc::clone(&self.registry);
        let session_manager = Arc::clone(&self.session_manager);
        let router = self.router.clone();

        let handle = tokio::spawn(async move {
            serve_tls_listener(listener, acceptor, router).await;
        });

        Ok((local_addr, registry, session_manager, handle))
    }
}

/// Real TLS + HTTP/1.1 + WebSocket upgrade accept loop injecting real peer `ConnectInfo<SocketAddr>`.
pub async fn serve_tls_listener(listener: TcpListener, acceptor: TlsAcceptor, router: Router) {
    loop {
        let (tcp_stream, peer_addr) = match listener.accept().await {
            Ok(pair) => pair,
            Err(err) => {
                warn!(error = %err, "TLS TCP accept error");
                continue;
            }
        };

        let acc = acceptor.clone();
        let router_clone = router.clone();

        tokio::spawn(async move {
            let tls_stream = match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acc.accept(tcp_stream)).await {
                Ok(Ok(s)) => s,
                Ok(Err(err)) => {
                    warn!(peer = %peer_addr, error = %err, "TLS handshake failed");
                    return;
                }
                Err(_) => {
                    warn!(peer = %peer_addr, "TLS handshake timed out");
                    return;
                }
            };

            let io = TokioIo::new(tls_stream);
            let hyper_svc = hyper::service::service_fn(move |mut req: Request<Incoming>| {
                req.extensions_mut().insert(ConnectInfo(peer_addr));
                let mut svc = router_clone.clone();
                async move { svc.call(req).await }
            });

            let mut builder = AutoConnBuilder::new(TokioExecutor::new());
            builder
                .http1()
                .timer(TokioTimer::new())
                .header_read_timeout(HTTP1_HEADER_READ_TIMEOUT);
            if let Err(err) = builder
                .serve_connection_with_upgrades(io, hyper_svc)
                .await
            {
                let msg = err.to_string();
                if !msg.contains("connection closed") && !msg.contains("unexpected eof") {
                    warn!(peer = %peer_addr, error = %msg, "HTTP/WS connection ended with error");
                }
            }
        });
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                match sigterm.as_mut() {
                    Some(s) => { s.recv().await; }
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
