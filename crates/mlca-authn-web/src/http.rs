use axum::extract::ws::{WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Path as AxumPath, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use mlca_authz::{ActiveConnectionGuard, AuthzError, UnifiedAuthRegistry};
use mlca_protocol::{
    MlcaConfig, NativeAuthSessionResponse, NativeAuthStatusResponse, NativeLoginBeginRequest,
    NativeLoginFinishRequest, NativePairBeginRequest, NativePairFinishRequest,
    NativeRenewFinishRequest, NativeRenewFinishResponse, NativeWsTicketResponse, CSRF_HEADER_NAME,
    CSRF_HEADER_VALUE, NATIVE_CLIENT_HEADER_NAME, NATIVE_CLIENT_HEADER_VALUE,
    NATIVE_WS_TICKET_HEADER_NAME, SESSION_COOKIE_NAME, WS_SUBPROTOCOL,
    WS_TICKET_SUBPROTOCOL_PREFIX,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tracing::warn;

use crate::native_auth::NativeAuthService;
use crate::tailscale::{TailscaleClient, WhoIsIdentity};
use crate::webauthn::{
    AuthenticationFinishPayload, RegistrationFinishPayload, WebAuthnService,
};

/// Static asset served on the Bootstrap surface (`GET /`, `/assets/*`).
/// MUST NOT contain any workspace names, host paths, or session state (`docs/02 §3.1`).
#[derive(Debug, Clone)]
pub struct StaticAsset {
    pub content_type: &'static str,
    pub bytes: Vec<u8>,
}

/// Read-only in-memory static shell asset bundle served by `mlca-daemon`.
#[derive(Debug, Clone, Default)]
pub struct StaticAssetStore {
    files: HashMap<String, StaticAsset>,
}

impl StaticAssetStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, path: impl Into<String>, content_type: &'static str, bytes: Vec<u8>) {
        self.files.insert(
            path.into(),
            StaticAsset {
                content_type,
                bytes,
            },
        );
    }

    pub fn get(&self, path: &str) -> Option<&StaticAsset> {
        self.files.get(path)
    }

    /// Loads built `web/pwa-client/dist` directory from disk into memory.
    pub fn load_from_dir(dir: &std::path::Path) -> std::io::Result<Self> {
        let mut store = Self::new();
        if !dir.exists() {
            return Ok(store);
        }
        collect_dir_assets(dir, dir, &mut store)?;
        Ok(store)
    }
}

fn collect_dir_assets(
    root: &std::path::Path,
    current: &std::path::Path,
    store: &mut StaticAssetStore,
) -> std::io::Result<()> {
    for entry in std::fs::read_dir(current)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_dir_assets(root, &path, store)?;
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let bytes = std::fs::read(&path)?;
            let ct = guess_content_type(&rel);
            store.insert(rel, ct, bytes);
        }
    }
    Ok(())
}

fn guess_content_type(path: &str) -> &'static str {
    if path.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if path.ends_with(".js") || path.ends_with(".mjs") {
        "application/javascript; charset=utf-8"
    } else if path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if path.ends_with(".json") || path.ends_with(".webmanifest") {
        "application/json; charset=utf-8"
    } else if path.ends_with(".svg") {
        "image/svg+xml"
    } else if path.ends_with(".png") {
        "image/png"
    } else if path.ends_with(".ico") {
        "image/x-icon"
    } else {
        "application/octet-stream"
    }
}

pub type BoxWsFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Callback invoked ONLY after atomic WS ticket verification & `ActiveConnectionGuard` registration.
pub trait WsUpgradeHandler: Send + Sync {
    fn handle_ws(&self, conn: ActiveConnectionGuard, socket: WebSocket) -> BoxWsFuture;
}

/// Errors returned when serving an external plugin's sandboxed frontend HTML view.
#[derive(Debug, Clone)]
pub enum PluginViewError {
    NotFound(String),
    ViewNotDeclared(String),
    IntegrityFailed(String),
}

/// Surface B provider bridging `GET /v1/plugins/:id/view` to Gate-3 `ExternalPluginHost`
/// without coupling `mlca-authn-web` directly to `mlca-plugin-sandbox`.
pub trait PluginViewProvider: Send + Sync {
    fn allowed_workspaces(&self, plugin_id: &str) -> Option<Vec<String>>;
    fn load_verified_view_html(&self, plugin_id: &str) -> Result<String, PluginViewError>;
    fn http_csp_header(&self) -> &'static str;
}

/// Shared state powering the HTTP/WebSocket authentication & routing layer.
pub struct AuthWebState {
    pub config: Arc<MlcaConfig>,
    pub registry: Arc<UnifiedAuthRegistry>,
    pub tailscale: Arc<dyn TailscaleClient>,
    pub webauthn: Arc<WebAuthnService>,
    pub assets: Arc<StaticAssetStore>,
    pub ws_handler: Arc<dyn WsUpgradeHandler>,
    /// `None` when `extensions.external_third_party_plugins = false` (cold zero-overhead default).
    pub plugin_views: Option<Arc<dyn PluginViewProvider>>,
    /// `None` when `extensions.native_app_client = false` (cold zero-overhead default).
    pub native_auth: Option<Arc<NativeAuthService>>,
}

const HOST_USER_CACHE_TTL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
struct CachedHostUser {
    user_id: String,
    login_name: String,
    fetched_at: Instant,
}

#[derive(Clone)]
struct Layer0State {
    auth: Arc<AuthWebState>,
    host_user_cache: Arc<RwLock<Option<CachedHostUser>>>,
}

/// Build the full MLCA HTTP + WebSocket router with Layer 0 `WhoIs` gate and strict Surface A/B isolation.
pub fn build_router(state: Arc<AuthWebState>) -> Router {
    let layer0 = Layer0State {
        auth: Arc::clone(&state),
        host_user_cache: Arc::new(RwLock::new(None)),
    };
    let native_enabled = state.native_auth.is_some();
    let mut app = Router::new()
        // === Surface A: Bootstrap & Auth Surface (`docs/02 §3.1`) ===
        .route("/", get(serve_index))
        .route("/index.html", get(serve_index))
        .route("/manifest.webmanifest", get(serve_manifest))
        .route("/assets/*path", get(serve_asset_path))
        .route("/v1/auth/status", get(auth_status))
        .route("/v1/auth/pair/begin", post(pair_begin))
        .route("/v1/auth/pair/finish", post(pair_finish))
        .route("/v1/auth/login/begin", post(login_begin))
        .route("/v1/auth/login/finish", post(login_finish))
        .route("/v1/auth/reassert", post(reassert))
        .route("/v1/auth/logout", post(logout))
        // === Surface B: Authorized Business Surface (`docs/02 §3.1`) ===
        .route("/v1/auth/ws-ticket", post(issue_ws_ticket))
        .route("/v1/ws", get(ws_upgrade))
        .route("/v1/plugins/:plugin_id/view", get(serve_plugin_view));

    // === Stage 3 Independent Native Client Surface (`/v1/native/*`, `docs/02 §3.4`) ===
    // Strictly omitted when `extensions.native_app_client = false` (zero cold overhead).
    if native_enabled {
        app = app
            .route("/v1/native/auth/status", get(native_auth_status))
            .route("/v1/native/auth/pair/begin", post(native_pair_begin))
            .route("/v1/native/auth/pair/finish", post(native_pair_finish))
            .route("/v1/native/auth/login/begin", post(native_login_begin))
            .route("/v1/native/auth/login/finish", post(native_login_finish))
            .route("/v1/native/auth/renew/begin", post(native_renew_begin))
            .route("/v1/native/auth/renew/finish", post(native_renew_finish))
            .route("/v1/native/auth/logout", post(native_logout))
            .route("/v1/native/auth/ws-ticket", post(native_issue_ws_ticket))
            .route("/v1/native/ws", get(native_ws_upgrade));
    }

    app.with_state(state).layer(middleware::from_fn_with_state(
        layer0,
        layer0_whois_and_headers_middleware,
    ))
}

fn identity_matches_host_user(identity: &WhoIsIdentity, user_id: &str, login_name: &str) -> bool {
    (!user_id.is_empty() && identity.user_id == user_id)
        || (!login_name.is_empty() && identity.login_name.eq_ignore_ascii_case(login_name))
}

async fn check_default_host_tailscale_user(
    layer0: &Layer0State,
    identity: &WhoIsIdentity,
) -> bool {
    let cached_hit = {
        let guard = layer0
            .host_user_cache
            .read()
            .expect("host_user_cache poisoned");
        guard
            .as_ref()
            .filter(|c| c.fetched_at.elapsed() < HOST_USER_CACHE_TTL)
            .map(|c| identity_matches_host_user(identity, &c.user_id, &c.login_name))
    };
    if cached_hit == Some(true) {
        return true;
    }

    // Cache miss or mismatch: refresh host user from local tailscaled once so account switches heal cleanly.
    match layer0.auth.tailscale.status().await {
        Ok(st) => {
            let matched =
                identity_matches_host_user(identity, &st.self_user_id, &st.self_login_name);
            if let Ok(mut guard) = layer0.host_user_cache.write() {
                *guard = Some(CachedHostUser {
                    user_id: st.self_user_id,
                    login_name: st.self_login_name,
                    fetched_at: Instant::now(),
                });
            }
            matched
        }
        Err(err) => {
            warn!(error = %err, "failed to resolve host Tailscale user for Layer 0 WhoIs");
            false
        }
    }
}

/// Layer 0 `WhoIs` gate + mandatory security & `Cache-Control: no-store` headers (`docs/02 §2.1, §5`).
async fn layer0_whois_and_headers_middleware(
    State(layer0): State<Layer0State>,
    mut req: Request,
    next: Next,
) -> Response {
    let state = &layer0.auth;
    let peer_addr = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);

    let Some(peer) = peer_addr else {
        return json_error_response(
            StatusCode::FORBIDDEN,
            "missing peer address for Tailscale WhoIs verification",
        );
    };

    let identity = match state.tailscale.whois(peer).await {
        Ok(id) => id,
        Err(err) => {
            warn!(peer = %peer, error = %err, "Layer 0 WhoIs rejected connection");
            return json_error_response(StatusCode::FORBIDDEN, "tailscale WhoIs verification failed");
        }
    };

    let allowed = if state.config.network.allowed_tailscale_users.is_empty() {
        check_default_host_tailscale_user(&layer0, &identity).await
    } else {
        state
            .config
            .network
            .allowed_tailscale_users
            .iter()
            .any(|u| u == &identity.user_id || u.eq_ignore_ascii_case(&identity.login_name))
    };

    if !allowed {
        warn!(
            peer = %peer,
            login = %identity.login_name,
            "Layer 0 WhoIs rejected unauthorized Tailscale user"
        );
        return json_error_response(
            StatusCode::FORBIDDEN,
            "tailscale user is not authorized on this host",
        );
    }

    let path = req.uri().path();
    let is_native_api = path == "/v1/native" || path.starts_with("/v1/native/");

    if is_native_api {
        // Cold zero-overhead default: disabled native surface returns 404 immediately after Layer 0 WhoIs.
        if state.native_auth.is_none() {
            return json_error_response(
                StatusCode::NOT_FOUND,
                "native_app_client extension is disabled",
            );
        }
        // Hermetic Browser-vs-Native Firewall (`docs/02 §3.4`):
        // Reject any browser `Origin` or `Cookie` header and require `X-MLCA-Native-Client`.
        if let Err(resp) = verify_native_surface_firewall(req.headers()) {
            return resp;
        }
    } else if req.method() == Method::POST {
        // Enforce exact Origin + X-MLCA-CSRF: 1 on ALL browser POST routes (`docs/02 §3.1`).
        if let Err(resp) =
            verify_post_csrf_and_origin(req.headers(), &state.config.network.expected_origin())
        {
            return resp;
        }
    }

    let is_static_asset = req.uri().path().starts_with("/assets/");
    let is_plugin_view =
        req.uri().path().starts_with("/v1/plugins/") && req.uri().path().ends_with("/view");
    req.extensions_mut().insert(identity);

    let mut resp = next.run(req).await;
    // Preserve dedicated `sandbox allow-scripts` + `X-Frame-Options: SAMEORIGIN` headers on successful
    // `/v1/plugins/:id/view` responses while applying standard strict headers everywhere else.
    if !(is_plugin_view && resp.status().is_success()) {
        apply_security_headers(resp.headers_mut(), !is_static_asset);
    }
    resp
}

fn verify_post_csrf_and_origin(headers: &HeaderMap, expected_origin: &str) -> Result<(), Response> {
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if origin != expected_origin {
        return Err(json_error_response(
            StatusCode::FORBIDDEN,
            "invalid or missing Origin header",
        ));
    }
    let csrf = headers
        .get(CSRF_HEADER_NAME)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if csrf != CSRF_HEADER_VALUE {
        return Err(json_error_response(
            StatusCode::FORBIDDEN,
            "missing or invalid X-MLCA-CSRF header",
        ));
    }
    Ok(())
}

fn verify_native_surface_firewall(headers: &HeaderMap) -> Result<(), Response> {
    if headers.contains_key(header::ORIGIN) {
        return Err(json_error_response(
            StatusCode::FORBIDDEN,
            "browser Origin header is forbidden on /v1/native/* endpoints",
        ));
    }
    if headers.contains_key(header::COOKIE) {
        return Err(json_error_response(
            StatusCode::FORBIDDEN,
            "browser Cookie header is forbidden on /v1/native/* endpoints",
        ));
    }
    let client_hdr = headers
        .get(NATIVE_CLIENT_HEADER_NAME)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if client_hdr != NATIVE_CLIENT_HEADER_VALUE {
        return Err(json_error_response(
            StatusCode::FORBIDDEN,
            "missing or invalid X-MLCA-Native-Client header",
        ));
    }
    Ok(())
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
    let val = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let tok = val.strip_prefix("Bearer ")?.trim();
    if tok.is_empty() {
        None
    } else {
        Some(tok.to_owned())
    }
}

fn has_mlca_ws_subprotocol(headers: &HeaderMap) -> bool {
    for value in headers.get_all(header::SEC_WEBSOCKET_PROTOCOL) {
        let Ok(raw) = value.to_str() else { continue };
        for token in raw.split(',') {
            if token.trim() == WS_SUBPROTOCOL {
                return true;
            }
        }
    }
    false
}

fn apply_security_headers(headers: &mut HeaderMap, no_store: bool) {
    if no_store {
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store, max-age=0"),
        );
        headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    } else {
        // Static asset shell still forbids storing sensitive responses in shared caches.
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, no-cache"),
        );
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; connect-src 'self' wss:; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data: blob:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
}

fn extract_sid_cookie(headers: &HeaderMap) -> Option<String> {
    for val in headers.get_all(header::COOKIE) {
        let Ok(s) = val.to_str() else { continue };
        for pair in s.split(';') {
            let trimmed = pair.trim();
            if let Some(rest) = trimmed.strip_prefix(SESSION_COOKIE_NAME) {
                if let Some(tok) = rest.strip_prefix('=') {
                    if !tok.is_empty() {
                        return Some(tok.to_owned());
                    }
                }
            }
        }
    }
    None
}

fn build_session_cookie(raw_token: &str) -> HeaderValue {
    // Strictly NO Max-Age and NO Expires (`docs/02 §3.2`: session-only cookie).
    let val = format!(
        "{SESSION_COOKIE_NAME}={raw_token}; Path=/; Secure; HttpOnly; SameSite=Strict"
    );
    HeaderValue::from_str(&val).expect("valid ASCII cookie")
}

fn build_clear_cookie() -> HeaderValue {
    let val = format!(
        "{SESSION_COOKIE_NAME}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0"
    );
    HeaderValue::from_str(&val).expect("valid ASCII cookie")
}

fn json_error_response(status: StatusCode, message: &str) -> Response {
    let mut resp = (status, Json(serde_json::json!({ "error": message }))).into_response();
    apply_security_headers(resp.headers_mut(), true);
    resp
}

// === Static Shell Handlers (Surface A — ZERO workspace/session data) ===

async fn serve_index(State(state): State<Arc<AuthWebState>>) -> Response {
    if let Some(asset) = state.assets.get("index.html") {
        (
            [(header::CONTENT_TYPE, asset.content_type)],
            asset.bytes.clone(),
        )
            .into_response()
    } else {
        (
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            "<!doctype html><html><head><meta charset=\"utf-8\"><title>MLCA</title></head><body><h1>MLCA Login Shell</h1><p>Build web/pwa-client to serve the full UI.</p></body></html>",
        )
            .into_response()
    }
}

async fn serve_manifest(State(state): State<Arc<AuthWebState>>) -> Response {
    if let Some(asset) = state.assets.get("manifest.webmanifest") {
        (
            [(header::CONTENT_TYPE, asset.content_type)],
            asset.bytes.clone(),
        )
            .into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn serve_asset_path(
    State(state): State<Arc<AuthWebState>>,
    AxumPath(path): AxumPath<String>,
) -> Response {
    if path.contains("..") || path.starts_with('/') {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let key = format!("assets/{path}");
    if let Some(asset) = state.assets.get(&key) {
        (
            [(header::CONTENT_TYPE, asset.content_type)],
            asset.bytes.clone(),
        )
            .into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

// === Auth Endpoints (Surface A) ===

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AuthStatusResponse {
    authenticated: bool,
    tailnet_fqdn: String,
    browser_idle_clear_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_expires_at_ms: Option<u64>,
}

async fn auth_status(
    State(state): State<Arc<AuthWebState>>,
    headers: HeaderMap,
    axum::Extension(whois): axum::Extension<WhoIsIdentity>,
) -> Json<AuthStatusResponse> {
    if let Some(raw_sid) = extract_sid_cookie(&headers) {
        if let Ok(info) = state
            .registry
            .validate_session_cookie(&raw_sid, &whois.stable_node_id)
        {
            return Json(AuthStatusResponse {
                authenticated: true,
                tailnet_fqdn: state.config.network.tailnet_fqdn.clone(),
                browser_idle_clear_secs: state.config.privacy.browser_idle_clear_secs,
                device_id: Some(info.device_id),
                label: Some(info.label),
                session_expires_at_ms: Some(info.expires_at_unix_ms),
            });
        }
    }
    Json(AuthStatusResponse {
        authenticated: false,
        tailnet_fqdn: state.config.network.tailnet_fqdn.clone(),
        browser_idle_clear_secs: state.config.privacy.browser_idle_clear_secs,
        device_id: None,
        label: None,
        session_expires_at_ms: None,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PairBeginRequest {
    pairing_code: String,
}

async fn pair_begin(
    State(state): State<Arc<AuthWebState>>,
    axum::Extension(whois): axum::Extension<WhoIsIdentity>,
    Json(body): Json<PairBeginRequest>,
) -> Response {
    let (pairing_id, label) = match state.registry.verify_pairing_code(&body.pairing_code) {
        Ok(res) => res,
        Err(AuthzError::NoActivePairing | AuthzError::PairingExpired) => {
            return json_error_response(StatusCode::FORBIDDEN, "no active pairing window");
        }
        Err(AuthzError::AuthKindMismatch) => {
            return json_error_response(
                StatusCode::FORBIDDEN,
                "active pairing window is for native clients; use `mlca pair` without --native for browsers",
            );
        }
        Err(AuthzError::PairingLockedOut) => {
            return json_error_response(
                StatusCode::FORBIDDEN,
                "pairing code invalidated after 3 failed attempts",
            );
        }
        Err(_) => {
            return json_error_response(StatusCode::UNAUTHORIZED, "invalid pairing code");
        }
    };

    let challenge = state
        .webauthn
        .begin_registration(pairing_id, label, whois.stable_node_id);
    Json(challenge).into_response()
}

async fn pair_finish(
    State(state): State<Arc<AuthWebState>>,
    axum::Extension(whois): axum::Extension<WhoIsIdentity>,
    Json(body): Json<RegistrationFinishPayload>,
) -> Response {
    let verified = match state
        .webauthn
        .verify_registration(&body, &whois.stable_node_id)
    {
        Ok(v) => v,
        Err(err) => {
            return json_error_response(StatusCode::UNAUTHORIZED, &err.to_string());
        }
    };

    let (raw_sid, info) = match state
        .registry
        .complete_pairing(&verified.pairing_id, verified.registration)
    {
        Ok(res) => res,
        Err(err) => {
            return json_error_response(StatusCode::FORBIDDEN, &err.to_string());
        }
    };

    let mut resp = Json(serde_json::json!({
        "authenticated": true,
        "deviceId": info.device_id,
        "label": info.label,
        "sessionExpiresAtMs": info.expires_at_unix_ms,
    }))
    .into_response();
    resp.headers_mut()
        .insert(header::SET_COOKIE, build_session_cookie(&raw_sid));
    resp
}

async fn login_begin(
    State(state): State<Arc<AuthWebState>>,
    axum::Extension(whois): axum::Extension<WhoIsIdentity>,
) -> Response {
    let allow_creds = state.registry.credentials_for_node(&whois.stable_node_id);
    if allow_creds.is_empty() {
        return json_error_response(
            StatusCode::UNAUTHORIZED,
            "no paired device found for this Tailscale node",
        );
    }
    let challenge =
        state
            .webauthn
            .begin_authentication(whois.stable_node_id, allow_creds, None);
    Json(challenge).into_response()
}

async fn login_finish(
    State(state): State<Arc<AuthWebState>>,
    axum::Extension(whois): axum::Extension<WhoIsIdentity>,
    Json(body): Json<AuthenticationFinishPayload>,
) -> Response {
    let (device, verified) = match state.webauthn.verify_authentication(
        &body,
        &whois.stable_node_id,
        |cred_id| state.registry.find_device_by_cred_id(cred_id),
    ) {
        Ok(res) => res,
        Err(err) => {
            return json_error_response(StatusCode::UNAUTHORIZED, &err.to_string());
        }
    };
    if verified.reassert_device_id.is_some() {
        return json_error_response(
            StatusCode::UNAUTHORIZED,
            "reassert challenge cannot be used for login",
        );
    }

    let (raw_sid, info) = match state.registry.complete_login(
        &device.device_id,
        &whois.stable_node_id,
        verified.sign_count,
    ) {
        Ok(res) => res,
        Err(err) => {
            return json_error_response(StatusCode::FORBIDDEN, &err.to_string());
        }
    };

    let mut resp = Json(serde_json::json!({
        "authenticated": true,
        "deviceId": info.device_id,
        "label": info.label,
        "sessionExpiresAtMs": info.expires_at_unix_ms,
    }))
    .into_response();
    resp.headers_mut()
        .insert(header::SET_COOKIE, build_session_cookie(&raw_sid));
    resp
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ReassertRequest {
    Finish(AuthenticationFinishPayload),
    Begin(#[allow(dead_code)] serde_json::Value),
}

/// Handles both WebAuthn reassertion challenge issuance (`POST /v1/auth/reassert` with `{}`)
/// and assertion verification (`POST /v1/auth/reassert` with `{ challengeId, credential }`) (`docs/02 §3.2`).
async fn reassert(
    State(state): State<Arc<AuthWebState>>,
    headers: HeaderMap,
    axum::Extension(whois): axum::Extension<WhoIsIdentity>,
    Json(body): Json<ReassertRequest>,
) -> Response {
    let Some(raw_sid) = extract_sid_cookie(&headers) else {
        return json_error_response(StatusCode::UNAUTHORIZED, "missing session cookie");
    };
    let session = match state
        .registry
        .validate_session_cookie(&raw_sid, &whois.stable_node_id)
    {
        Ok(s) => s,
        Err(err) => return json_error_response(StatusCode::UNAUTHORIZED, &err.to_string()),
    };

    match body {
        ReassertRequest::Begin(_) => {
            let Some(cred_id) = state.registry.credential_for_device(&session.device_id) else {
                return json_error_response(StatusCode::UNAUTHORIZED, "device not found or revoked");
            };
            let ch = state.webauthn.begin_authentication(
                whois.stable_node_id,
                vec![cred_id],
                Some(session.device_id),
            );
            Json(ch).into_response()
        }
        ReassertRequest::Finish(payload) => {
            let (device, verified) = match state.webauthn.verify_authentication(
                &payload,
                &whois.stable_node_id,
                |cred_id| state.registry.find_device_by_cred_id(cred_id),
            ) {
                Ok(res) => res,
                Err(err) => {
                    return json_error_response(StatusCode::UNAUTHORIZED, &err.to_string());
                }
            };
            if verified.reassert_device_id.as_deref() != Some(session.device_id.as_str()) {
                return json_error_response(
                    StatusCode::UNAUTHORIZED,
                    "challenge was not issued for session reassertion",
                );
            }
            if device.device_id != session.device_id {
                return json_error_response(
                    StatusCode::FORBIDDEN,
                    "credential does not belong to current session device",
                );
            }
            match state.registry.reassert_session(
                &raw_sid,
                &device.device_id,
                &whois.stable_node_id,
                verified.sign_count,
            ) {
                Ok(updated) => Json(serde_json::json!({
                    "reasserted": true,
                    "deviceId": updated.device_id,
                    "sessionExpiresAtMs": updated.expires_at_unix_ms,
                }))
                .into_response(),
                Err(err) => json_error_response(StatusCode::UNAUTHORIZED, &err.to_string()),
            }
        }
    }
}

async fn logout(State(state): State<Arc<AuthWebState>>, headers: HeaderMap) -> Response {
    if let Some(raw_sid) = extract_sid_cookie(&headers) {
        state.registry.logout_session(&raw_sid);
    }
    let mut resp = Json(serde_json::json!({ "ok": true })).into_response();
    resp.headers_mut()
        .insert(header::SET_COOKIE, build_clear_cookie());
    resp
}

// === Authorized Business Surface (Surface B) ===

async fn issue_ws_ticket(
    State(state): State<Arc<AuthWebState>>,
    headers: HeaderMap,
    axum::Extension(whois): axum::Extension<WhoIsIdentity>,
) -> Response {
    let Some(raw_sid) = extract_sid_cookie(&headers) else {
        return json_error_response(StatusCode::UNAUTHORIZED, "missing session cookie");
    };
    match state
        .registry
        .issue_ws_ticket(&raw_sid, &whois.stable_node_id)
    {
        Ok(issued) => Json(issued).into_response(),
        Err(AuthzError::Unauthenticated | AuthzError::SessionExpired) => {
            json_error_response(StatusCode::UNAUTHORIZED, "unauthenticated or session expired")
        }
        Err(err) => json_error_response(StatusCode::FORBIDDEN, &err.to_string()),
    }
}

async fn ws_upgrade(
    State(state): State<Arc<AuthWebState>>,
    headers: HeaderMap,
    axum::Extension(whois): axum::Extension<WhoIsIdentity>,
    ws: WebSocketUpgrade,
) -> Response {
    // 1. Strict Origin check on WebSocket handshake (`docs/02 §3.2`).
    let expected_origin = state.config.network.expected_origin();
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if origin != expected_origin {
        return json_error_response(StatusCode::FORBIDDEN, "invalid WebSocket Origin");
    }

    // 2. Require valid `__Host-mlca_sid` session cookie.
    let Some(raw_sid) = extract_sid_cookie(&headers) else {
        return json_error_response(StatusCode::UNAUTHORIZED, "missing session cookie");
    };

    // 3. Parse `Sec-WebSocket-Protocol: mlca.v1, ticket.<ws_ticket>`.
    let Some(raw_ws_ticket) = extract_ws_ticket_from_subprotocols(&headers) else {
        return json_error_response(
            StatusCode::UNAUTHORIZED,
            "missing mlca.v1 or ticket.<ws_ticket> in Sec-WebSocket-Protocol",
        );
    };

    // 4. Atomic lock check: verify WhoIs, session liveness, burn single-use ws_ticket,
    // verify device not concurrently revoked, AND register ActiveConnection BEFORE returning 101!
    let conn_guard = match state.registry.consume_ws_ticket_and_register(
        &raw_sid,
        &raw_ws_ticket,
        &whois.stable_node_id,
    ) {
        Ok(guard) => guard,
        Err(AuthzError::Unauthenticated | AuthzError::SessionExpired | AuthzError::InvalidWsTicket) => {
            return json_error_response(StatusCode::UNAUTHORIZED, "invalid or expired ticket/session");
        }
        Err(err) => {
            return json_error_response(StatusCode::FORBIDDEN, &err.to_string());
        }
    };

    let handler = Arc::clone(&state.ws_handler);
    ws.protocols([WS_SUBPROTOCOL])
        .on_upgrade(move |socket| handler.handle_ws(conn_guard, socket))
}

/// Surface B authenticated sandboxed external plugin HTML view (`docs/05 §5` Row 4).
/// Enforces opaque origin via HTTP `CSP: ...; sandbox allow-scripts`, zero external network
/// (`connect-src 'none'`), `Cache-Control: no-store`, workspace `view` perm, and live SHA-256 double-check.
async fn serve_plugin_view(
    State(state): State<Arc<AuthWebState>>,
    AxumPath(plugin_id): AxumPath<String>,
    headers: HeaderMap,
    axum::Extension(whois): axum::Extension<WhoIsIdentity>,
) -> Response {
    let Some(ref provider) = state.plugin_views else {
        return json_error_response(
            StatusCode::NOT_FOUND,
            "external_third_party_plugins extension is disabled",
        );
    };
    let Some(raw_sid) = extract_sid_cookie(&headers) else {
        return json_error_response(StatusCode::UNAUTHORIZED, "missing session cookie");
    };
    let session = match state
        .registry
        .validate_session_cookie(&raw_sid, &whois.stable_node_id)
    {
        Ok(s) => s,
        Err(AuthzError::Unauthenticated | AuthzError::SessionExpired) => {
            return json_error_response(
                StatusCode::UNAUTHORIZED,
                "unauthenticated or session expired",
            );
        }
        Err(err) => return json_error_response(StatusCode::FORBIDDEN, &err.to_string()),
    };

    let Some(plugin_workspaces) = provider.allowed_workspaces(&plugin_id) else {
        return json_error_response(StatusCode::NOT_FOUND, "unknown plugin");
    };
    let has_view = session.perms.contains(&mlca_protocol::WorkspacePerm::View);
    let shares_workspace = plugin_workspaces
        .iter()
        .any(|ws| session.allowed_workspaces.iter().any(|allowed| allowed == ws));
    if !has_view || !shares_workspace {
        return json_error_response(
            StatusCode::FORBIDDEN,
            "device lacks view permission on any workspace bound to this plugin",
        );
    }

    match provider.load_verified_view_html(&plugin_id) {
        Ok(html) => {
            let mut resp = (StatusCode::OK, html).into_response();
            let h = resp.headers_mut();
            h.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
            h.insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-store, max-age=0"),
            );
            h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
            h.insert(
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            );
            h.insert(
                header::X_FRAME_OPTIONS,
                HeaderValue::from_static("SAMEORIGIN"),
            );
            h.insert(
                header::REFERRER_POLICY,
                HeaderValue::from_static("no-referrer"),
            );
            h.insert(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(provider.http_csp_header()),
            );
            resp
        }
        Err(PluginViewError::NotFound(msg) | PluginViewError::ViewNotDeclared(msg)) => {
            json_error_response(StatusCode::NOT_FOUND, &msg)
        }
        Err(PluginViewError::IntegrityFailed(msg)) => {
            json_error_response(StatusCode::CONFLICT, &msg)
        }
    }
}

fn extract_ws_ticket_from_subprotocols(headers: &HeaderMap) -> Option<String> {
    let mut has_mlca_v1 = false;
    let mut ticket: Option<String> = None;

    for value in headers.get_all(header::SEC_WEBSOCKET_PROTOCOL) {
        let Ok(raw) = value.to_str() else { continue };
        for token in raw.split(',') {
            let tok = token.trim();
            if tok == WS_SUBPROTOCOL {
                has_mlca_v1 = true;
            } else if let Some(rest) = tok.strip_prefix(WS_TICKET_SUBPROTOCOL_PREFIX) {
                if !rest.is_empty() && ticket.is_none() {
                    ticket = Some(rest.to_owned());
                } else {
                    return None; // duplicate or empty ticket token
                }
            }
        }
    }

    if has_mlca_v1 {
        ticket
    } else {
        None
    }
}

// === Stage 3 Independent Native Client Surface (`/v1/native/*`, `docs/02 §3.4`) ===

async fn native_auth_status(
    State(state): State<Arc<AuthWebState>>,
    headers: HeaderMap,
    axum::Extension(whois): axum::Extension<WhoIsIdentity>,
) -> Response {
    let Some(ref native_auth) = state.native_auth else {
        return json_error_response(
            StatusCode::NOT_FOUND,
            "native_app_client extension is disabled",
        );
    };
    if let Some(bearer) = extract_bearer_token(&headers) {
        if let Ok(info) = state
            .registry
            .validate_native_bearer(&bearer, &whois.stable_node_id)
        {
            return Json(NativeAuthStatusResponse {
                native_auth_enabled: true,
                authenticated: true,
                tailnet_fqdn: state.config.network.tailnet_fqdn.clone(),
                server_authority: native_auth.server_authority().to_owned(),
                device_id: Some(info.device_id),
                label: Some(info.label),
                session_expires_at_ms: Some(info.expires_at_unix_ms),
            })
            .into_response();
        }
    }
    Json(NativeAuthStatusResponse {
        native_auth_enabled: true,
        authenticated: false,
        tailnet_fqdn: state.config.network.tailnet_fqdn.clone(),
        server_authority: native_auth.server_authority().to_owned(),
        device_id: None,
        label: None,
        session_expires_at_ms: None,
    })
    .into_response()
}

async fn native_pair_begin(
    State(state): State<Arc<AuthWebState>>,
    axum::Extension(whois): axum::Extension<WhoIsIdentity>,
    Json(body): Json<NativePairBeginRequest>,
) -> Response {
    let Some(ref native_auth) = state.native_auth else {
        return json_error_response(
            StatusCode::NOT_FOUND,
            "native_app_client extension is disabled",
        );
    };
    let (pairing_id, label) = match state.registry.verify_native_pairing_code(&body.pairing_code) {
        Ok(res) => res,
        Err(AuthzError::NoActivePairing | AuthzError::PairingExpired) => {
            return json_error_response(StatusCode::FORBIDDEN, "no active native pairing window");
        }
        Err(AuthzError::AuthKindMismatch) => {
            return json_error_response(
                StatusCode::FORBIDDEN,
                "active pairing window is for browser WebAuthn; run `mlca pair --native` on host",
            );
        }
        Err(AuthzError::PairingLockedOut) => {
            return json_error_response(
                StatusCode::FORBIDDEN,
                "pairing code invalidated after 3 failed attempts",
            );
        }
        Err(_) => {
            return json_error_response(StatusCode::UNAUTHORIZED, "invalid pairing code");
        }
    };

    let resp = native_auth.begin_pair(pairing_id, label, whois.stable_node_id);
    Json(resp).into_response()
}

async fn native_pair_finish(
    State(state): State<Arc<AuthWebState>>,
    axum::Extension(whois): axum::Extension<WhoIsIdentity>,
    Json(body): Json<NativePairFinishRequest>,
) -> Response {
    let Some(ref native_auth) = state.native_auth else {
        return json_error_response(
            StatusCode::NOT_FOUND,
            "native_app_client extension is disabled",
        );
    };
    let verified = match native_auth.verify_pair(&body, &whois.stable_node_id) {
        Ok(v) => v,
        Err(err) => return json_error_response(StatusCode::UNAUTHORIZED, &err.to_string()),
    };

    let (access_token, info) = match state
        .registry
        .complete_native_pairing(&verified.pairing_id, verified.registration)
    {
        Ok(res) => res,
        Err(err) => return json_error_response(StatusCode::FORBIDDEN, &err.to_string()),
    };

    Json(NativeAuthSessionResponse {
        authenticated: true,
        device_id: info.device_id,
        label: info.label,
        access_token,
        session_expires_at_ms: info.expires_at_unix_ms,
    })
    .into_response()
}

async fn native_login_begin(
    State(state): State<Arc<AuthWebState>>,
    axum::Extension(whois): axum::Extension<WhoIsIdentity>,
    Json(body): Json<NativeLoginBeginRequest>,
) -> Response {
    let Some(ref native_auth) = state.native_auth else {
        return json_error_response(
            StatusCode::NOT_FOUND,
            "native_app_client extension is disabled",
        );
    };
    let Some(device) = state.registry.find_native_device(&body.device_id) else {
        return json_error_response(
            StatusCode::UNAUTHORIZED,
            "unknown or revoked native device",
        );
    };
    match native_auth.begin_login(&device, whois.stable_node_id) {
        Ok(resp) => Json(resp).into_response(),
        Err(err) => json_error_response(StatusCode::FORBIDDEN, &err.to_string()),
    }
}

async fn native_login_finish(
    State(state): State<Arc<AuthWebState>>,
    axum::Extension(whois): axum::Extension<WhoIsIdentity>,
    Json(body): Json<NativeLoginFinishRequest>,
) -> Response {
    let Some(ref native_auth) = state.native_auth else {
        return json_error_response(
            StatusCode::NOT_FOUND,
            "native_app_client extension is disabled",
        );
    };
    let Some(device) = state.registry.find_native_device(&body.device_id) else {
        return json_error_response(
            StatusCode::UNAUTHORIZED,
            "unknown or revoked native device",
        );
    };
    let verified = match native_auth.verify_login(&body, &whois.stable_node_id, &device) {
        Ok(v) => v,
        Err(err) => return json_error_response(StatusCode::UNAUTHORIZED, &err.to_string()),
    };
    let (access_token, info) = match state.registry.complete_native_login(
        &verified.device_id,
        &whois.stable_node_id,
        verified.sign_count,
    ) {
        Ok(res) => res,
        Err(err) => return json_error_response(StatusCode::FORBIDDEN, &err.to_string()),
    };
    Json(NativeAuthSessionResponse {
        authenticated: true,
        device_id: info.device_id,
        label: info.label,
        access_token,
        session_expires_at_ms: info.expires_at_unix_ms,
    })
    .into_response()
}

async fn native_renew_begin(
    State(state): State<Arc<AuthWebState>>,
    headers: HeaderMap,
    axum::Extension(whois): axum::Extension<WhoIsIdentity>,
) -> Response {
    let Some(ref native_auth) = state.native_auth else {
        return json_error_response(
            StatusCode::NOT_FOUND,
            "native_app_client extension is disabled",
        );
    };
    let Some(bearer) = extract_bearer_token(&headers) else {
        return json_error_response(StatusCode::UNAUTHORIZED, "missing Authorization Bearer token");
    };
    let session = match state
        .registry
        .validate_native_bearer(&bearer, &whois.stable_node_id)
    {
        Ok(s) => s,
        Err(err) => return json_error_response(StatusCode::UNAUTHORIZED, &err.to_string()),
    };
    let Some(device) = state.registry.find_native_device(&session.device_id) else {
        return json_error_response(StatusCode::UNAUTHORIZED, "native device revoked or missing");
    };
    match native_auth.begin_renew(&device, session.sid_hash, whois.stable_node_id) {
        Ok(resp) => Json(resp).into_response(),
        Err(err) => json_error_response(StatusCode::FORBIDDEN, &err.to_string()),
    }
}

async fn native_renew_finish(
    State(state): State<Arc<AuthWebState>>,
    headers: HeaderMap,
    axum::Extension(whois): axum::Extension<WhoIsIdentity>,
    Json(body): Json<NativeRenewFinishRequest>,
) -> Response {
    let Some(ref native_auth) = state.native_auth else {
        return json_error_response(
            StatusCode::NOT_FOUND,
            "native_app_client extension is disabled",
        );
    };
    let Some(bearer) = extract_bearer_token(&headers) else {
        return json_error_response(StatusCode::UNAUTHORIZED, "missing Authorization Bearer token");
    };
    let session = match state
        .registry
        .validate_native_bearer(&bearer, &whois.stable_node_id)
    {
        Ok(s) => s,
        Err(err) => return json_error_response(StatusCode::UNAUTHORIZED, &err.to_string()),
    };
    let Some(device) = state.registry.find_native_device(&session.device_id) else {
        return json_error_response(StatusCode::UNAUTHORIZED, "native device revoked or missing");
    };
    let verified = match native_auth.verify_renew(
        &body,
        &whois.stable_node_id,
        session.sid_hash,
        &device,
    ) {
        Ok(v) => v,
        Err(err) => return json_error_response(StatusCode::UNAUTHORIZED, &err.to_string()),
    };
    match state.registry.renew_native_session(
        &bearer,
        &verified.device_id,
        &whois.stable_node_id,
        verified.sign_count,
    ) {
        Ok(updated) => Json(NativeRenewFinishResponse {
            renewed: true,
            device_id: updated.device_id,
            session_expires_at_ms: updated.expires_at_unix_ms,
        })
        .into_response(),
        Err(err) => json_error_response(StatusCode::UNAUTHORIZED, &err.to_string()),
    }
}

async fn native_logout(
    State(state): State<Arc<AuthWebState>>,
    headers: HeaderMap,
    axum::Extension(whois): axum::Extension<WhoIsIdentity>,
) -> Response {
    let Some(bearer) = extract_bearer_token(&headers) else {
        return json_error_response(StatusCode::UNAUTHORIZED, "missing Authorization Bearer token");
    };
    let _ = state
        .registry
        .logout_native_session(&bearer, &whois.stable_node_id);
    Json(serde_json::json!({ "ok": true })).into_response()
}

async fn native_issue_ws_ticket(
    State(state): State<Arc<AuthWebState>>,
    headers: HeaderMap,
    axum::Extension(whois): axum::Extension<WhoIsIdentity>,
) -> Response {
    let Some(bearer) = extract_bearer_token(&headers) else {
        return json_error_response(StatusCode::UNAUTHORIZED, "missing Authorization Bearer token");
    };
    match state
        .registry
        .issue_native_ws_ticket(&bearer, &whois.stable_node_id)
    {
        Ok(issued) => Json(NativeWsTicketResponse {
            ws_ticket: issued.ws_ticket,
            ttl_secs: issued.ttl_secs,
        })
        .into_response(),
        Err(AuthzError::Unauthenticated | AuthzError::SessionExpired) => {
            json_error_response(StatusCode::UNAUTHORIZED, "unauthenticated or session expired")
        }
        Err(err) => json_error_response(StatusCode::FORBIDDEN, &err.to_string()),
    }
}

async fn native_ws_upgrade(
    State(state): State<Arc<AuthWebState>>,
    headers: HeaderMap,
    axum::Extension(whois): axum::Extension<WhoIsIdentity>,
    ws: WebSocketUpgrade,
) -> Response {
    if state.native_auth.is_none() {
        return json_error_response(
            StatusCode::NOT_FOUND,
            "native_app_client extension is disabled",
        );
    }
    let Some(bearer) = extract_bearer_token(&headers) else {
        return json_error_response(StatusCode::UNAUTHORIZED, "missing Authorization Bearer token");
    };
    if !has_mlca_ws_subprotocol(&headers) {
        return json_error_response(
            StatusCode::UNAUTHORIZED,
            "missing mlca.v1 in Sec-WebSocket-Protocol",
        );
    }
    let Some(raw_ticket) = headers
        .get(NATIVE_WS_TICKET_HEADER_NAME)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return json_error_response(
            StatusCode::UNAUTHORIZED,
            "missing X-MLCA-Native-Ws-Ticket header",
        );
    };

    let conn_guard = match state.registry.consume_native_ws_ticket_and_register(
        &bearer,
        raw_ticket,
        &whois.stable_node_id,
    ) {
        Ok(guard) => guard,
        Err(
            AuthzError::Unauthenticated | AuthzError::SessionExpired | AuthzError::InvalidWsTicket,
        ) => {
            return json_error_response(
                StatusCode::UNAUTHORIZED,
                "invalid or expired native ticket/session",
            );
        }
        Err(err) => return json_error_response(StatusCode::FORBIDDEN, &err.to_string()),
    };

    let handler = Arc::clone(&state.ws_handler);
    ws.protocols([WS_SUBPROTOCOL])
        .on_upgrade(move |socket| handler.handle_ws(conn_guard, socket))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tailscale::MockTailscaleClient;
    use crate::webauthn::{SoftwareAuthenticator, SoftwareKeyAlgorithm};
    use axum::body::Body;
    use mlca_authz::{Catalog, PairingRequest};
    use mlca_protocol::WorkspacePerm;
    use tempfile::tempdir;
    use tower::ServiceExt;

    struct NoopWsHandler;
    impl WsUpgradeHandler for NoopWsHandler {
        fn handle_ws(&self, _conn: ActiveConnectionGuard, _socket: WebSocket) -> BoxWsFuture {
            Box::pin(async {})
        }
    }

    fn build_test_app() -> (
        Router,
        Arc<AuthWebState>,
        Arc<MockTailscaleClient>,
        tempfile::TempDir,
    ) {
        let dir = tempdir().unwrap();
        let raw_cfg = r#"
[security]
session_idle_ttl_secs = 60
session_abs_ttl_secs = 120

[network]
listen_port = 8443
tailnet_fqdn = "host.tailnet.ts.net"
tls_cert_path = "/tmp/cert.pem"
tls_key_path = "/tmp/key.pem"

[[workspaces]]
id = "mlca-main"
display_name = "Main Repo"
kind = "wsl2"
distro = "Ubuntu-24.04"
wsl_user = "dev"
cwd = "/home/dev/mlca"

[[tools]]
id = "codex-wsl"
display_name = "Codex"
family = "codex"
program = "/usr/bin/codex"
allowed_workspaces = ["mlca-main"]
"#;
        let cfg = Arc::new(MlcaConfig::parse_and_validate(raw_cfg).unwrap());
        let catalog = Catalog::from_config(&cfg);
        let registry = UnifiedAuthRegistry::load_or_create(
            catalog,
            dir.path().join("devices.json"),
            cfg.security.session_idle_ttl_secs,
            cfg.security.session_abs_ttl_secs,
        )
        .unwrap();
        let mock_ts = Arc::new(MockTailscaleClient::new("user-1", "alice@example.com"));
        mock_ts.set_default_identity(WhoIsIdentity {
            stable_node_id: "node-iphone".into(),
            user_id: "user-1".into(),
            login_name: "alice@example.com".into(),
        });
        let webauthn = Arc::new(WebAuthnService::new(
            cfg.network.tailnet_fqdn.clone(),
            cfg.network.expected_origin(),
        ));
        let state = Arc::new(AuthWebState {
            config: cfg,
            registry,
            tailscale: mock_ts.clone(),
            webauthn,
            assets: Arc::new(StaticAssetStore::new()),
            ws_handler: Arc::new(NoopWsHandler),
            plugin_views: None,
            native_auth: None,
        });
        let router = build_router(Arc::clone(&state));
        (router, state, mock_ts, dir)
    }

    fn req_with_peer(builder: axum::http::request::Builder, body: Body) -> Request {
        let mut req = builder.body(body).unwrap();
        req.extensions_mut()
            .insert(ConnectInfo("100.64.0.2:50000".parse::<SocketAddr>().unwrap()));
        req
    }

    #[tokio::test]
    async fn unpaired_node_gets_shell_but_blocked_from_business_surface() {
        let (app, _state, _ts, _dir) = build_test_app();

        // Surface A: GET / succeeds and leaks zero workspace info + has Cache-Control: no-store
        let resp = app
            .clone()
            .oneshot(req_with_peer(Request::builder().uri("/"), Body::empty()))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp
            .headers()
            .get(header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("no-store"));
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(!html.contains("mlca-main"));

        // Surface B: POST /v1/auth/ws-ticket MUST fail with 401 when unauthenticated
        let resp = app
            .clone()
            .oneshot(req_with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/auth/ws-ticket")
                    .header(header::ORIGIN, "https://host.tailnet.ts.net:8443")
                    .header(CSRF_HEADER_NAME, CSRF_HEADER_VALUE),
                Body::empty(),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // Surface A CSRF enforcement: POST without X-MLCA-CSRF fails with 403
        let resp = app
            .oneshot(req_with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/auth/login/begin")
                    .header(header::ORIGIN, "https://host.tailnet.ts.net:8443"),
                Body::empty(),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn full_webauthn_pair_and_ws_ticket_flow() {
        let (app, state, _ts, _dir) = build_test_app();
        let pair_info = state
            .registry
            .start_pairing(PairingRequest {
                label: "TestPhone".into(),
                allowed_workspaces: vec!["mlca-main".into()],
                perms: vec![WorkspacePerm::View, WorkspacePerm::Write],
                replace_device_id: None,
            })
            .unwrap();

        // 1. pair/begin
        let resp = app
            .clone()
            .oneshot(req_with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/auth/pair/begin")
                    .header(header::ORIGIN, "https://host.tailnet.ts.net:8443")
                    .header(CSRF_HEADER_NAME, CSRF_HEADER_VALUE)
                    .header(header::CONTENT_TYPE, "application/json"),
                Body::from(
                    serde_json::json!({ "pairingCode": pair_info.pairing_code }).to_string(),
                ),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        let begin_json: serde_json::Value = serde_json::from_slice(&body).unwrap();

        // 2. Sign attestation with real ES256 authenticator and POST pair/finish
        let mut auth = SoftwareAuthenticator::generate(
            SoftwareKeyAlgorithm::Es256,
            "host.tailnet.ts.net",
            "https://host.tailnet.ts.net:8443",
        );
        let finish_body = auth.make_registration_json(
            begin_json["challengeId"].as_str().unwrap(),
            begin_json["publicKey"]["challenge"].as_str().unwrap(),
        );
        let resp = app
            .clone()
            .oneshot(req_with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/auth/pair/finish")
                    .header(header::ORIGIN, "https://host.tailnet.ts.net:8443")
                    .header(CSRF_HEADER_NAME, CSRF_HEADER_VALUE)
                    .header(header::CONTENT_TYPE, "application/json"),
                Body::from(finish_body.to_string()),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let set_cookie = resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert!(set_cookie.starts_with("__Host-mlca_sid="));
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Strict"));
        assert!(!set_cookie.contains("Max-Age"));
        assert!(!set_cookie.contains("Expires"));
        let cookie_pair = set_cookie.split(';').next().unwrap().to_owned();

        // 3. Issue ws-ticket
        let resp = app
            .clone()
            .oneshot(req_with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/auth/ws-ticket")
                    .header(header::ORIGIN, "https://host.tailnet.ts.net:8443")
                    .header(CSRF_HEADER_NAME, CSRF_HEADER_VALUE)
                    .header(header::COOKIE, &cookie_pair),
                Body::empty(),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        let ticket_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(ticket_json["ttlSecs"], 15);
        assert!(!ticket_json["wsTicket"].as_str().unwrap().is_empty());

        // 4. Logout invalidates cookie immediately
        let resp = app
            .clone()
            .oneshot(req_with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/auth/logout")
                    .header(header::ORIGIN, "https://host.tailnet.ts.net:8443")
                    .header(CSRF_HEADER_NAME, CSRF_HEADER_VALUE)
                    .header(header::COOKIE, &cookie_pair),
                Body::empty(),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Old cookie can no longer mint ws-ticket
        let resp = app
            .oneshot(req_with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/auth/ws-ticket")
                    .header(header::ORIGIN, "https://host.tailnet.ts.net:8443")
                    .header(CSRF_HEADER_NAME, CSRF_HEADER_VALUE)
                    .header(header::COOKIE, &cookie_pair),
                Body::empty(),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn pair_login_and_reassert_reject_assertions_without_uv() {
        let (app, state, _ts, _dir) = build_test_app();
        let pair_info = state
            .registry
            .start_pairing(PairingRequest {
                label: "TestPhone".into(),
                allowed_workspaces: vec!["mlca-main".into()],
                perms: vec![WorkspacePerm::View, WorkspacePerm::Write],
                replace_device_id: None,
            })
            .unwrap();

        let begin_pair = app
            .clone()
            .oneshot(req_with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/auth/pair/begin")
                    .header(header::ORIGIN, "https://host.tailnet.ts.net:8443")
                    .header(CSRF_HEADER_NAME, CSRF_HEADER_VALUE)
                    .header(header::CONTENT_TYPE, "application/json"),
                Body::from(
                    serde_json::json!({ "pairingCode": pair_info.pairing_code }).to_string(),
                ),
            ))
            .await
            .unwrap();
        assert_eq!(begin_pair.status(), StatusCode::OK);
        let begin_pair_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(begin_pair.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();

        let mut auth = SoftwareAuthenticator::generate(
            SoftwareKeyAlgorithm::EdDsa,
            "host.tailnet.ts.net",
            "https://host.tailnet.ts.net:8443",
        );
        // Registration with UP | AT only (UV=0) MUST fail with 401
        let bad_reg = auth.make_registration_json_with_flags(
            begin_pair_json["challengeId"].as_str().unwrap(),
            begin_pair_json["publicKey"]["challenge"].as_str().unwrap(),
            0x01 | 0x40,
        );
        let resp = app
            .clone()
            .oneshot(req_with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/auth/pair/finish")
                    .header(header::ORIGIN, "https://host.tailnet.ts.net:8443")
                    .header(CSRF_HEADER_NAME, CSRF_HEADER_VALUE)
                    .header(header::CONTENT_TYPE, "application/json"),
                Body::from(bad_reg.to_string()),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // Complete valid registration with UV=1
        let begin_pair2 = app
            .clone()
            .oneshot(req_with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/auth/pair/begin")
                    .header(header::ORIGIN, "https://host.tailnet.ts.net:8443")
                    .header(CSRF_HEADER_NAME, CSRF_HEADER_VALUE)
                    .header(header::CONTENT_TYPE, "application/json"),
                Body::from(
                    serde_json::json!({ "pairingCode": pair_info.pairing_code }).to_string(),
                ),
            ))
            .await
            .unwrap();
        assert_eq!(begin_pair2.status(), StatusCode::OK);
        let begin_pair2_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(begin_pair2.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let good_reg = auth.make_registration_json(
            begin_pair2_json["challengeId"].as_str().unwrap(),
            begin_pair2_json["publicKey"]["challenge"].as_str().unwrap(),
        );
        let reg_ok = app
            .clone()
            .oneshot(req_with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/auth/pair/finish")
                    .header(header::ORIGIN, "https://host.tailnet.ts.net:8443")
                    .header(CSRF_HEADER_NAME, CSRF_HEADER_VALUE)
                    .header(header::CONTENT_TYPE, "application/json"),
                Body::from(good_reg.to_string()),
            ))
            .await
            .unwrap();
        assert_eq!(reg_ok.status(), StatusCode::OK);
        let cookie_pair = reg_ok
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();

        // Login with UP only (UV=0) MUST fail with 401
        let login_begin = app
            .clone()
            .oneshot(req_with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/auth/login/begin")
                    .header(header::ORIGIN, "https://host.tailnet.ts.net:8443")
                    .header(CSRF_HEADER_NAME, CSRF_HEADER_VALUE),
                Body::empty(),
            ))
            .await
            .unwrap();
        assert_eq!(login_begin.status(), StatusCode::OK);
        let login_begin_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(login_begin.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let bad_login = auth.make_assertion_json_with_flags(
            login_begin_json["challengeId"].as_str().unwrap(),
            login_begin_json["publicKey"]["challenge"].as_str().unwrap(),
            0x01,
        );
        let resp = app
            .clone()
            .oneshot(req_with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/auth/login/finish")
                    .header(header::ORIGIN, "https://host.tailnet.ts.net:8443")
                    .header(CSRF_HEADER_NAME, CSRF_HEADER_VALUE)
                    .header(header::CONTENT_TYPE, "application/json"),
                Body::from(bad_login.to_string()),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // Reassert with UP only (UV=0) MUST fail with 401
        let reassert_begin = app
            .clone()
            .oneshot(req_with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/auth/reassert")
                    .header(header::ORIGIN, "https://host.tailnet.ts.net:8443")
                    .header(CSRF_HEADER_NAME, CSRF_HEADER_VALUE)
                    .header(header::COOKIE, &cookie_pair)
                    .header(header::CONTENT_TYPE, "application/json"),
                Body::from("{}"),
            ))
            .await
            .unwrap();
        assert_eq!(reassert_begin.status(), StatusCode::OK);
        let reassert_begin_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(reassert_begin.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let bad_reassert = auth.make_assertion_json_with_flags(
            reassert_begin_json["challengeId"].as_str().unwrap(),
            reassert_begin_json["publicKey"]["challenge"].as_str().unwrap(),
            0x01,
        );
        let resp = app
            .oneshot(req_with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/auth/reassert")
                    .header(header::ORIGIN, "https://host.tailnet.ts.net:8443")
                    .header(CSRF_HEADER_NAME, CSRF_HEADER_VALUE)
                    .header(header::COOKIE, &cookie_pair)
                    .header(header::CONTENT_TYPE, "application/json"),
                Body::from(bad_reassert.to_string()),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn reassert_narrows_allow_credentials_and_separates_challenge_purposes() {
        let (app, state, _mock_ts, _tmp) = build_test_app();

        // Pair TWO distinct devices (e.g. Safari + Chrome) on the SAME Tailscale node (`node-iphone`)
        let mut cookies = Vec::new();
        let mut auths = Vec::new();
        for label in ["BrowserA", "BrowserB"] {
            let pair = state
                .registry
                .start_pairing(PairingRequest {
                    label: label.into(),
                    allowed_workspaces: vec!["mlca-main".into()],
                    perms: vec![WorkspacePerm::View],
                    replace_device_id: None,
                })
                .unwrap();
            let begin = app
                .clone()
                .oneshot(req_with_peer(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/v1/auth/pair/begin")
                        .header(header::ORIGIN, "https://host.tailnet.ts.net:8443")
                        .header(CSRF_HEADER_NAME, CSRF_HEADER_VALUE)
                        .header(header::CONTENT_TYPE, "application/json"),
                    Body::from(serde_json::json!({ "pairingCode": pair.pairing_code }).to_string()),
                ))
                .await
                .unwrap();
            let begin_v: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(begin.into_body(), 64 * 1024)
                    .await
                    .unwrap(),
            )
            .unwrap();
            let mut auth = SoftwareAuthenticator::generate(
                SoftwareKeyAlgorithm::Es256,
                "host.tailnet.ts.net",
                "https://host.tailnet.ts.net:8443",
            );
            let reg = auth.make_registration_json(
                begin_v["challengeId"].as_str().unwrap(),
                begin_v["publicKey"]["challenge"].as_str().unwrap(),
            );
            let finish = app
                .clone()
                .oneshot(req_with_peer(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/v1/auth/pair/finish")
                        .header(header::ORIGIN, "https://host.tailnet.ts.net:8443")
                        .header(CSRF_HEADER_NAME, CSRF_HEADER_VALUE)
                        .header(header::CONTENT_TYPE, "application/json"),
                    Body::from(reg.to_string()),
                ))
                .await
                .unwrap();
            assert_eq!(finish.status(), StatusCode::OK);
            let cookie = finish
                .headers()
                .get(header::SET_COOKIE)
                .unwrap()
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_owned();
            cookies.push(cookie);
            auths.push(auth);
        }

        // 1. `/v1/auth/login/begin` returns BOTH credentials bound to the node (2),
        //    whereas `/v1/auth/reassert` MUST narrow `allowCredentials` to ONLY BrowserA's single credential (1)!
        let login_begin = app
            .clone()
            .oneshot(req_with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/auth/login/begin")
                    .header(header::ORIGIN, "https://host.tailnet.ts.net:8443")
                    .header(CSRF_HEADER_NAME, CSRF_HEADER_VALUE),
                Body::empty(),
            ))
            .await
            .unwrap();
        let login_v: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(login_begin.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(login_v["publicKey"]["allowCredentials"].as_array().unwrap().len(), 2);

        let reassert_begin = app
            .clone()
            .oneshot(req_with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/auth/reassert")
                    .header(header::ORIGIN, "https://host.tailnet.ts.net:8443")
                    .header(CSRF_HEADER_NAME, CSRF_HEADER_VALUE)
                    .header(header::COOKIE, &cookies[0])
                    .header(header::CONTENT_TYPE, "application/json"),
                Body::from("{}"),
            ))
            .await
            .unwrap();
        assert_eq!(reassert_begin.status(), StatusCode::OK);
        let reassert_v: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(reassert_begin.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            reassert_v["publicKey"]["allowCredentials"].as_array().unwrap().len(),
            1,
            "reassert must restrict allowCredentials to only the current session's device"
        );

        // 2. Submitting a login challenge to `/v1/auth/reassert` MUST fail (401)
        let login_for_reassert = auths[0].make_assertion_json(
            login_v["challengeId"].as_str().unwrap(),
            login_v["publicKey"]["challenge"].as_str().unwrap(),
        );
        let cross_resp1 = app
            .clone()
            .oneshot(req_with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/auth/reassert")
                    .header(header::ORIGIN, "https://host.tailnet.ts.net:8443")
                    .header(CSRF_HEADER_NAME, CSRF_HEADER_VALUE)
                    .header(header::COOKIE, &cookies[0])
                    .header(header::CONTENT_TYPE, "application/json"),
                Body::from(login_for_reassert.to_string()),
            ))
            .await
            .unwrap();
        assert_eq!(cross_resp1.status(), StatusCode::UNAUTHORIZED);

        // 3. Submitting a reassert challenge to `/v1/auth/login/finish` MUST fail (401)
        let reassert_for_login = auths[0].make_assertion_json(
            reassert_v["challengeId"].as_str().unwrap(),
            reassert_v["publicKey"]["challenge"].as_str().unwrap(),
        );
        let cross_resp2 = app
            .oneshot(req_with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/auth/login/finish")
                    .header(header::ORIGIN, "https://host.tailnet.ts.net:8443")
                    .header(CSRF_HEADER_NAME, CSRF_HEADER_VALUE)
                    .header(header::CONTENT_TYPE, "application/json"),
                Body::from(reassert_for_login.to_string()),
            ))
            .await
            .unwrap();
        assert_eq!(cross_resp2.status(), StatusCode::UNAUTHORIZED);
    }
}
