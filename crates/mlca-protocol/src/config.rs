use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const DEFAULT_SESSION_IDLE_TTL_SECS: u64 = 7200;
pub const DEFAULT_SESSION_ABS_TTL_SECS: u64 = 43200;
pub const DEFAULT_LISTEN_PORT: u16 = 8443;
pub const DEFAULT_MEMORY_RING_BUFFER_BYTES: usize = 2 * 1024 * 1024;
pub const MIN_MEMORY_RING_BUFFER_BYTES: usize = 64 * 1024;
pub const MAX_MEMORY_RING_BUFFER_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_BROWSER_IDLE_CLEAR_SECS: u64 = 120;
pub const DEFAULT_TRANSCRIPT_MAX_READ_BYTES: usize = 256 * 1024;
pub const MIN_TRANSCRIPT_MAX_READ_BYTES: usize = 1024;
pub const MAX_TRANSCRIPT_MAX_READ_BYTES: usize = 2 * 1024 * 1024;
pub const DEFAULT_WINDOW_MAX_FRAME_BYTES: usize = 1024 * 1024;
pub const MIN_WINDOW_MAX_FRAME_BYTES: usize = 4096;
pub const MAX_WINDOW_MAX_FRAME_BYTES: usize = 2 * 1024 * 1024;
pub const DEFAULT_NATIVE_CHALLENGE_TTL_SECS: u64 = 60;
pub const MIN_NATIVE_CHALLENGE_TTL_SECS: u64 = 10;
pub const MAX_NATIVE_CHALLENGE_TTL_SECS: u64 = 300;

/// Workspace-scoped permission roles (`docs/02 §4.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkspacePerm {
    View,
    Write,
    Manage,
}

impl WorkspacePerm {
    pub fn parse_csv(input: &str) -> Result<Vec<Self>, ConfigError> {
        let mut set = Vec::new();
        for part in input.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let perm = match trimmed {
                "view" => Self::View,
                "write" => Self::Write,
                "manage" => Self::Manage,
                other => {
                    return Err(ConfigError::InvalidValue {
                        field: "perms".into(),
                        reason: format!("unknown permission '{other}', expected view|write|manage"),
                    });
                }
            };
            if !set.contains(&perm) {
                set.push(perm);
            }
        }
        if set.is_empty() {
            return Err(ConfigError::InvalidValue {
                field: "perms".into(),
                reason: "at least one permission must be specified".into(),
            });
        }
        // `write` and `manage` implicitly include `view` (`docs/02 §4.1`).
        if (set.contains(&Self::Write) || set.contains(&Self::Manage))
            && !set.contains(&Self::View)
        {
            set.push(Self::View);
        }
        set.sort();
        Ok(set)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::View => "view",
            Self::Write => "write",
            Self::Manage => "manage",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ToolFamily {
    Codex,
    ClaudeCode,
    Antigravity,
    Dsh,
    Custom,
}

impl ToolFamily {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::ClaudeCode => "claude-code",
            Self::Antigravity => "antigravity",
            Self::Dsh => "dsh",
            Self::Custom => "custom",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkspaceKind {
    Wsl2,
    Local,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlcaConfig {
    #[serde(default)]
    pub security: SecurityConfig,
    pub network: NetworkConfig,
    #[serde(default)]
    pub privacy: PrivacyConfig,
    #[serde(default)]
    pub hygiene: HygieneConfig,
    #[serde(default)]
    pub workspaces: Vec<WorkspaceConfig>,
    #[serde(default)]
    pub tools: Vec<ToolConfig>,
    #[serde(default)]
    pub plugins: Vec<ExternalPluginConfig>,
    #[serde(default)]
    pub extensions: ExtensionsConfig,
    #[serde(default)]
    pub notification: NotificationConfig,
    #[serde(default)]
    pub transcript_adapter: TranscriptAdapterConfig,
    #[serde(default)]
    pub dsh_web: DshWebBridgeConfig,
    #[serde(default)]
    pub window_preview: SingleWindowPreviewConfig,
    #[serde(default)]
    pub native_client: NativeClientConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityConfig {
    #[serde(default = "default_true")]
    pub refuse_privileged_execution: bool,
    #[serde(default = "default_idle_ttl")]
    pub session_idle_ttl_secs: u64,
    #[serde(default = "default_abs_ttl")]
    pub session_abs_ttl_secs: u64,
    /// Optional state directory for trusted device registry and local Admin IPC socket/pipe.
    #[serde(default)]
    pub data_dir: Option<PathBuf>,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            refuse_privileged_execution: true,
            session_idle_ttl_secs: DEFAULT_SESSION_IDLE_TTL_SECS,
            session_abs_ttl_secs: DEFAULT_SESSION_ABS_TTL_SECS,
            data_dir: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    #[serde(default = "default_listen_port")]
    pub listen_port: u16,
    pub tailnet_fqdn: String,
    pub tls_cert_path: PathBuf,
    pub tls_key_path: PathBuf,
    #[serde(default)]
    pub allowed_tailscale_users: Vec<String>,
}

impl NetworkConfig {
    /// Expected strict `Origin` header value (`docs/02 §3.1`).
    pub fn expected_origin(&self) -> String {
        if self.listen_port == 443 {
            format!("https://{}", self.tailnet_fqdn)
        } else {
            format!("https://{}:{}", self.tailnet_fqdn, self.listen_port)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivacyConfig {
    #[serde(default = "default_ring_buffer_bytes")]
    pub memory_ring_buffer_bytes: usize,
    #[serde(default = "default_browser_idle_clear_secs")]
    pub browser_idle_clear_secs: u64,
}

impl Default for PrivacyConfig {
    fn default() -> Self {
        Self {
            memory_ring_buffer_bytes: DEFAULT_MEMORY_RING_BUFFER_BYTES,
            browser_idle_clear_secs: DEFAULT_BROWSER_IDLE_CLEAR_SECS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HygieneConfig {
    #[serde(default = "default_true")]
    pub warn_on_tailscale_exit_node: bool,
}

impl Default for HygieneConfig {
    fn default() -> Self {
        Self {
            warn_on_tailscale_exit_node: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceConfig {
    pub id: String,
    pub display_name: String,
    pub kind: WorkspaceKind,
    #[serde(default)]
    pub distro: Option<String>,
    #[serde(default)]
    pub wsl_user: Option<String>,
    pub cwd: String,
}

impl WorkspaceConfig {
    pub fn environment_label(&self) -> String {
        match self.kind {
            WorkspaceKind::Wsl2 => format!(
                "wsl2:{} (user: {})",
                self.distro.as_deref().unwrap_or("unknown"),
                self.wsl_user.as_deref().unwrap_or("unknown")
            ),
            WorkspaceKind::Local => "local".to_owned(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolConfig {
    pub id: String,
    pub display_name: String,
    pub family: ToolFamily,
    pub program: String,
    #[serde(default)]
    pub args: Vec<String>,
    pub allowed_workspaces: Vec<String>,
}

/// Host pre-registered Stage 3 Gate-3 external sandboxed plugin (`docs/05 §5`).
/// Binary & optional sandboxed view HTML are SHA-256 pinned in `config.toml` and double-checked
/// at daemon startup and immediately before every invocation (anti-TOCTOU).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalPluginConfig {
    pub id: String,
    pub manifest_path: PathBuf,
    /// Required 64-char lowercase hex SHA-256 digest of the plugin executable binary.
    pub binary_sha256: String,
    /// Optional 64-char lowercase hex SHA-256 digest of the plugin's sandboxed HTML view
    /// (required whenever `plugin.toml` declares `view_html`).
    #[serde(default)]
    pub view_html_sha256: Option<String>,
    /// Pre-registered `kind = "local"` workspace IDs allowed to invoke this plugin (`wsl2` rejected).
    pub allowed_workspaces: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionsConfig {
    #[serde(default)]
    pub readonly_transcript_adapter: bool,
    #[serde(default)]
    pub status_only_notification: bool,
    #[serde(default)]
    pub dsh_official_web_forward: bool,
    #[serde(default)]
    pub single_window_preview: bool,
    #[serde(default)]
    pub external_third_party_plugins: bool,
    #[serde(default)]
    pub native_app_client: bool,
}

/// Optional configuration for Stage 3 independent native client authn (`docs/02 §3.4`, `docs/06 §1`).
/// Cold zero-overhead when `extensions.native_app_client = false`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeClientConfig {
    /// Optional tighter idle sliding TTL override for native bearer sessions (<= security.session_idle_ttl_secs).
    #[serde(default)]
    pub token_idle_ttl_secs: Option<u64>,
    /// Optional tighter absolute TTL override for native bearer sessions (<= security.session_abs_ttl_secs).
    #[serde(default)]
    pub token_abs_ttl_secs: Option<u64>,
    /// Single-use PoP challenge TTL in seconds (10..=300, default 60).
    #[serde(default = "default_native_challenge_ttl_secs")]
    pub challenge_ttl_secs: u64,
}

impl Default for NativeClientConfig {
    fn default() -> Self {
        Self {
            token_idle_ttl_secs: None,
            token_abs_ttl_secs: None,
            challenge_ttl_secs: DEFAULT_NATIVE_CHALLENGE_TTL_SECS,
        }
    }
}

/// Optional configuration for Stage 3 Gate-1 `status_only_notification` (`docs/05 §4`).
/// Cold zero-overhead when `extensions.status_only_notification = false`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationConfig {
    /// Strict `https://` endpoint URL (Webhook / Ntfy) required when `status_only_notification = true`.
    #[serde(default)]
    pub webhook_url: Option<String>,
}

/// Optional configuration for Stage 3 Gate-1 `readonly_transcript_adapter` (`docs/05 §3.2`).
/// Cold zero-overhead when `extensions.readonly_transcript_adapter = false`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TranscriptAdapterConfig {
    #[serde(default = "default_transcript_max_read_bytes")]
    pub max_read_bytes: usize,
}

impl Default for TranscriptAdapterConfig {
    fn default() -> Self {
        Self {
            max_read_bytes: DEFAULT_TRANSCRIPT_MAX_READ_BYTES,
        }
    }
}

/// Optional configuration for Stage 3 Gate-2A `dsh_official_web_forward` (`docs/04 §4.1`, `docs/05 §2`).
/// Enforces a completely separate HTTPS Web Origin (`listen_port != network.listen_port`) and
/// strict host-loopback upstream (`127.0.0.1:<port>` or `[::1]:<port>`), preserving upstream DSH auth.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DshWebBridgeConfig {
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub upstream_addr: Option<String>,
}

impl DshWebBridgeConfig {
    pub fn expected_origin(&self, tailnet_fqdn: &str) -> Option<String> {
        let port = self.listen_port?;
        if port == 443 {
            Some(format!("https://{tailnet_fqdn}"))
        } else {
            Some(format!("https://{tailnet_fqdn}:{port}"))
        }
    }
}

/// Optional configuration for Stage 3 Gate-2B `single_window_preview` (`docs/04 §4.3`, `docs/05 §2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SingleWindowPreviewConfig {
    #[serde(default = "default_window_max_frame_bytes")]
    pub max_frame_bytes: usize,
}

impl Default for SingleWindowPreviewConfig {
    fn default() -> Self {
        Self {
            max_frame_bytes: DEFAULT_WINDOW_MAX_FRAME_BYTES,
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("failed to read config file: {0}")]
    Io(String),
    #[error("failed to parse TOML config: {0}")]
    Parse(String),
    #[error("refuse_privileged_execution must remain true; privileged daemon execution is prohibited")]
    PrivilegedExecutionForbidden,
    #[error("invalid configuration value for '{field}': {reason}")]
    InvalidValue { field: String, reason: String },
    #[error("WSL2 workspace '{workspace_id}' requires a valid non-root wsl_user: {reason}")]
    InvalidWslUser {
        workspace_id: String,
        reason: String,
    },
    #[error("WSL2 workspace '{workspace_id}' requires a valid distro name")]
    MissingWslDistro { workspace_id: String },
    #[error("duplicate {kind} id '{id}'")]
    DuplicateId { kind: &'static str, id: String },
    #[error("tool '{tool_id}' references unknown workspace '{workspace_id}'")]
    UnknownWorkspaceRef {
        tool_id: String,
        workspace_id: String,
    },
    #[error("extension '{0}' is disabled in Stage 1 MVP and cannot be enabled")]
    Stage1ExtensionDisallowed(&'static str),
}

impl MlcaConfig {
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let raw = std::fs::read_to_string(path).map_err(|e| ConfigError::Io(e.to_string()))?;
        Self::parse_and_validate(&raw)
    }

    pub fn parse_and_validate(raw_toml: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(raw_toml).map_err(|e| ConfigError::Parse(e.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        // 1. Security
        if !self.security.refuse_privileged_execution {
            return Err(ConfigError::PrivilegedExecutionForbidden);
        }
        if self.security.session_idle_ttl_secs == 0 {
            return Err(ConfigError::InvalidValue {
                field: "security.session_idle_ttl_secs".into(),
                reason: "must be > 0".into(),
            });
        }
        if self.security.session_abs_ttl_secs == 0 {
            return Err(ConfigError::InvalidValue {
                field: "security.session_abs_ttl_secs".into(),
                reason: "must be > 0".into(),
            });
        }
        if self.security.session_idle_ttl_secs > self.security.session_abs_ttl_secs {
            return Err(ConfigError::InvalidValue {
                field: "security.session_idle_ttl_secs".into(),
                reason: "must be <= security.session_abs_ttl_secs".into(),
            });
        }

        // 2. Network
        if self.network.listen_port == 0 {
            return Err(ConfigError::InvalidValue {
                field: "network.listen_port".into(),
                reason: "must be in 1..=65535".into(),
            });
        }
        validate_hostname(&self.network.tailnet_fqdn)?;
        if self.network.tls_cert_path.as_os_str().is_empty() {
            return Err(ConfigError::InvalidValue {
                field: "network.tls_cert_path".into(),
                reason: "must not be empty".into(),
            });
        }
        if self.network.tls_key_path.as_os_str().is_empty() {
            return Err(ConfigError::InvalidValue {
                field: "network.tls_key_path".into(),
                reason: "must not be empty".into(),
            });
        }

        // 3. Privacy
        if self.privacy.memory_ring_buffer_bytes < MIN_MEMORY_RING_BUFFER_BYTES
            || self.privacy.memory_ring_buffer_bytes > MAX_MEMORY_RING_BUFFER_BYTES
        {
            return Err(ConfigError::InvalidValue {
                field: "privacy.memory_ring_buffer_bytes".into(),
                reason: format!(
                    "must be between {MIN_MEMORY_RING_BUFFER_BYTES} and {MAX_MEMORY_RING_BUFFER_BYTES}"
                ),
            });
        }
        if self.privacy.browser_idle_clear_secs == 0 {
            return Err(ConfigError::InvalidValue {
                field: "privacy.browser_idle_clear_secs".into(),
                reason: "must be > 0".into(),
            });
        }

        // 4. Workspaces
        if self.workspaces.is_empty() {
            return Err(ConfigError::InvalidValue {
                field: "workspaces".into(),
                reason: "at least one pre-registered workspace is required".into(),
            });
        }
        let mut ws_ids = HashSet::new();
        for ws in &self.workspaces {
            validate_identifier("workspaces.id", &ws.id)?;
            if !ws_ids.insert(ws.id.as_str()) {
                return Err(ConfigError::DuplicateId {
                    kind: "workspace",
                    id: ws.id.clone(),
                });
            }
            if ws.display_name.trim().is_empty() {
                return Err(ConfigError::InvalidValue {
                    field: format!("workspaces[{}].display_name", ws.id),
                    reason: "must not be empty".into(),
                });
            }
            if ws.cwd.trim().is_empty() || ws.cwd.contains('\0') {
                return Err(ConfigError::InvalidValue {
                    field: format!("workspaces[{}].cwd", ws.id),
                    reason: "must be a valid non-empty path".into(),
                });
            }
            match ws.kind {
                WorkspaceKind::Wsl2 => {
                    match ws.distro.as_deref() {
                        Some(d)
                            if !d.trim().is_empty()
                                && !d.starts_with('-')
                                && !d.chars().any(|c| c.is_whitespace() || c == '\0') => {}
                        _ => {
                            return Err(ConfigError::MissingWslDistro {
                                workspace_id: ws.id.clone(),
                            });
                        }
                    }
                    if !ws.cwd.starts_with('/') {
                        return Err(ConfigError::InvalidValue {
                            field: format!("workspaces[{}].cwd", ws.id),
                            reason:
                                "WSL2 workspace cwd must be an absolute Linux path starting with '/'"
                                    .into(),
                        });
                    }
                    validate_wsl_user(&ws.id, ws.wsl_user.as_deref())?;
                }
                WorkspaceKind::Local => {
                    if ws.distro.is_some() {
                        return Err(ConfigError::InvalidValue {
                            field: format!("workspaces[{}].distro", ws.id),
                            reason: "distro is only valid for kind = \"wsl2\"".into(),
                        });
                    }
                    if ws.wsl_user.is_some() {
                        return Err(ConfigError::InvalidValue {
                            field: format!("workspaces[{}].wsl_user", ws.id),
                            reason: "wsl_user is only valid for kind = \"wsl2\"".into(),
                        });
                    }
                    if !is_absolute_host_path(&ws.cwd) {
                        return Err(ConfigError::InvalidValue {
                            field: format!("workspaces[{}].cwd", ws.id),
                            reason: "local workspace cwd must be an absolute Unix ('/...') or Windows ('C:\\...' / 'C:/...') path".into(),
                        });
                    }
                }
            }
        }

        // 5. Tools
        if self.tools.is_empty() {
            return Err(ConfigError::InvalidValue {
                field: "tools".into(),
                reason: "at least one pre-registered tool is required".into(),
            });
        }
        let mut tool_ids = HashSet::new();
        for tool in &self.tools {
            validate_identifier("tools.id", &tool.id)?;
            if !tool_ids.insert(tool.id.as_str()) {
                return Err(ConfigError::DuplicateId {
                    kind: "tool",
                    id: tool.id.clone(),
                });
            }
            if tool.display_name.trim().is_empty() {
                return Err(ConfigError::InvalidValue {
                    field: format!("tools[{}].display_name", tool.id),
                    reason: "must not be empty".into(),
                });
            }
            if tool.program.trim().is_empty()
                || tool.program.contains('\0')
                || tool.program.contains('\n')
                || tool.program.contains('\r')
            {
                return Err(ConfigError::InvalidValue {
                    field: format!("tools[{}].program", tool.id),
                    reason: "must be a valid executable path without NUL or newlines".into(),
                });
            }
            for arg in &tool.args {
                if arg.contains('\0') {
                    return Err(ConfigError::InvalidValue {
                        field: format!("tools[{}].args", tool.id),
                        reason: "arguments must not contain NUL bytes".into(),
                    });
                }
            }
            if tool.allowed_workspaces.is_empty() {
                return Err(ConfigError::InvalidValue {
                    field: format!("tools[{}].allowed_workspaces", tool.id),
                    reason: "must reference at least one workspace".into(),
                });
            }
            for ws_id in &tool.allowed_workspaces {
                if !ws_ids.contains(ws_id.as_str()) {
                    return Err(ConfigError::UnknownWorkspaceRef {
                        tool_id: tool.id.clone(),
                        workspace_id: ws_id.clone(),
                    });
                }
            }
        }

        // 6. Stage 3 Extensions Release Gates (`docs/05 §2–§5`, `docs/06 §1`):
        // - Gate 1 (`readonly_transcript_adapter`, `status_only_notification`)
        // - Gate 2 (`dsh_official_web_forward` [Separate Web Origin + loopback upstream],
        //           `single_window_preview` [host-local physical grant ladder])
        // - Gate 3 (`external_third_party_plugins`): validates pre-registered SHA-256 pinned
        //   `[[plugins]]` bound strictly to `kind = "local"` workspaces; actual startup also
        //   enforces mandatory OS kernel isolation (`supports_full_gate3_kernel_isolation()`).
        if self.extensions.readonly_transcript_adapter
            && (self.transcript_adapter.max_read_bytes < MIN_TRANSCRIPT_MAX_READ_BYTES
                || self.transcript_adapter.max_read_bytes > MAX_TRANSCRIPT_MAX_READ_BYTES)
        {
            return Err(ConfigError::InvalidValue {
                field: "transcript_adapter.max_read_bytes".into(),
                reason: format!(
                    "must be between {MIN_TRANSCRIPT_MAX_READ_BYTES} and {MAX_TRANSCRIPT_MAX_READ_BYTES}"
                ),
            });
        }
        if self.extensions.status_only_notification {
            validate_https_webhook_url(self.notification.webhook_url.as_deref())?;
        }
        if self.extensions.dsh_official_web_forward {
            validate_dsh_web_bridge(&self.dsh_web, self.network.listen_port)?;
        }
        if self.extensions.single_window_preview
            && (self.window_preview.max_frame_bytes < MIN_WINDOW_MAX_FRAME_BYTES
                || self.window_preview.max_frame_bytes > MAX_WINDOW_MAX_FRAME_BYTES)
        {
            return Err(ConfigError::InvalidValue {
                field: "window_preview.max_frame_bytes".into(),
                reason: format!(
                    "must be between {MIN_WINDOW_MAX_FRAME_BYTES} and {MAX_WINDOW_MAX_FRAME_BYTES}"
                ),
            });
        }
        if self.extensions.external_third_party_plugins && self.plugins.is_empty() {
            return Err(ConfigError::InvalidValue {
                field: "plugins".into(),
                reason: "at least one pre-registered [[plugins]] entry is required when extensions.external_third_party_plugins = true".into(),
            });
        }
        let mut plugin_ids = HashSet::new();
        for plug in &self.plugins {
            validate_identifier("plugins.id", &plug.id)?;
            if !plugin_ids.insert(plug.id.as_str()) {
                return Err(ConfigError::DuplicateId {
                    kind: "plugin",
                    id: plug.id.clone(),
                });
            }
            if plug.manifest_path.as_os_str().is_empty() {
                return Err(ConfigError::InvalidValue {
                    field: format!("plugins[{}].manifest_path", plug.id),
                    reason: "must not be empty".into(),
                });
            }
            validate_sha256_hex(
                &format!("plugins[{}].binary_sha256", plug.id),
                &plug.binary_sha256,
            )?;
            if let Some(ref view_hash) = plug.view_html_sha256 {
                validate_sha256_hex(
                    &format!("plugins[{}].view_html_sha256", plug.id),
                    view_hash,
                )?;
            }
            if plug.allowed_workspaces.is_empty() {
                return Err(ConfigError::InvalidValue {
                    field: format!("plugins[{}].allowed_workspaces", plug.id),
                    reason: "must reference at least one local workspace".into(),
                });
            }
            for ws_id in &plug.allowed_workspaces {
                let Some(ws) = self.workspace(ws_id) else {
                    return Err(ConfigError::UnknownWorkspaceRef {
                        tool_id: plug.id.clone(),
                        workspace_id: ws_id.clone(),
                    });
                };
                if ws.kind != WorkspaceKind::Local {
                    return Err(ConfigError::InvalidValue {
                        field: format!("plugins[{}].allowed_workspaces", plug.id),
                        reason: format!(
                            "external sandboxed plugins may only bind kind = \"local\" workspaces (workspace '{}' is wsl2)",
                            ws.id
                        ),
                    });
                }
            }
        }

        if self.extensions.native_app_client {
            if self.native_client.challenge_ttl_secs < MIN_NATIVE_CHALLENGE_TTL_SECS
                || self.native_client.challenge_ttl_secs > MAX_NATIVE_CHALLENGE_TTL_SECS
            {
                return Err(ConfigError::InvalidValue {
                    field: "native_client.challenge_ttl_secs".into(),
                    reason: format!(
                        "must be between {MIN_NATIVE_CHALLENGE_TTL_SECS} and {MAX_NATIVE_CHALLENGE_TTL_SECS}"
                    ),
                });
            }
            if let Some(idle) = self.native_client.token_idle_ttl_secs {
                if idle == 0 || idle > self.security.session_idle_ttl_secs {
                    return Err(ConfigError::InvalidValue {
                        field: "native_client.token_idle_ttl_secs".into(),
                        reason: "must be > 0 and <= security.session_idle_ttl_secs".into(),
                    });
                }
            }
            if let Some(abs) = self.native_client.token_abs_ttl_secs {
                if abs == 0 || abs > self.security.session_abs_ttl_secs {
                    return Err(ConfigError::InvalidValue {
                        field: "native_client.token_abs_ttl_secs".into(),
                        reason: "must be > 0 and <= security.session_abs_ttl_secs".into(),
                    });
                }
            }
            if self.effective_native_idle_ttl_secs() > self.effective_native_abs_ttl_secs() {
                return Err(ConfigError::InvalidValue {
                    field: "native_client.token_idle_ttl_secs".into(),
                    reason: "effective native idle TTL must be <= effective native absolute TTL"
                        .into(),
                });
            }
        }

        Ok(())
    }

    pub fn effective_native_idle_ttl_secs(&self) -> u64 {
        self.native_client
            .token_idle_ttl_secs
            .unwrap_or(self.security.session_idle_ttl_secs)
    }

    pub fn effective_native_abs_ttl_secs(&self) -> u64 {
        self.native_client
            .token_abs_ttl_secs
            .unwrap_or(self.security.session_abs_ttl_secs)
    }

    pub fn workspace(&self, workspace_id: &str) -> Option<&WorkspaceConfig> {
        self.workspaces.iter().find(|w| w.id == workspace_id)
    }

    pub fn tool(&self, tool_id: &str) -> Option<&ToolConfig> {
        self.tools.iter().find(|t| t.id == tool_id)
    }

    pub fn plugin(&self, plugin_id: &str) -> Option<&ExternalPluginConfig> {
        self.plugins.iter().find(|p| p.id == plugin_id)
    }
}

/// Strictly validates `wsl_user` at config load time (`docs/02 §1.1`, `docs/01 §4.2`).
/// Rejects missing, empty, `"root"` (any casing), `"0"`, any purely-numeric UID string,
/// leading hyphens, whitespace, or non-POSIX characters.
pub fn validate_wsl_user(workspace_id: &str, user: Option<&str>) -> Result<(), ConfigError> {
    let Some(raw) = user else {
        return Err(ConfigError::InvalidWslUser {
            workspace_id: workspace_id.to_owned(),
            reason: "wsl_user field is required for kind = \"wsl2\"".into(),
        });
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed != raw {
        return Err(ConfigError::InvalidWslUser {
            workspace_id: workspace_id.to_owned(),
            reason: "wsl_user must be non-empty without surrounding whitespace".into(),
        });
    }
    if raw.eq_ignore_ascii_case("root") {
        return Err(ConfigError::InvalidWslUser {
            workspace_id: workspace_id.to_owned(),
            reason: "'root' is strictly forbidden".into(),
        });
    }
    if raw == "0" || raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ConfigError::InvalidWslUser {
            workspace_id: workspace_id.to_owned(),
            reason: "numeric UID / '0' is forbidden; specify an explicit non-root username".into(),
        });
    }
    let bytes = raw.as_bytes();
    if bytes.len() > 32 {
        return Err(ConfigError::InvalidWslUser {
            workspace_id: workspace_id.to_owned(),
            reason: "username exceeds 32 characters".into(),
        });
    }
    let first_ok = bytes[0].is_ascii_lowercase() || bytes[0] == b'_';
    let rest_ok = bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    if !first_ok || !rest_ok {
        return Err(ConfigError::InvalidWslUser {
            workspace_id: workspace_id.to_owned(),
            reason: format!("'{raw}' is not a valid POSIX non-root username"),
        });
    }
    Ok(())
}

fn is_absolute_host_path(path: &str) -> bool {
    if path.starts_with('/') {
        return true;
    }
    let bytes = path.as_bytes();
    // Windows drive-letter absolute path (`C:\...` or `C:/...`)
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn validate_sha256_hex(field: &str, value: &str) -> Result<(), ConfigError> {
    let valid = value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !valid {
        return Err(ConfigError::InvalidValue {
            field: field.into(),
            reason: "must be a 64-character lowercase hex SHA-256 digest".into(),
        });
    }
    Ok(())
}

fn validate_identifier(field: &str, id: &str) -> Result<(), ConfigError> {
    if id.is_empty() || id.len() > 64 {
        return Err(ConfigError::InvalidValue {
            field: field.into(),
            reason: "identifier length must be 1..=64".into(),
        });
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ConfigError::InvalidValue {
            field: field.into(),
            reason: format!("identifier '{id}' may only contain [a-zA-Z0-9_-]"),
        });
    }
    Ok(())
}

fn validate_hostname(fqdn: &str) -> Result<(), ConfigError> {
    if fqdn.is_empty() || fqdn.len() > 253 {
        return Err(ConfigError::InvalidValue {
            field: "network.tailnet_fqdn".into(),
            reason: "must be a non-empty hostname (<= 253 chars)".into(),
        });
    }
    if fqdn.contains("://")
        || fqdn.contains('/')
        || fqdn.contains(':')
        || fqdn.starts_with('.')
        || fqdn.ends_with('.')
        || fqdn.contains("..")
    {
        return Err(ConfigError::InvalidValue {
            field: "network.tailnet_fqdn".into(),
            reason: "must be a bare DNS hostname without scheme, port, or path".into(),
        });
    }
    for label in fqdn.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(ConfigError::InvalidValue {
                field: "network.tailnet_fqdn".into(),
                reason: format!("invalid DNS label '{label}'"),
            });
        }
    }
    Ok(())
}

fn default_true() -> bool {
    true
}
fn default_idle_ttl() -> u64 {
    DEFAULT_SESSION_IDLE_TTL_SECS
}
fn default_abs_ttl() -> u64 {
    DEFAULT_SESSION_ABS_TTL_SECS
}
fn default_listen_port() -> u16 {
    DEFAULT_LISTEN_PORT
}
fn default_ring_buffer_bytes() -> usize {
    DEFAULT_MEMORY_RING_BUFFER_BYTES
}
fn default_browser_idle_clear_secs() -> u64 {
    DEFAULT_BROWSER_IDLE_CLEAR_SECS
}
fn default_transcript_max_read_bytes() -> usize {
    DEFAULT_TRANSCRIPT_MAX_READ_BYTES
}
fn default_window_max_frame_bytes() -> usize {
    DEFAULT_WINDOW_MAX_FRAME_BYTES
}
fn default_native_challenge_ttl_secs() -> u64 {
    DEFAULT_NATIVE_CHALLENGE_TTL_SECS
}

fn validate_dsh_web_bridge(
    dsh: &DshWebBridgeConfig,
    mlca_listen_port: u16,
) -> Result<(), ConfigError> {
    let Some(port) = dsh.listen_port else {
        return Err(ConfigError::InvalidValue {
            field: "dsh_web.listen_port".into(),
            reason: "required when extensions.dsh_official_web_forward = true".into(),
        });
    };
    if port == 0 {
        return Err(ConfigError::InvalidValue {
            field: "dsh_web.listen_port".into(),
            reason: "must be in 1..=65535".into(),
        });
    }
    if port == mlca_listen_port {
        return Err(ConfigError::InvalidValue {
            field: "dsh_web.listen_port".into(),
            reason: "must differ from network.listen_port to enforce Separate Web Origin isolation (`docs/04 §4.1.3`)".into(),
        });
    }

    let Some(raw_up) = dsh.upstream_addr.as_deref() else {
        return Err(ConfigError::InvalidValue {
            field: "dsh_web.upstream_addr".into(),
            reason: "required when extensions.dsh_official_web_forward = true".into(),
        });
    };
    let sock: std::net::SocketAddr = raw_up.parse().map_err(|_| ConfigError::InvalidValue {
        field: "dsh_web.upstream_addr".into(),
        reason: "must be a valid loopback SocketAddr (e.g. '127.0.0.1:3000' or '[::1]:3000')"
            .into(),
    })?;
    if !sock.ip().is_loopback() || sock.port() == 0 {
        return Err(ConfigError::InvalidValue {
            field: "dsh_web.upstream_addr".into(),
            reason: "must target a strict host loopback address (127.0.0.1 or ::1)".into(),
        });
    }
    if sock.port() == port {
        return Err(ConfigError::InvalidValue {
            field: "dsh_web.upstream_addr".into(),
            reason: "upstream_addr port must not collide with dsh_web.listen_port".into(),
        });
    }
    Ok(())
}

fn validate_https_webhook_url(raw: Option<&str>) -> Result<(), ConfigError> {
    let Some(url) = raw else {
        return Err(ConfigError::InvalidValue {
            field: "notification.webhook_url".into(),
            reason: "required when extensions.status_only_notification = true".into(),
        });
    };
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed != url
        || url.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(ConfigError::InvalidValue {
            field: "notification.webhook_url".into(),
            reason: "must be a valid URL without whitespace or control characters".into(),
        });
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(ConfigError::InvalidValue {
            field: "notification.webhook_url".into(),
            reason: "must use strict 'https://' scheme".into(),
        });
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(ConfigError::InvalidValue {
            field: "notification.webhook_url".into(),
            reason: "must contain a valid HTTPS host without embedded credentials".into(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOCS_06_STANDARD_CONFIG: &str = r#"
[security]
refuse_privileged_execution = true
session_idle_ttl_secs = 7200
session_abs_ttl_secs  = 43200

[network]
listen_port = 8443
tailnet_fqdn  = "workstation.tailnet-example.ts.net"
tls_cert_path = "C:/Users/dev/.config/mlca/certs/workstation.tailnet-example.ts.net.crt"
tls_key_path  = "C:/Users/dev/.config/mlca/certs/workstation.tailnet-example.ts.net.key"
allowed_tailscale_users = []

[privacy]
memory_ring_buffer_bytes = 2097152
browser_idle_clear_secs = 120

[hygiene]
warn_on_tailscale_exit_node = true

[[workspaces]]
id = "mlca-main"
display_name = "MLCA 项目 (WSL2 Ubuntu-24.04)"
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
allowed_workspaces = ["mlca-main"]

[extensions]
readonly_transcript_adapter = false
status_only_notification    = false
dsh_official_web_forward    = false
single_window_preview       = false
"#;

    #[test]
    fn parses_docs_06_example_verbatim() {
        let cfg = MlcaConfig::parse_and_validate(DOCS_06_STANDARD_CONFIG).unwrap();
        assert_eq!(cfg.network.listen_port, 8443);
        assert_eq!(
            cfg.network.expected_origin(),
            "https://workstation.tailnet-example.ts.net:8443"
        );
        assert_eq!(cfg.workspaces.len(), 1);
        assert_eq!(cfg.workspaces[0].wsl_user.as_deref(), Some("dev"));
        assert_eq!(cfg.tools[0].family, ToolFamily::Codex);
    }

    #[test]
    fn rejects_missing_or_root_wsl_user() {
        // Missing wsl_user
        let missing = DOCS_06_STANDARD_CONFIG.replace(r#"wsl_user = "dev""#, "");
        assert!(matches!(
            MlcaConfig::parse_and_validate(&missing),
            Err(ConfigError::InvalidWslUser { .. })
        ));

        // wsl_user = "root"
        let root = DOCS_06_STANDARD_CONFIG.replace(r#"wsl_user = "dev""#, r#"wsl_user = "root""#);
        assert!(matches!(
            MlcaConfig::parse_and_validate(&root),
            Err(ConfigError::InvalidWslUser { .. })
        ));

        // wsl_user = "ROOT"
        let root_upper =
            DOCS_06_STANDARD_CONFIG.replace(r#"wsl_user = "dev""#, r#"wsl_user = "ROOT""#);
        assert!(matches!(
            MlcaConfig::parse_and_validate(&root_upper),
            Err(ConfigError::InvalidWslUser { .. })
        ));

        // wsl_user = "0"
        let zero = DOCS_06_STANDARD_CONFIG.replace(r#"wsl_user = "dev""#, r#"wsl_user = "0""#);
        assert!(matches!(
            MlcaConfig::parse_and_validate(&zero),
            Err(ConfigError::InvalidWslUser { .. })
        ));

        // wsl_user = ""
        let empty = DOCS_06_STANDARD_CONFIG.replace(r#"wsl_user = "dev""#, r#"wsl_user = """#);
        assert!(matches!(
            MlcaConfig::parse_and_validate(&empty),
            Err(ConfigError::InvalidWslUser { .. })
        ));

        // Option injection wsl_user = "--exec"
        let flag =
            DOCS_06_STANDARD_CONFIG.replace(r#"wsl_user = "dev""#, r#"wsl_user = "--exec""#);
        assert!(matches!(
            MlcaConfig::parse_and_validate(&flag),
            Err(ConfigError::InvalidWslUser { .. })
        ));
    }

    #[test]
    fn rejects_privileged_execution_override_and_stage3_extensions() {
        let priv_false = DOCS_06_STANDARD_CONFIG.replace(
            "refuse_privileged_execution = true",
            "refuse_privileged_execution = false",
        );
        assert_eq!(
            MlcaConfig::parse_and_validate(&priv_false),
            Err(ConfigError::PrivilegedExecutionForbidden)
        );

        // Gate-3 external third-party plugins require pre-registered [[plugins]] bound to local workspaces.
        let gate3_in_ext = DOCS_06_STANDARD_CONFIG.replace(
            "single_window_preview       = false",
            "single_window_preview       = false\nexternal_third_party_plugins = true",
        );
        assert!(matches!(
            MlcaConfig::parse_and_validate(&gate3_in_ext),
            Err(ConfigError::InvalidValue { field, .. }) if field == "plugins"
        ));

        // Gate-3 plugin binding a `wsl2` workspace MUST be rejected!
        let gate3_wsl2 = format!(
            "{gate3_in_ext}\n[[plugins]]\nid = \"bad-wsl-plugin\"\nmanifest_path = \"/opt/p/plugin.toml\"\nbinary_sha256 = \"{}\"\nallowed_workspaces = [\"mlca-main\"]\n",
            "a".repeat(64)
        );
        assert!(matches!(
            MlcaConfig::parse_and_validate(&gate3_wsl2),
            Err(ConfigError::InvalidValue { field, .. }) if field == "plugins[bad-wsl-plugin].allowed_workspaces"
        ));

        // Gate-3 plugin with valid SHA-256 bound to a `local` workspace passes schema validation.
        let gate3_local_ok = format!(
            "{gate3_in_ext}\n[[workspaces]]\nid = \"local-dev\"\ndisplay_name = \"Local\"\nkind = \"local\"\ncwd = \"/home/dev/repo\"\n[[plugins]]\nid = \"repo-inspector\"\nmanifest_path = \"/home/dev/plugins/repo/plugin.toml\"\nbinary_sha256 = \"{}\"\nview_html_sha256 = \"{}\"\nallowed_workspaces = [\"local-dev\"]\n",
            "0".repeat(64),
            "f".repeat(64)
        );
        let parsed_g3 = MlcaConfig::parse_and_validate(&gate3_local_ok).unwrap();
        assert!(parsed_g3.extensions.external_third_party_plugins);
        assert_eq!(parsed_g3.plugins.len(), 1);
        assert_eq!(parsed_g3.plugins[0].id, "repo-inspector");

        // Gate-2A `dsh_official_web_forward = true` enforces Separate Web Origin (`listen_port != network.listen_port`)
        // and strict loopback `upstream_addr`.
        let dsh_no_cfg = DOCS_06_STANDARD_CONFIG.replace(
            "dsh_official_web_forward    = false",
            "dsh_official_web_forward    = true",
        );
        assert!(matches!(
            MlcaConfig::parse_and_validate(&dsh_no_cfg),
            Err(ConfigError::InvalidValue { field, .. }) if field == "dsh_web.listen_port"
        ));

        let dsh_same_origin = format!(
            "{dsh_no_cfg}\n[dsh_web]\nlisten_port = 8443\nupstream_addr = \"127.0.0.1:3000\"\n"
        );
        assert!(matches!(
            MlcaConfig::parse_and_validate(&dsh_same_origin),
            Err(ConfigError::InvalidValue { field, .. }) if field == "dsh_web.listen_port"
        ));

        let dsh_non_loopback = format!(
            "{dsh_no_cfg}\n[dsh_web]\nlisten_port = 9443\nupstream_addr = \"192.168.1.50:3000\"\n"
        );
        assert!(matches!(
            MlcaConfig::parse_and_validate(&dsh_non_loopback),
            Err(ConfigError::InvalidValue { field, .. }) if field == "dsh_web.upstream_addr"
        ));

        let dsh_valid = format!(
            "{dsh_no_cfg}\n[dsh_web]\nlisten_port = 9443\nupstream_addr = \"127.0.0.1:3000\"\n"
        );
        let parsed_dsh = MlcaConfig::parse_and_validate(&dsh_valid).unwrap();
        assert!(parsed_dsh.extensions.dsh_official_web_forward);
        assert_eq!(
            parsed_dsh
                .dsh_web
                .expected_origin(&parsed_dsh.network.tailnet_fqdn)
                .as_deref(),
            Some("https://workstation.tailnet-example.ts.net:9443")
        );

        // Gate-2B `single_window_preview = true` validates cleanly with bounded frame size.
        let win_valid = DOCS_06_STANDARD_CONFIG.replace(
            "single_window_preview       = false",
            "single_window_preview       = true",
        );
        let parsed_win = MlcaConfig::parse_and_validate(&win_valid).unwrap();
        assert!(parsed_win.extensions.single_window_preview);

        // Gate-1 `status_only_notification = true` requires a strict `https://` webhook_url.
        let notify_missing_url = DOCS_06_STANDARD_CONFIG.replace(
            "status_only_notification    = false",
            "status_only_notification    = true",
        );
        assert!(matches!(
            MlcaConfig::parse_and_validate(&notify_missing_url),
            Err(ConfigError::InvalidValue { field, .. }) if field == "notification.webhook_url"
        ));

        let notify_http_insecure = format!(
            "{notify_missing_url}\n[notification]\nwebhook_url = \"http://notify.example.com/hook\"\n"
        );
        assert!(matches!(
            MlcaConfig::parse_and_validate(&notify_http_insecure),
            Err(ConfigError::InvalidValue { field, .. }) if field == "notification.webhook_url"
        ));

        let notify_valid_https = format!(
            "{notify_missing_url}\n[notification]\nwebhook_url = \"https://notify.example.com:8443/hook\"\n"
        );
        let parsed = MlcaConfig::parse_and_validate(&notify_valid_https).unwrap();
        assert!(parsed.extensions.status_only_notification);

        // Gate-1 `readonly_transcript_adapter = true` validates cleanly with bounded read size.
        let transcript_ok = DOCS_06_STANDARD_CONFIG.replace(
            "readonly_transcript_adapter = false",
            "readonly_transcript_adapter = true",
        );
        let parsed_tr = MlcaConfig::parse_and_validate(&transcript_ok).unwrap();
        assert!(parsed_tr.extensions.readonly_transcript_adapter);

        // Stage 3 independent native client defaults to disabled (cold zero-overhead).
        assert!(!parsed_tr.extensions.native_app_client);

        // Enabling `native_app_client = true` validates tighter TTL overrides and challenge bounds.
        let native_base = DOCS_06_STANDARD_CONFIG.replace(
            "single_window_preview       = false",
            "single_window_preview       = false\nnative_app_client           = true",
        );
        let native_ok = format!(
            "{native_base}\n[native_client]\ntoken_idle_ttl_secs = 1800\ntoken_abs_ttl_secs = 7200\nchallenge_ttl_secs = 45\n"
        );
        let parsed_nat = MlcaConfig::parse_and_validate(&native_ok).unwrap();
        assert!(parsed_nat.extensions.native_app_client);
        assert_eq!(parsed_nat.effective_native_idle_ttl_secs(), 1800);
        assert_eq!(parsed_nat.effective_native_abs_ttl_secs(), 7200);
        assert_eq!(parsed_nat.native_client.challenge_ttl_secs, 45);

        let native_bad_idle = format!(
            "{native_base}\n[native_client]\ntoken_idle_ttl_secs = 99999\n"
        );
        assert!(matches!(
            MlcaConfig::parse_and_validate(&native_bad_idle),
            Err(ConfigError::InvalidValue { field, .. }) if field == "native_client.token_idle_ttl_secs"
        ));

        let native_bad_order = format!(
            "{native_base}\n[native_client]\ntoken_idle_ttl_secs = 3600\ntoken_abs_ttl_secs = 1800\n"
        );
        assert!(matches!(
            MlcaConfig::parse_and_validate(&native_bad_order),
            Err(ConfigError::InvalidValue { field, .. }) if field == "native_client.token_idle_ttl_secs"
        ));

        let native_bad_challenge = format!(
            "{native_base}\n[native_client]\nchallenge_ttl_secs = 5\n"
        );
        assert!(matches!(
            MlcaConfig::parse_and_validate(&native_bad_challenge),
            Err(ConfigError::InvalidValue { field, .. }) if field == "native_client.challenge_ttl_secs"
        ));
    }

    #[test]
    fn workspace_perm_csv_implies_view() {
        assert_eq!(
            WorkspacePerm::parse_csv("write").unwrap(),
            vec![WorkspacePerm::View, WorkspacePerm::Write]
        );
        assert_eq!(
            WorkspacePerm::parse_csv("view,write,manage").unwrap(),
            vec![
                WorkspacePerm::View,
                WorkspacePerm::Write,
                WorkspacePerm::Manage
            ]
        );
        assert!(WorkspacePerm::parse_csv("admin").is_err());
    }

    #[test]
    fn validates_stage2_local_linux_and_windows_workspaces_and_all_cli_families() {
        let stage2_cfg = r#"
[network]
tailnet_fqdn = "devbox.tailnet-example.ts.net"
tls_cert_path = "/home/dev/.config/mlca/certs/devbox.crt"
tls_key_path = "/home/dev/.config/mlca/certs/devbox.key"

[[workspaces]]
id = "linux-repo"
display_name = "Remote Linux Repo"
kind = "local"
cwd = "/home/dev/workspace/app"

[[workspaces]]
id = "win-native"
display_name = "Windows Native Repo"
kind = "local"
cwd = "C:/Users/dev/workspace/app"

[[tools]]
id = "codex"
display_name = "OpenAI Codex"
family = "codex"
program = "/home/dev/.local/bin/codex"
allowed_workspaces = ["linux-repo"]

[[tools]]
id = "claude"
display_name = "Claude Code"
family = "claude-code"
program = "/home/dev/.local/bin/claude"
allowed_workspaces = ["linux-repo"]

[[tools]]
id = "agy"
display_name = "Google Antigravity"
family = "antigravity"
program = "/home/dev/.local/bin/agy"
allowed_workspaces = ["linux-repo", "win-native"]

[[tools]]
id = "dsh"
display_name = "DeepSeek Harness"
family = "dsh"
program = "/home/dev/.local/bin/dsh"
allowed_workspaces = ["linux-repo"]
"#;
        let parsed = MlcaConfig::parse_and_validate(stage2_cfg).unwrap();
        assert_eq!(parsed.workspaces.len(), 2);
        assert_eq!(parsed.tools.len(), 4);
        assert_eq!(parsed.tools[1].family, ToolFamily::ClaudeCode);
        assert_eq!(parsed.tools[2].family, ToolFamily::Antigravity);
        assert_eq!(parsed.tools[3].family, ToolFamily::Dsh);

        // Relative cwd on local workspace MUST be rejected
        let rel_cwd = stage2_cfg.replace(r#"cwd = "/home/dev/workspace/app""#, r#"cwd = "relative/path""#);
        assert!(matches!(
            MlcaConfig::parse_and_validate(&rel_cwd),
            Err(ConfigError::InvalidValue { .. })
        ));

        // wsl_user on kind="local" MUST be rejected
        let local_with_wsl_user = stage2_cfg.replace(
            "kind = \"local\"\ncwd = \"/home/dev/workspace/app\"",
            "kind = \"local\"\nwsl_user = \"dev\"\ncwd = \"/home/dev/workspace/app\"",
        );
        assert!(matches!(
            MlcaConfig::parse_and_validate(&local_with_wsl_user),
            Err(ConfigError::InvalidValue { .. })
        ));
    }
}
