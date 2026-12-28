#![forbid(unsafe_code)]

//! Stage 3 Gate-3 Stateless Sandboxed External Plugin Host (`docs/05 §5`).
//!
//! Compile-Time & Runtime Security Guarantees:
//! 1. **Zero PTY Write-Back / Zero Network**: This crate has ZERO dependency on `mlca-pty` or any
//!    networking library. Plugins execute strictly as short-lived stateless processes inside the OS
//!    kernel sandbox (`Landlock+Seccomp` on Linux, `AppContainer+JobObject` on Windows) communicating
//!    only over anonymous `stdin`/`stdout` pipes and emitting unidirectional `0x20 PLUGIN_READONLY`.
//! 2. **Mandatory Kernel Isolation Gate**: `ExternalPluginHost::load_and_verify` fails closed if
//!    `supports_full_gate3_kernel_isolation()` is `false` on the current host.
//! 3. **Double SHA-256 Pinning (Startup + Pre-Invocation Anti-TOCTOU)**: Every binary and optional
//!    sandboxed view HTML is SHA-256 verified at daemon startup AND immediately before every call.
//! 4. **Credential Denylist + Workspace Containment**: Only `kind = "local"` workspaces are allowed;
//!    every declared `readonly_subpath` is canonicalized at invocation time and checked against
//!    workspace containment and the hardcoded credential/secret denylist.

use crate::manifest::{
    has_sensitive_system_component, is_denylisted_secret_path, load_and_validate_manifest,
    resolve_contained_file, verify_file_sha256, ManifestError, MAX_PLUGIN_VIEW_HTML_BYTES,
};
use crate::{
    run_sandboxed_plugin, supports_full_gate3_kernel_isolation, PluginSandboxPolicy, SandboxError,
};
use mlca_protocol::{
    ExternalPluginConfig, MlcaConfig, PluginReadonlyFlags, PluginRunResult, PluginSummary,
    WireFrame, WorkspaceConfig, WorkspaceKind,
};
use serde_json::Value;
use std::collections::BTreeMap;
#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use thiserror::Error;

pub const MAX_PLUGIN_STDIN_BYTES: usize = 64 * 1024;

/// Strict HTTP Content-Security-Policy header for `GET /v1/plugins/:id/view` (`docs/05 §5` Row 4).
/// Enforces opaque origin (`sandbox allow-scripts`, NEVER `allow-same-origin`) and blocks all
/// network exfiltration (`default-src 'none'; connect-src 'none'; form-action 'none'`).
pub const PLUGIN_VIEW_HTTP_CSP: &str = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; form-action 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'; sandbox allow-scripts";

/// Companion `<meta>` CSP prepended to verified plugin HTML views for defense-in-depth inside `srcdoc`.
pub const PLUGIN_VIEW_META_CSP: &str = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; form-action 'none'; object-src 'none'; base-uri 'none';";

#[derive(Debug, Error)]
pub enum PluginHostError {
    #[error("Gate-3 OS kernel mandatory sandbox is unavailable on this host; refusing to enable external third-party plugins")]
    KernelSandboxUnavailable,
    #[error("plugin '{0}' not found or not bound to workspace")]
    NotFound(String),
    #[error("plugin '{plugin_id}' configuration/manifest error: {reason}")]
    InvalidPlugin { plugin_id: String, reason: String },
    #[error("plugin '{plugin_id}' integrity check failed (anti-TOCTOU SHA-256 mismatch or path escape): {reason}")]
    IntegrityFailed { plugin_id: String, reason: String },
    #[error("external sandboxed plugins support kind = \"local\" workspaces only (workspace '{0}' is wsl2)")]
    UnsupportedWorkspaceKind(String),
    #[error("plugin '{0}' does not declare a sandboxed frontend view")]
    ViewNotDeclared(String),
    #[error("invalid plugin invocation input: {0}")]
    InvalidInput(String),
    #[error("sandboxed plugin execution failed: {0}")]
    Execution(String),
}

#[derive(Debug, Clone)]
struct RegisteredPlugin {
    plugin_id: String,
    display_name: String,
    version: String,
    manifest_dir: PathBuf,
    entrypoint_rel: String,
    entrypoint_path: PathBuf,
    args: Vec<String>,
    expected_binary_sha256: String,
    view_html_rel: Option<String>,
    expected_view_html_sha256: Option<String>,
    readonly_subpaths: Vec<String>,
    timeout: Duration,
    max_output_bytes: usize,
    allowed_workspaces: Vec<String>,
}

impl RegisteredPlugin {
    fn to_summary(&self) -> PluginSummary {
        PluginSummary {
            plugin_id: self.plugin_id.clone(),
            display_name: self.display_name.clone(),
            version: self.version.clone(),
            has_view: self.view_html_rel.is_some(),
            timeout_secs: self.timeout.as_secs(),
            max_output_bytes: self.max_output_bytes,
            allowed_workspaces: self.allowed_workspaces.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginInvocationChunk {
    pub rpc_result: PluginRunResult,
    pub binary_frame: WireFrame,
}

/// Stateless Gate-3 external plugin manager enforcing manifest pinning, anti-TOCTOU SHA-256
/// verification, workspace/denylist containment, and mandatory OS kernel sandboxing.
pub struct ExternalPluginHost {
    plugins: BTreeMap<String, RegisteredPlugin>,
    next_stream_id: AtomicU32,
}

impl ExternalPluginHost {
    /// Loads and verifies all pre-registered `[[plugins]]` from `config.toml`.
    /// Fails closed if the current OS kernel does not support mandatory Gate-3 isolation.
    pub fn load_and_verify(config: &MlcaConfig) -> Result<Self, PluginHostError> {
        if !supports_full_gate3_kernel_isolation() {
            return Err(PluginHostError::KernelSandboxUnavailable);
        }
        let mut plugins = BTreeMap::new();
        for cfg_plug in &config.plugins {
            let reg = verify_single_plugin_registration(config, cfg_plug)?;
            plugins.insert(reg.plugin_id.clone(), reg);
        }
        Ok(Self {
            plugins,
            next_stream_id: AtomicU32::new(1),
        })
    }

    pub fn list_for_workspace(&self, workspace_id: &str) -> Vec<PluginSummary> {
        self.plugins
            .values()
            .filter(|p| p.allowed_workspaces.iter().any(|w| w == workspace_id))
            .map(RegisteredPlugin::to_summary)
            .collect()
    }

    pub fn allowed_workspaces_for(&self, plugin_id: &str) -> Option<Vec<String>> {
        self.plugins
            .get(plugin_id)
            .map(|p| p.allowed_workspaces.clone())
    }

    /// Invokes a pre-registered external plugin inside the OS kernel sandbox (short-lived stateless
    /// call), performing pre-invocation anti-TOCTOU SHA-256 verification and workspace subpath checks.
    pub fn invoke_plugin(
        &self,
        workspace: &WorkspaceConfig,
        plugin_id: &str,
        action: Option<&str>,
        input: Value,
    ) -> Result<PluginInvocationChunk, PluginHostError> {
        if workspace.kind != WorkspaceKind::Local {
            return Err(PluginHostError::UnsupportedWorkspaceKind(
                workspace.id.clone(),
            ));
        }
        let Some(plug) = self.plugins.get(plugin_id) else {
            return Err(PluginHostError::NotFound(plugin_id.to_owned()));
        };
        if !plug.allowed_workspaces.iter().any(|w| w == &workspace.id) {
            return Err(PluginHostError::NotFound(plugin_id.to_owned()));
        }

        // 1. Anti-TOCTOU pre-invocation check: re-canonicalize entrypoint inside manifest_dir & re-verify SHA-256!
        let live_entrypoint = resolve_contained_file(&plug.manifest_dir, &plug.entrypoint_rel)
            .map_err(|e| PluginHostError::IntegrityFailed {
                plugin_id: plug.plugin_id.clone(),
                reason: e.to_string(),
            })?;
        verify_file_sha256(&live_entrypoint, &plug.expected_binary_sha256).map_err(|e| {
            PluginHostError::IntegrityFailed {
                plugin_id: plug.plugin_id.clone(),
                reason: e.to_string(),
            }
        })?;

        // 2. Canonicalize local workspace root & validate every declared readonly_subpath against
        //    symlink escapes and the hardcoded credential/secret denylist!
        let canon_ws_root = std::fs::canonicalize(&workspace.cwd).map_err(|e| {
            PluginHostError::Execution(format!(
                "workspace '{}' directory unavailable: {e}",
                workspace.id
            ))
        })?;
        if !canon_ws_root.is_dir() {
            return Err(PluginHostError::Execution(format!(
                "workspace '{}' cwd is not a directory",
                workspace.id
            )));
        }

        let mut workspace_ro_paths: Vec<PathBuf> = Vec::new();
        for rel in &plug.readonly_subpaths {
            let candidate = canon_ws_root.join(rel);
            if !candidate.exists() && std::fs::symlink_metadata(&candidate).is_err() {
                continue;
            }
            let canon_sub = std::fs::canonicalize(&candidate).map_err(|e| {
                PluginHostError::IntegrityFailed {
                    plugin_id: plug.plugin_id.clone(),
                    reason: format!("readonly_subpath '{rel}' failed canonicalization: {e}"),
                }
            })?;
            if !canon_sub.starts_with(&canon_ws_root) {
                return Err(PluginHostError::IntegrityFailed {
                    plugin_id: plug.plugin_id.clone(),
                    reason: format!("readonly_subpath '{rel}' escapes workspace root via symlink"),
                });
            }
            let canon_rel = canon_sub.strip_prefix(&canon_ws_root).map_err(|_| {
                PluginHostError::IntegrityFailed {
                    plugin_id: plug.plugin_id.clone(),
                    reason: format!("readonly_subpath '{rel}' escapes workspace root"),
                }
            })?;
            if is_denylisted_secret_path(canon_rel) || has_sensitive_system_component(&canon_sub) {
                return Err(PluginHostError::IntegrityFailed {
                    plugin_id: plug.plugin_id.clone(),
                    reason: format!("readonly_subpath '{rel}' resolves to a denylisted secret path"),
                });
            }
            workspace_ro_paths.push(canon_sub);
        }

        // 3. Build minimal read-only allowlist (OS runtime libs + manifest_dir + verified workspace subpaths).
        let mut readonly_paths = collect_minimal_os_runtime_ro_paths();
        readonly_paths.push(plug.manifest_dir.clone());
        readonly_paths.push(live_entrypoint.clone());
        readonly_paths.extend(workspace_ro_paths.iter().cloned());

        // 4. Construct bounded JSON stdin payload (zero cookies, zero host env/tokens!).
        let stdin_obj = serde_json::json!({
            "pluginId": plug.plugin_id,
            "workspaceId": workspace.id,
            "action": action.unwrap_or("default"),
            "input": input,
            "readonlyPaths": workspace_ro_paths
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>(),
        });
        let mut stdin_bytes = serde_json::to_vec(&stdin_obj)
            .map_err(|e| PluginHostError::InvalidInput(e.to_string()))?;
        if stdin_bytes.len() > MAX_PLUGIN_STDIN_BYTES {
            return Err(PluginHostError::InvalidInput(format!(
                "serialized plugin stdin exceeds {MAX_PLUGIN_STDIN_BYTES} bytes"
            )));
        }
        stdin_bytes.push(b'\n');

        let policy = PluginSandboxPolicy {
            program: live_entrypoint,
            args: plug.args.clone(),
            readonly_paths,
            clean_env: vec![
                ("LC_ALL".into(), "C.UTF-8".into()),
                ("MLCA_PLUGIN_ID".into(), plug.plugin_id.clone()),
                ("MLCA_WORKSPACE_ID".into(), workspace.id.clone()),
            ],
            timeout: plug.timeout,
        };

        // 5. Execute inside mandatory OS kernel sandbox!
        let output = run_sandboxed_plugin(&policy, &stdin_bytes).map_err(|err| match err {
            SandboxError::KernelIsolationUnavailable(_) => {
                PluginHostError::KernelSandboxUnavailable
            }
            other => PluginHostError::Execution(other.to_string()),
        })?;

        let truncated = output.stdout.len() > plug.max_output_bytes;
        let mut payload = output.stdout;
        if truncated {
            payload.truncate(plug.max_output_bytes);
        }

        let content_type = detect_readonly_content_type(&payload);
        let stream_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let byte_len = payload.len();

        let rpc_result = PluginRunResult {
            stream_id,
            plugin_id: plug.plugin_id.clone(),
            exit_code: output.exit_code,
            content_type,
            byte_len,
            truncated,
        };
        let binary_frame = WireFrame::PluginReadonly {
            stream_id,
            byte_offset: 0,
            flags: PluginReadonlyFlags::new(true),
            payload,
        };

        Ok(PluginInvocationChunk {
            rpc_result,
            binary_frame,
        })
    }

    /// Loads the plugin's sandboxed HTML view with anti-TOCTOU SHA-256 double-check and prepends
    /// a strict defense-in-depth `<meta http-equiv="Content-Security-Policy">` tag.
    pub fn load_verified_view_html(&self, plugin_id: &str) -> Result<String, PluginHostError> {
        let Some(plug) = self.plugins.get(plugin_id) else {
            return Err(PluginHostError::NotFound(plugin_id.to_owned()));
        };
        let (Some(ref rel), Some(ref expected_hash)) =
            (&plug.view_html_rel, &plug.expected_view_html_sha256)
        else {
            return Err(PluginHostError::ViewNotDeclared(plugin_id.to_owned()));
        };

        let live_view =
            resolve_contained_file(&plug.manifest_dir, rel).map_err(|e| {
                PluginHostError::IntegrityFailed {
                    plugin_id: plug.plugin_id.clone(),
                    reason: e.to_string(),
                }
            })?;
        let meta = std::fs::metadata(&live_view).map_err(|e| PluginHostError::IntegrityFailed {
            plugin_id: plug.plugin_id.clone(),
            reason: e.to_string(),
        })?;
        if meta.len() as usize > MAX_PLUGIN_VIEW_HTML_BYTES {
            return Err(PluginHostError::IntegrityFailed {
                plugin_id: plug.plugin_id.clone(),
                reason: format!("view_html exceeds {MAX_PLUGIN_VIEW_HTML_BYTES} bytes"),
            });
        }
        verify_file_sha256(&live_view, expected_hash).map_err(|e| {
            PluginHostError::IntegrityFailed {
                plugin_id: plug.plugin_id.clone(),
                reason: e.to_string(),
            }
        })?;

        let raw_html = std::fs::read_to_string(&live_view).map_err(|e| {
            PluginHostError::IntegrityFailed {
                plugin_id: plug.plugin_id.clone(),
                reason: format!("view_html must be valid UTF-8: {e}"),
            }
        })?;
        Ok(prepend_defense_in_depth_meta_csp(&raw_html))
    }
}

/// Audits all `config.plugins` entries for `mlca doctor` diagnostics (manifest, SHA-256, local workspaces).
pub fn audit_plugins_for_doctor(config: &MlcaConfig) -> Vec<(String, Result<String, String>)> {
    let mut results = Vec::with_capacity(config.plugins.len());
    for cfg_plug in &config.plugins {
        let outcome = verify_single_plugin_registration(config, cfg_plug).map(|reg| {
            format!(
                "manifest + SHA-256 verified ({}, v{}, view={}, workspaces=[{}])",
                reg.entrypoint_path.display(),
                reg.version,
                reg.view_html_rel.is_some(),
                reg.allowed_workspaces.join(",")
            )
        });
        results.push((cfg_plug.id.clone(), outcome.map_err(|e| e.to_string())));
    }
    results
}

fn verify_single_plugin_registration(
    config: &MlcaConfig,
    cfg_plug: &ExternalPluginConfig,
) -> Result<RegisteredPlugin, PluginHostError> {
    for ws_id in &cfg_plug.allowed_workspaces {
        let Some(ws) = config.workspace(ws_id) else {
            return Err(PluginHostError::InvalidPlugin {
                plugin_id: cfg_plug.id.clone(),
                reason: format!("unknown workspace '{ws_id}'"),
            });
        };
        if ws.kind != WorkspaceKind::Local {
            return Err(PluginHostError::UnsupportedWorkspaceKind(ws.id.clone()));
        }
    }

    let loaded = load_and_validate_manifest(&cfg_plug.manifest_path).map_err(|e| {
        PluginHostError::InvalidPlugin {
            plugin_id: cfg_plug.id.clone(),
            reason: e.to_string(),
        }
    })?;
    if loaded.manifest.id != cfg_plug.id {
        return Err(PluginHostError::InvalidPlugin {
            plugin_id: cfg_plug.id.clone(),
            reason: format!(
                "manifest id '{}' does not match config.toml plugin id '{}'",
                loaded.manifest.id, cfg_plug.id
            ),
        });
    }

    // Startup SHA-256 check on plugin binary!
    verify_file_sha256(&loaded.entrypoint_path, &cfg_plug.binary_sha256).map_err(|e| {
        PluginHostError::IntegrityFailed {
            plugin_id: cfg_plug.id.clone(),
            reason: e.to_string(),
        }
    })?;

    // If manifest declares a view_html, require a valid SHA-256 pin (matching if declared in both) and verify!
    let expected_view_html_sha256 = match (&loaded.view_html_path, &loaded.manifest.view_html) {
        (Some(view_path), Some(_)) => {
            let pin = match (&cfg_plug.view_html_sha256, &loaded.manifest.view_html_sha256) {
                (Some(a), Some(b)) => {
                    if a != b {
                        return Err(PluginHostError::IntegrityFailed {
                            plugin_id: cfg_plug.id.clone(),
                            reason: "config.toml view_html_sha256 disagrees with plugin.toml view_html_sha256".into(),
                        });
                    }
                    a.clone()
                }
                (Some(a), None) => a.clone(),
                (None, Some(b)) => b.clone(),
                (None, None) => {
                    return Err(PluginHostError::InvalidPlugin {
                        plugin_id: cfg_plug.id.clone(),
                        reason: "view_html declared in plugin.toml requires view_html_sha256 pin".into(),
                    });
                }
            };
            let meta = std::fs::metadata(view_path).map_err(|e| {
                PluginHostError::IntegrityFailed {
                    plugin_id: cfg_plug.id.clone(),
                    reason: e.to_string(),
                }
            })?;
            if meta.len() as usize > MAX_PLUGIN_VIEW_HTML_BYTES {
                return Err(PluginHostError::InvalidPlugin {
                    plugin_id: cfg_plug.id.clone(),
                    reason: format!("view_html exceeds {MAX_PLUGIN_VIEW_HTML_BYTES} bytes"),
                });
            }
            verify_file_sha256(view_path, &pin).map_err(|e| match e {
                ManifestError::Sha256Mismatch { .. } => PluginHostError::IntegrityFailed {
                    plugin_id: cfg_plug.id.clone(),
                    reason: e.to_string(),
                },
                other => PluginHostError::InvalidPlugin {
                    plugin_id: cfg_plug.id.clone(),
                    reason: other.to_string(),
                },
            })?;
            Some(pin)
        }
        _ => None,
    };

    Ok(RegisteredPlugin {
        plugin_id: cfg_plug.id.clone(),
        display_name: loaded.manifest.display_name,
        version: loaded.manifest.version,
        manifest_dir: loaded.manifest_dir,
        entrypoint_rel: loaded.manifest.entrypoint,
        entrypoint_path: loaded.entrypoint_path,
        args: loaded.manifest.args,
        expected_binary_sha256: cfg_plug.binary_sha256.clone(),
        view_html_rel: loaded.manifest.view_html,
        expected_view_html_sha256,
        readonly_subpaths: loaded.normalized_subpaths,
        timeout: Duration::from_secs(loaded.manifest.timeout_secs),
        max_output_bytes: loaded.manifest.max_output_bytes,
        allowed_workspaces: cfg_plug.allowed_workspaces.clone(),
    })
}

fn collect_minimal_os_runtime_ro_paths() -> Vec<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        let mut out = Vec::new();
        for sys_p in ["/usr", "/bin", "/lib", "/lib64", "/etc/ld.so.cache"] {
            let p = Path::new(sys_p);
            if p.exists() {
                out.push(p.to_path_buf());
            }
        }
        out
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

fn detect_readonly_content_type(payload: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(payload) {
        let trimmed = s.trim();
        if (trimmed.starts_with('{') || trimmed.starts_with('['))
            && serde_json::from_str::<Value>(trimmed).is_ok()
        {
            return "application/json".into();
        }
    }
    "text/plain; charset=utf-8".into()
}

fn prepend_defense_in_depth_meta_csp(raw_html: &str) -> String {
    let meta_tag = format!(
        "<meta http-equiv=\"Content-Security-Policy\" content=\"{PLUGIN_VIEW_META_CSP}\">"
    );
    let lower = raw_html.to_ascii_lowercase();
    if let Some(head_pos) = lower.find("<head>") {
        let insert_at = head_pos + "<head>".len();
        let mut out = String::with_capacity(raw_html.len() + meta_tag.len() + 1);
        out.push_str(&raw_html[..insert_at]);
        out.push_str(&meta_tag);
        out.push_str(&raw_html[insert_at..]);
        out
    } else {
        format!("<!doctype html><html><head><meta charset=\"utf-8\">{meta_tag}</head><body>{raw_html}</body></html>")
    }
}
