use mlca_protocol::MlcaConfig;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StarterMode {
    Local,
    Wsl2,
}

#[derive(Debug, Clone)]
pub struct StarterConfigOptions {
    pub mode: StarterMode,
    pub fqdn: String,
    pub listen_port: u16,
    pub distro: String,
    pub wsl_user: String,
    pub cwd: String,
    pub cert_dir: String,
    pub tool_program: String,
}

/// Renders a schema-valid starter `config.toml` following `docs/06 §3` defaults:
/// - `refuse_privileged_execution = true`
/// - Tailnet-only trusted HTTPS cert paths (`tailscale cert <fqdn>`)
/// - All Stage 3 extensions explicitly `false`
pub fn render_starter_config(opts: &StarterConfigOptions) -> Result<String, String> {
    let cert_path = format!(
        "{}/{}.crt",
        opts.cert_dir.trim_end_matches(&['/', '\\'][..]),
        opts.fqdn
    );
    let key_path = format!(
        "{}/{}.key",
        opts.cert_dir.trim_end_matches(&['/', '\\'][..]),
        opts.fqdn
    );

    let ws_block = match opts.mode {
        StarterMode::Wsl2 => format!(
            r#"[[workspaces]]
id = "main"
display_name = "Main Workspace (WSL2 {distro})"
kind = "wsl2"
distro = "{distro}"
# WSL2 workspaces MUST bind a non-root Linux username (pre-checked for UID != 0 at launch).
wsl_user = "{wsl_user}"
cwd = "{cwd}""#,
            distro = escape_toml(&opts.distro),
            wsl_user = escape_toml(&opts.wsl_user),
            cwd = escape_toml(&opts.cwd),
        ),
        StarterMode::Local => format!(
            r#"[[workspaces]]
id = "main"
display_name = "Main Local Workspace"
kind = "local"
cwd = "{cwd}""#,
            cwd = escape_toml(&opts.cwd),
        ),
    };

    let content = format!(
        r#"# MLCA Host Configuration (`docs/06-roadmap-and-project-structure.md §3`)
# Obtain a trusted Tailnet certificate first:
#   tailscale cert --cert-file "{cert_path}" --key-file "{key_path}" "{fqdn}"
# Then verify readiness before starting:
#   mlca doctor

[security]
# Mandatory: daemon refuses to run as root or elevated Windows Administrator (Exit Code 77)
refuse_privileged_execution = true
session_idle_ttl_secs = 7200
session_abs_ttl_secs  = 43200

[network]
listen_port = {listen_port}
tailnet_fqdn  = "{fqdn}"
tls_cert_path = "{cert_path}"
tls_key_path  = "{key_path}"
# Empty defaults to allowing ONLY the host's own Tailscale user via Layer 0 WhoIs.
allowed_tailscale_users = []

[privacy]
memory_ring_buffer_bytes = 2097152
browser_idle_clear_secs = 120

[hygiene]
warn_on_tailscale_exit_node = true

# === Pre-registered Workspaces (converges launch surface; NOT an OS process sandbox) ===
{ws_block}

# === Pre-registered Tools (clients reference IDs only; arbitrary commands are rejected) ===
[[tools]]
id = "codex"
display_name = "OpenAI Codex CLI"
family = "codex"
program = "{tool_program}"
args = []
allowed_workspaces = ["main"]

[extensions]
# Stage 3 modules remain disabled by default until individually verified.
readonly_transcript_adapter  = false
status_only_notification     = false
dsh_official_web_forward     = false
single_window_preview        = false
external_third_party_plugins = false
native_app_client            = false
"#,
        listen_port = opts.listen_port,
        fqdn = escape_toml(&opts.fqdn),
        cert_path = escape_toml(&cert_path),
        key_path = escape_toml(&key_path),
        ws_block = ws_block,
        tool_program = escape_toml(&opts.tool_program),
    );

    // Guarantee every generated template strictly passes `MlcaConfig::parse_and_validate`.
    MlcaConfig::parse_and_validate(&content).map_err(|e| e.to_string())?;
    Ok(content)
}

/// Writes `content` to `dest`, refusing to overwrite existing files unless `force == true`,
/// and applying `0600` permissions on Unix.
pub fn write_starter_config(dest: &Path, content: &str, force: bool) -> Result<(), String> {
    if dest.exists() && !force {
        return Err(format!(
            "config file '{}' already exists (pass --force to overwrite)",
            dest.display()
        ));
    }
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create directory '{}': {e}", parent.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(dest)
            .map_err(|e| format!("failed to write '{}': {e}", dest.display()))?;
        f.write_all(content.as_bytes())
            .map_err(|e| format!("failed to write '{}': {e}", dest.display()))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(dest, content)
            .map_err(|e| format!("failed to write '{}': {e}", dest.display()))?;
    }
    Ok(())
}

fn escape_toml(raw: &str) -> String {
    raw.replace('\\', "/").replace('"', "\\\"")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn starter_templates_validate_cleanly_for_both_local_and_wsl2() {
        let local_toml = render_starter_config(&StarterConfigOptions {
            mode: StarterMode::Local,
            fqdn: "linux-box.tailnet.ts.net".into(),
            listen_port: 8443,
            distro: "Ubuntu-24.04".into(),
            wsl_user: "dev".into(),
            cwd: "/home/dev/workspace".into(),
            cert_dir: "/home/dev/.config/mlca/certs".into(),
            tool_program: "/home/dev/.local/bin/codex".into(),
        })
        .unwrap();
        let parsed_local = MlcaConfig::parse_and_validate(&local_toml).unwrap();
        assert_eq!(parsed_local.workspaces[0].kind, mlca_protocol::WorkspaceKind::Local);

        let wsl_toml = render_starter_config(&StarterConfigOptions {
            mode: StarterMode::Wsl2,
            fqdn: "win-host.tailnet.ts.net".into(),
            listen_port: 8443,
            distro: "Ubuntu-24.04".into(),
            wsl_user: "dev".into(),
            cwd: "/home/dev/workspace".into(),
            cert_dir: "C:/Users/dev/.config/mlca/certs".into(),
            tool_program: "/home/dev/.local/bin/codex".into(),
        })
        .unwrap();
        let parsed_wsl = MlcaConfig::parse_and_validate(&wsl_toml).unwrap();
        assert_eq!(parsed_wsl.workspaces[0].kind, mlca_protocol::WorkspaceKind::Wsl2);
        assert_eq!(parsed_wsl.workspaces[0].wsl_user.as_deref(), Some("dev"));

        // Reject root wsl_user even during config init!
        assert!(render_starter_config(&StarterConfigOptions {
            mode: StarterMode::Wsl2,
            fqdn: "win-host.tailnet.ts.net".into(),
            listen_port: 8443,
            distro: "Ubuntu-24.04".into(),
            wsl_user: "root".into(),
            cwd: "/home/dev/workspace".into(),
            cert_dir: "C:/Users/dev/.config/mlca/certs".into(),
            tool_program: "/home/dev/.local/bin/codex".into(),
        })
        .is_err());

        // write_starter_config respects no-overwrite unless force=true
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.toml");
        write_starter_config(&path, &local_toml, false).unwrap();
        assert!(write_starter_config(&path, &local_toml, false).is_err());
        write_starter_config(&path, &local_toml, true).unwrap();
    }
}
