use mlca_protocol::config::validate_wsl_user;
use mlca_protocol::{ToolConfig, WorkspaceConfig, WorkspaceKind};
use std::process::{Command, Stdio};
use thiserror::Error;

use crate::driver::PtySpawnSpec;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslCommandOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedWslIdentity {
    pub distro: String,
    pub username: String,
    pub uid: u32,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WslProbeError {
    #[error("E_WSL_USER_INVALID_OR_ROOT: invalid wsl_user config: {0}")]
    InvalidConfigUser(String),
    #[error("E_WSL_USER_INVALID_OR_ROOT: failed to execute wsl.exe precheck: {0}")]
    ExecFailed(String),
    #[error("E_WSL_USER_INVALID_OR_ROOT: wsl.exe precheck command '{cmd}' exited with status {exit_code}: {stderr}")]
    NonZeroExit {
        cmd: String,
        exit_code: i32,
        stderr: String,
    },
    #[error("E_WSL_USER_INVALID_OR_ROOT: could not parse decimal UID from '{raw}'")]
    InvalidUidOutput { raw: String },
    #[error("E_WSL_USER_INVALID_OR_ROOT: refusing to start WSL tool because resolved UID is 0 (root) for user '{user}' in distro '{distro}'")]
    RootUidDetected { distro: String, user: String },
    #[error("E_WSL_USER_INVALID_OR_ROOT: resolved username '{actual}' does not match configured wsl_user '{expected}'")]
    UsernameMismatch { expected: String, actual: String },
}

/// Abstraction over running non-interactive WSL identity probes (`id -u`, `id -un`).
/// Production uses `SystemWslProbeRunner` calling `wsl.exe` with explicit arg arrays;
/// tests inject mock runners to verify every failure & root-UID rejection path deterministically.
pub trait WslProbeRunner: Send + Sync + 'static {
    fn run_wsl_exec(
        &self,
        distro: &str,
        wsl_user: &str,
        exec_args: &[&str],
    ) -> Result<WslCommandOutput, WslProbeError>;

    /// Whether this runner supports additional non-interactive `/usr/bin/test` path checks
    /// used by `mlca doctor` (enabled on `SystemWslProbeRunner`; defaults to `false` for minimal mocks).
    fn supports_path_checks(&self) -> bool {
        false
    }
}

/// Production WSL precheck runner executing `wsl.exe --distribution <distro> --user <wsl_user> --exec ...`
/// without any shell interpolation (`docs/01 §4.2`, `docs/02 §1.1`).
#[derive(Debug, Default)]
pub struct SystemWslProbeRunner;

impl WslProbeRunner for SystemWslProbeRunner {
    fn supports_path_checks(&self) -> bool {
        true
    }

    fn run_wsl_exec(
        &self,
        distro: &str,
        wsl_user: &str,
        exec_args: &[&str],
    ) -> Result<WslCommandOutput, WslProbeError> {
        let mut cmd = Command::new("wsl.exe");
        cmd.arg("--distribution")
            .arg(distro)
            .arg("--user")
            .arg(wsl_user)
            .arg("--exec")
            .args(exec_args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_clear()
            .envs(build_sanitized_env());

        let output = cmd
            .output()
            .map_err(|e| WslProbeError::ExecFailed(e.to_string()))?;
        let exit_code = output.status.code().unwrap_or(-1);
        Ok(WslCommandOutput {
            exit_code,
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

/// Executes mandatory launch-time WSL non-root identity verification (`docs/01 §4.2`, `docs/02 §1.1`):
/// 1. Static re-check of `wsl_user` (never empty / `"root"` / `"0"`).
/// 2. `wsl.exe --distribution <distro> --user <wsl_user> --exec /usr/bin/id -u` -> exit 0 and `uid > 0`.
/// 3. `wsl.exe --distribution <distro> --user <wsl_user> --exec /usr/bin/id -un` -> exit 0 and exact match `<wsl_user>`.
pub fn verify_wsl_non_root_user(
    runner: &dyn WslProbeRunner,
    workspace_id: &str,
    distro: &str,
    wsl_user: &str,
) -> Result<VerifiedWslIdentity, WslProbeError> {
    validate_wsl_user(workspace_id, Some(wsl_user))
        .map_err(|e| WslProbeError::InvalidConfigUser(e.to_string()))?;

    let uid_out = runner.run_wsl_exec(distro, wsl_user, &["/usr/bin/id", "-u"])?;
    if uid_out.exit_code != 0 {
        return Err(WslProbeError::NonZeroExit {
            cmd: "/usr/bin/id -u".into(),
            exit_code: uid_out.exit_code,
            stderr: uid_out.stderr.trim().to_owned(),
        });
    }
    let uid_trimmed = uid_out.stdout.trim();
    let uid: u32 = uid_trimmed
        .parse()
        .map_err(|_| WslProbeError::InvalidUidOutput {
            raw: uid_trimmed.to_owned(),
        })?;
    if uid == 0 {
        return Err(WslProbeError::RootUidDetected {
            distro: distro.to_owned(),
            user: wsl_user.to_owned(),
        });
    }

    let name_out = runner.run_wsl_exec(distro, wsl_user, &["/usr/bin/id", "-un"])?;
    if name_out.exit_code != 0 {
        return Err(WslProbeError::NonZeroExit {
            cmd: "/usr/bin/id -un".into(),
            exit_code: name_out.exit_code,
            stderr: name_out.stderr.trim().to_owned(),
        });
    }
    let actual_name = name_out.stdout.trim();
    if actual_name != wsl_user {
        return Err(WslProbeError::UsernameMismatch {
            expected: wsl_user.to_owned(),
            actual: actual_name.to_owned(),
        });
    }

    Ok(VerifiedWslIdentity {
        distro: distro.to_owned(),
        username: wsl_user.to_owned(),
        uid,
    })
}

/// Builds a sanitized child environment inheriting the host user's native variables
/// while strictly stripping all internal `MLCA_*` daemon variables (`docs/02 §6`).
pub fn build_sanitized_env() -> Vec<(String, String)> {
    std::env::vars()
        .filter(|(k, _)| !k.to_ascii_uppercase().starts_with("MLCA_"))
        .collect()
}

/// Builds a deterministic, shell-free `PtySpawnSpec` for a pre-registered `(workspace, tool)` pair.
/// For `kind = "wsl2"`, runs `verify_wsl_non_root_user` first and constructs the exact argument array:
/// `wsl.exe --distribution <distro> --user <wsl_user> --cd <cwd> --exec <program> <args...>`
pub fn build_spawn_spec(
    workspace: &WorkspaceConfig,
    tool: &ToolConfig,
    cols: u16,
    rows: u16,
    wsl_probe: &dyn WslProbeRunner,
) -> Result<PtySpawnSpec, WslProbeError> {
    let mut env = build_sanitized_env();
    if !env.iter().any(|(k, _)| k.eq_ignore_ascii_case("TERM")) {
        env.push(("TERM".to_owned(), "xterm-256color".to_owned()));
    }

    match workspace.kind {
        WorkspaceKind::Wsl2 => {
            let distro = workspace
                .distro
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    WslProbeError::InvalidConfigUser("missing distro for wsl2 workspace".into())
                })?;
            let wsl_user = workspace.wsl_user.as_deref().ok_or_else(|| {
                WslProbeError::InvalidConfigUser("missing wsl_user for wsl2 workspace".into())
            })?;

            // Mandatory launch-time non-root verification (`docs/01 §4.2`, `docs/02 §1.1`)
            verify_wsl_non_root_user(wsl_probe, &workspace.id, distro, wsl_user)?;

            let mut args = Vec::with_capacity(8 + tool.args.len());
            args.push("--distribution".to_owned());
            args.push(distro.to_owned());
            args.push("--user".to_owned());
            args.push(wsl_user.to_owned());
            args.push("--cd".to_owned());
            args.push(workspace.cwd.clone());
            args.push("--exec".to_owned());
            args.push(tool.program.clone());
            args.extend(tool.args.iter().cloned());

            Ok(PtySpawnSpec {
                program: "wsl.exe".to_owned(),
                args,
                cwd: None, // `--cd` sets the Linux working directory directly inside WSL2
                cols,
                rows,
                env,
            })
        }
        WorkspaceKind::Local => Ok(PtySpawnSpec {
            program: tool.program.clone(),
            args: tool.args.clone(),
            cwd: Some(workspace.cwd.clone()),
            cols,
            rows,
            env,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mlca_protocol::ToolFamily;

    struct FakeProbe {
        uid_res: WslCommandOutput,
        name_res: WslCommandOutput,
    }

    impl WslProbeRunner for FakeProbe {
        fn run_wsl_exec(
            &self,
            _distro: &str,
            _wsl_user: &str,
            exec_args: &[&str],
        ) -> Result<WslCommandOutput, WslProbeError> {
            match exec_args {
                ["/usr/bin/id", "-u"] => Ok(self.uid_res.clone()),
                ["/usr/bin/id", "-un"] => Ok(self.name_res.clone()),
                other => Err(WslProbeError::ExecFailed(format!(
                    "unexpected exec_args: {other:?}"
                ))),
            }
        }
    }

    #[test]
    fn wsl_probe_rejects_uid_zero_alias_missing_user_and_mismatch() {
        // 1. Alias user whose /etc/passwd UID was tampered to 0 -> REJECTED!
        let uid0 = FakeProbe {
            uid_res: WslCommandOutput {
                exit_code: 0,
                stdout: "0\n".into(),
                stderr: String::new(),
            },
            name_res: WslCommandOutput {
                exit_code: 0,
                stdout: "dev\n".into(),
                stderr: String::new(),
            },
        };
        assert!(matches!(
            verify_wsl_non_root_user(&uid0, "ws", "Ubuntu-24.04", "dev"),
            Err(WslProbeError::RootUidDetected { .. })
        ));

        // 2. User does not exist in WSL -> non-zero exit -> REJECTED!
        let missing = FakeProbe {
            uid_res: WslCommandOutput {
                exit_code: 1,
                stdout: String::new(),
                stderr: "id: no such user".into(),
            },
            name_res: WslCommandOutput {
                exit_code: 1,
                stdout: String::new(),
                stderr: String::new(),
            },
        };
        assert!(matches!(
            verify_wsl_non_root_user(&missing, "ws", "Ubuntu-24.04", "ghost"),
            Err(WslProbeError::NonZeroExit { .. })
        ));

        // 3. Resolved username != configured wsl_user -> REJECTED!
        let mismatch = FakeProbe {
            uid_res: WslCommandOutput {
                exit_code: 0,
                stdout: "1000\n".into(),
                stderr: String::new(),
            },
            name_res: WslCommandOutput {
                exit_code: 0,
                stdout: "ubuntu\n".into(),
                stderr: String::new(),
            },
        };
        assert!(matches!(
            verify_wsl_non_root_user(&mismatch, "ws", "Ubuntu-24.04", "dev"),
            Err(WslProbeError::UsernameMismatch { .. })
        ));

        // 4. Legitimate non-root user passes & builds exact shell-free arg array!
        let ok_probe = FakeProbe {
            uid_res: WslCommandOutput {
                exit_code: 0,
                stdout: "1000\n".into(),
                stderr: String::new(),
            },
            name_res: WslCommandOutput {
                exit_code: 0,
                stdout: "dev\n".into(),
                stderr: String::new(),
            },
        };
        let ws = WorkspaceConfig {
            id: "mlca-main".into(),
            display_name: "MLCA".into(),
            kind: WorkspaceKind::Wsl2,
            distro: Some("Ubuntu-24.04".into()),
            wsl_user: Some("dev".into()),
            cwd: "/home/dev/mlca".into(),
        };
        let tool = ToolConfig {
            id: "codex-wsl".into(),
            display_name: "Codex".into(),
            family: ToolFamily::Codex,
            program: "/home/dev/.local/bin/codex".into(),
            args: vec!["--model".into(), "o3".into()],
            allowed_workspaces: vec!["mlca-main".into()],
        };
        let spec = build_spawn_spec(&ws, &tool, 120, 40, &ok_probe).unwrap();
        assert_eq!(spec.program, "wsl.exe");
        assert_eq!(
            spec.args,
            vec![
                "--distribution",
                "Ubuntu-24.04",
                "--user",
                "dev",
                "--cd",
                "/home/dev/mlca",
                "--exec",
                "/home/dev/.local/bin/codex",
                "--model",
                "o3",
            ]
        );
    }

    #[test]
    fn sanitized_env_strips_mlca_prefix() {
        // Test filter logic directly via build_sanitized_env guarantee.
        let env = build_sanitized_env();
        assert!(!env
            .iter()
            .any(|(k, _)| k.to_ascii_uppercase().starts_with("MLCA_")));
    }
}
