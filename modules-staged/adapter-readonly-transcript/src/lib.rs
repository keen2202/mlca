#![deny(warnings)]
#![forbid(unsafe_code)]

//! Stage 3 Gate-1 Built-In Module: Read-Only Transcript Adapter (`docs/05 §3.2`).
//!
//! Security & Structural Isolation Guarantees:
//! 1. **Zero PTY Write-Back Capability**: This crate does NOT depend on `mlca-pty` and holds zero
//!    session write handles. It can only read bounded byte slices from pre-registered local or
//!    non-root WSL2 workspaces and emit unidirectional `0x20 PLUGIN_READONLY` wire frames.
//! 2. **Zero Outbound Network**: This crate depends on zero networking crates and performs zero
//!    socket operations (`docs/05 §3.2.2`).
//! 3. **Symlink Escape & Credential Denylist Defense**: Every candidate file is checked against a
//!    hardcoded credential/secret denylist both BEFORE and AFTER `canonicalize()` (native OS
//!    `std::fs::canonicalize` on `local` workspaces; Linux kernel `/usr/bin/realpath -e` executed
//!    strictly under verified non-root `wsl_user` on `wsl2` workspaces), and verified to reside
//!    strictly inside the canonicalized workspace root directory.

use mlca_protocol::config::validate_wsl_user;
use mlca_protocol::{
    PluginReadonlyFlags, TranscriptEntry, TranscriptReadResult, WireFrame, WorkspaceConfig,
    WorkspaceKind, DEFAULT_TRANSCRIPT_MAX_READ_BYTES, MAX_PLUGIN_READONLY_PAYLOAD_BYTES,
};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};
use thiserror::Error;

const MAX_DISCOVERY_DEPTH: usize = 4;
const MAX_DISCOVERY_ENTRIES: usize = 200;
const WSL_CMD_TIMEOUT: Duration = Duration::from_secs(10);
const WSL_LIST_STDOUT_CAP_BYTES: usize = 2 * 1024 * 1024;
const WSL_META_STDOUT_CAP_BYTES: usize = 16 * 1024;
const WSL_STDERR_CAP_BYTES: usize = 16 * 1024;

const ALLOWED_TRANSCRIPT_EXTENSIONS: &[&str] = &["jsonl", "json", "log", "md", "txt"];

const FORBIDDEN_DIR_COMPONENTS: &[&str] = &[
    ".git",
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".docker",
    ".azure",
    ".config",
    "node_modules",
    "target",
];

const FORBIDDEN_EXACT_FILENAMES: &[&str] = &[
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "authorized_keys",
    "known_hosts",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
    "devices.json",
    "config.toml",
];

const FORBIDDEN_SECRET_EXTENSIONS: &[&str] = &["pem", "key", "pfx", "p12", "kdbx", "der"];

#[derive(Debug, Error)]
pub enum TranscriptError {
    #[error("unsupported workspace kind '{0}'")]
    UnsupportedWorkspaceKind(String),
    #[error("E_WSL_USER_INVALID_OR_ROOT: {0}")]
    WslUserInvalidOrRoot(String),
    #[error("workspace root '{0}' cannot be resolved: {1}")]
    WorkspaceRootUnavailable(String, String),
    #[error("invalid transcript relative path '{0}'")]
    InvalidRelativePath(String),
    #[error("access denied: path '{0}' matches protected credential or secret denylist")]
    ForbiddenCredentialPath(String),
    #[error("access denied: resolved path escapes workspace root")]
    PathEscapesWorkspace,
    #[error("access denied: file extension is not an allowed read-only transcript format")]
    DisallowedExtension,
    #[error("transcript file '{0}' not found")]
    NotFound(String),
    #[error("failed to read transcript file: {0}")]
    Io(String),
}

/// Output of a shell-free, non-interactive `wsl.exe` read-only command execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslReadonlyOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: String,
    pub stdout_truncated: bool,
}

/// Injectable execution interface for read-only WSL2 filesystem commands (`docs/01 §4.2`, `docs/05 §3.2`).
/// Keeps `mlca-adapter-readonly-transcript` 100% decoupled from `mlca-pty` (`#![forbid(unsafe_code)]`).
pub trait WslReadonlyRunner: Send + Sync + 'static {
    fn run_wsl_readonly(
        &self,
        distro: &str,
        wsl_user: &str,
        exec_args: &[&str],
        max_stdout_bytes: usize,
    ) -> Result<WslReadonlyOutput, String>;
}

/// Production shell-free WSL2 read-only runner invoking:
/// `wsl.exe --distribution <distro> --user <wsl_user> --exec <exec_args...>`
/// with `stdin = null`, `MLCA_*` environment variables stripped, bounded output pipes, and a 10s wall-clock timeout.
#[derive(Debug, Default)]
pub struct SystemWslReadonlyRunner;

impl WslReadonlyRunner for SystemWslReadonlyRunner {
    fn run_wsl_readonly(
        &self,
        distro: &str,
        wsl_user: &str,
        exec_args: &[&str],
        max_stdout_bytes: usize,
    ) -> Result<WslReadonlyOutput, String> {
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
            .envs(
                std::env::vars()
                    .filter(|(k, _)| !k.to_ascii_uppercase().starts_with("MLCA_")),
            );

        spawn_and_collect_bounded(cmd, max_stdout_bytes, WSL_CMD_TIMEOUT)
    }
}

/// Spawns a read-only child command and collects at most `max_stdout_bytes` of stdout
/// within `timeout`, terminating the child early if the stdout cap is reached or timeout expires.
pub fn spawn_and_collect_bounded(
    mut cmd: Command,
    max_stdout_bytes: usize,
    timeout: Duration,
) -> Result<WslReadonlyOutput, String> {
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    let out_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "missing child stdout pipe".to_owned())?;
    let err_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "missing child stderr pipe".to_owned())?;

    let read_limit = max_stdout_bytes.saturating_add(1);
    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::with_capacity(max_stdout_bytes.min(65536));
        let _ = out_pipe.take(read_limit as u64).read_to_end(&mut buf);
        buf
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::with_capacity(1024);
        let _ = err_pipe
            .take(WSL_STDERR_CAP_BYTES as u64)
            .read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if out_handle.is_finished() {
                    // Reader already hit `max_stdout_bytes + 1` cap and closed pipe; stop child cleanly.
                    let _ = child.kill();
                    match child.wait() {
                        Ok(st) => break st,
                        Err(e) => return Err(e.to_string()),
                    }
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "read-only WSL command timed out after {}s",
                        timeout.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e.to_string());
            }
        }
    };

    let mut stdout = out_handle.join().unwrap_or_default();
    let stdout_truncated = stdout.len() > max_stdout_bytes;
    if stdout_truncated {
        stdout.truncate(max_stdout_bytes);
    }
    let stderr = err_handle.join().unwrap_or_default();
    let exit_code = status.code().unwrap_or(-1);

    Ok(WslReadonlyOutput {
        exit_code,
        stdout,
        stderr,
        stdout_truncated,
    })
}

/// Output of a validated read-only slice operation: RPC metadata + unidirectional `0x20` frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadonlyTranscriptChunk {
    pub rpc_result: TranscriptReadResult,
    pub binary_frame: WireFrame,
}

/// Stateless/on-demand read-only transcript reader (spawns 0 background threads and 0 file watchers).
pub struct ReadonlyTranscriptAdapter {
    max_read_bytes: usize,
    next_stream_id: AtomicU32,
    wsl_runner: Arc<dyn WslReadonlyRunner>,
}

impl Default for ReadonlyTranscriptAdapter {
    fn default() -> Self {
        Self::new(DEFAULT_TRANSCRIPT_MAX_READ_BYTES)
    }
}

impl ReadonlyTranscriptAdapter {
    pub fn new(max_read_bytes: usize) -> Self {
        Self::with_wsl_runner(max_read_bytes, Arc::new(SystemWslReadonlyRunner))
    }

    pub fn with_wsl_runner(
        max_read_bytes: usize,
        wsl_runner: Arc<dyn WslReadonlyRunner>,
    ) -> Self {
        let clamped = max_read_bytes.clamp(1024, MAX_PLUGIN_READONLY_PAYLOAD_BYTES);
        Self {
            max_read_bytes: clamped,
            next_stream_id: AtomicU32::new(1),
            wsl_runner,
        }
    }

    pub fn list_workspace_transcripts(
        &self,
        workspace: &WorkspaceConfig,
    ) -> Result<Vec<TranscriptEntry>, TranscriptError> {
        let mut entries = match workspace.kind {
            WorkspaceKind::Local => {
                let canon_root = resolve_local_workspace_root(workspace)?;
                let mut local_entries = Vec::new();
                collect_safe_transcripts(&canon_root, &canon_root, 0, &mut local_entries);
                local_entries
            }
            WorkspaceKind::Wsl2 => self.list_wsl2_workspace_transcripts(workspace)?,
        };
        entries.sort_by(|a, b| {
            b.modified_unix_ms
                .cmp(&a.modified_unix_ms)
                .then_with(|| a.relative_path.cmp(&b.relative_path))
        });
        if entries.len() > MAX_DISCOVERY_ENTRIES {
            entries.truncate(MAX_DISCOVERY_ENTRIES);
        }
        Ok(entries)
    }

    pub fn read_transcript_slice(
        &self,
        workspace: &WorkspaceConfig,
        relative_path: &str,
        byte_offset: u64,
        requested_max_bytes: Option<usize>,
    ) -> Result<ReadonlyTranscriptChunk, TranscriptError> {
        match workspace.kind {
            WorkspaceKind::Local => {
                self.read_local_transcript_slice(workspace, relative_path, byte_offset, requested_max_bytes)
            }
            WorkspaceKind::Wsl2 => {
                self.read_wsl2_transcript_slice(workspace, relative_path, byte_offset, requested_max_bytes)
            }
        }
    }

    fn read_local_transcript_slice(
        &self,
        workspace: &WorkspaceConfig,
        relative_path: &str,
        byte_offset: u64,
        requested_max_bytes: Option<usize>,
    ) -> Result<ReadonlyTranscriptChunk, TranscriptError> {
        let canon_root = resolve_local_workspace_root(workspace)?;
        let normalized_rel = validate_relative_path(relative_path)?;

        // 1. Pre-open denylist & extension check on user-supplied relative path.
        if is_denylisted_relative_or_tail(Path::new(&normalized_rel)) {
            return Err(TranscriptError::ForbiddenCredentialPath(
                relative_path.to_owned(),
            ));
        }
        if !has_allowed_transcript_extension(Path::new(&normalized_rel)) {
            return Err(TranscriptError::DisallowedExtension);
        }

        let candidate = canon_root.join(&normalized_rel);
        if !candidate.exists() && fs::symlink_metadata(&candidate).is_err() {
            return Err(TranscriptError::NotFound(relative_path.to_owned()));
        }

        // 2. Mandatory `canonicalize()` symlink resolution & workspace containment check (`docs/05 §3.2.2`).
        let canon_target = fs::canonicalize(&candidate).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                TranscriptError::NotFound(relative_path.to_owned())
            } else {
                TranscriptError::Io(e.to_string())
            }
        })?;

        if !canon_target.starts_with(&canon_root) {
            return Err(TranscriptError::PathEscapesWorkspace);
        }

        // 3. Re-check denylist & allowed extension on the CANONICALIZED path so an in-workspace
        //    symlink like `notes.log -> ./oauth_tokens.json` or `notes.log -> ./.env` is blocked!
        let canon_rel = canon_target
            .strip_prefix(&canon_root)
            .map_err(|_| TranscriptError::PathEscapesWorkspace)?;
        if is_denylisted_relative_or_tail(canon_rel) || has_sensitive_system_component(&canon_target)
        {
            return Err(TranscriptError::ForbiddenCredentialPath(
                relative_path.to_owned(),
            ));
        }
        if !has_allowed_transcript_extension(&canon_target) {
            return Err(TranscriptError::DisallowedExtension);
        }

        // 4. Open strictly read-only (`File::open`) and verify regular file metadata.
        let mut file =
            File::open(&canon_target).map_err(|e| TranscriptError::Io(e.to_string()))?;
        let meta = file
            .metadata()
            .map_err(|e| TranscriptError::Io(e.to_string()))?;
        if !meta.is_file() {
            return Err(TranscriptError::InvalidRelativePath(
                relative_path.to_owned(),
            ));
        }

        let total_size_bytes = meta.len();
        let actual_offset = byte_offset.min(total_size_bytes);
        let limit = requested_max_bytes
            .unwrap_or(self.max_read_bytes)
            .clamp(1, self.max_read_bytes);
        let to_read = (total_size_bytes - actual_offset).min(limit as u64) as usize;

        let mut buf = vec![0u8; to_read];
        if to_read > 0 {
            file.seek(SeekFrom::Start(actual_offset))
                .map_err(|e| TranscriptError::Io(e.to_string()))?;
            let mut filled = 0usize;
            while filled < to_read {
                let n = file
                    .read(&mut buf[filled..])
                    .map_err(|e| TranscriptError::Io(e.to_string()))?;
                if n == 0 {
                    buf.truncate(filled);
                    break;
                }
                filled += n;
            }
        }

        Ok(self.package_chunk(normalized_rel, actual_offset, total_size_bytes, buf))
    }

    /// Verifies WSL2 non-root user identity (`id -u > 0` & `id -un == wsl_user`) and resolves
    /// the Linux kernel canonical workspace root via `/usr/bin/realpath -e`.
    fn verify_and_resolve_wsl2_root<'a>(
        &self,
        workspace: &'a WorkspaceConfig,
    ) -> Result<(&'a str, &'a str, String), TranscriptError> {
        let distro = workspace
            .distro
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                TranscriptError::WslUserInvalidOrRoot(format!(
                    "missing distro for wsl2 workspace '{}'",
                    workspace.id
                ))
            })?;
        let wsl_user = workspace.wsl_user.as_deref().ok_or_else(|| {
            TranscriptError::WslUserInvalidOrRoot(format!(
                "missing wsl_user for wsl2 workspace '{}'",
                workspace.id
            ))
        })?;
        validate_wsl_user(&workspace.id, Some(wsl_user))
            .map_err(|e| TranscriptError::WslUserInvalidOrRoot(e.to_string()))?;

        // 1. Dynamic `UID != 0` check (`docs/02 §1.1`).
        let uid_out = self
            .wsl_runner
            .run_wsl_readonly(distro, wsl_user, &["/usr/bin/id", "-u"], 256)
            .map_err(|e| {
                TranscriptError::WslUserInvalidOrRoot(format!("failed to execute wsl.exe id -u: {e}"))
            })?;
        if uid_out.exit_code != 0 {
            return Err(TranscriptError::WslUserInvalidOrRoot(format!(
                "wsl id -u exited with {}: {}",
                uid_out.exit_code,
                uid_out.stderr.trim()
            )));
        }
        let uid_str = String::from_utf8_lossy(&uid_out.stdout);
        let uid: u32 = uid_str.trim().parse().map_err(|_| {
            TranscriptError::WslUserInvalidOrRoot(format!(
                "invalid decimal UID output '{}'",
                uid_str.trim()
            ))
        })?;
        if uid == 0 {
            return Err(TranscriptError::WslUserInvalidOrRoot(format!(
                "refusing WSL2 transcript access because user '{wsl_user}' in '{distro}' resolved to UID 0 (root)"
            )));
        }

        // 2. Dynamic `id -un == wsl_user` match check.
        let name_out = self
            .wsl_runner
            .run_wsl_readonly(distro, wsl_user, &["/usr/bin/id", "-un"], 256)
            .map_err(|e| {
                TranscriptError::WslUserInvalidOrRoot(format!(
                    "failed to execute wsl.exe id -un: {e}"
                ))
            })?;
        if name_out.exit_code != 0 {
            return Err(TranscriptError::WslUserInvalidOrRoot(format!(
                "wsl id -un exited with {}: {}",
                name_out.exit_code,
                name_out.stderr.trim()
            )));
        }
        let actual_name = String::from_utf8_lossy(&name_out.stdout);
        if actual_name.trim() != wsl_user {
            return Err(TranscriptError::WslUserInvalidOrRoot(format!(
                "resolved WSL username '{}' != configured wsl_user '{wsl_user}'",
                actual_name.trim()
            )));
        }

        // 3. Canonicalize workspace root inside Linux using `/usr/bin/realpath -e` and verify directory.
        let root_out = self
            .wsl_runner
            .run_wsl_readonly(
                distro,
                wsl_user,
                &["/usr/bin/realpath", "-e", "--", &workspace.cwd],
                WSL_META_STDOUT_CAP_BYTES,
            )
            .map_err(|e| TranscriptError::WorkspaceRootUnavailable(workspace.id.clone(), e))?;
        if root_out.exit_code != 0 {
            return Err(TranscriptError::WorkspaceRootUnavailable(
                workspace.id.clone(),
                root_out.stderr.trim().to_owned(),
            ));
        }
        let mut canon_root = String::from_utf8(root_out.stdout)
            .map_err(|e| {
                TranscriptError::WorkspaceRootUnavailable(workspace.id.clone(), e.to_string())
            })?
            .trim_end_matches(['\r', '\n'])
            .to_owned();
        if canon_root.len() > 1 {
            canon_root = canon_root.trim_end_matches('/').to_owned();
        }
        if !canon_root.starts_with('/') {
            return Err(TranscriptError::WorkspaceRootUnavailable(
                workspace.id.clone(),
                "canonical WSL root is not an absolute POSIX path".into(),
            ));
        }

        let dir_chk = self
            .wsl_runner
            .run_wsl_readonly(distro, wsl_user, &["/usr/bin/test", "-d", &canon_root], 64)
            .map_err(|e| TranscriptError::WorkspaceRootUnavailable(workspace.id.clone(), e))?;
        if dir_chk.exit_code != 0 {
            return Err(TranscriptError::WorkspaceRootUnavailable(
                workspace.id.clone(),
                "not a directory".into(),
            ));
        }

        Ok((distro, wsl_user, canon_root))
    }

    fn list_wsl2_workspace_transcripts(
        &self,
        workspace: &WorkspaceConfig,
    ) -> Result<Vec<TranscriptEntry>, TranscriptError> {
        let (distro, wsl_user, canon_root) = self.verify_and_resolve_wsl2_root(workspace)?;

        // `MAX_DISCOVERY_DEPTH = 4` (depths 0..=4 relative to root) corresponds to `find -maxdepth 5` for files.
        // Without `-L`, POSIX `find` NEVER traverses symlinked directories and `-type f` excludes symlinked files!
        let max_find_depth = (MAX_DISCOVERY_DEPTH + 1).to_string();

        // Try NUL-delimited GNU `stat --printf=%s/%Y/%n\0` first (safe even if filenames contain newlines),
        // falling back to portable `stat -c %s/%Y/%n` for BusyBox/Alpine WSL distributions.
        let gnu_args = build_wsl_find_args(&canon_root, &max_find_depth, true);
        let gnu_refs: Vec<&str> = gnu_args.iter().map(String::as_str).collect();
        let list_out = self
            .wsl_runner
            .run_wsl_readonly(distro, wsl_user, &gnu_refs, WSL_LIST_STDOUT_CAP_BYTES)
            .map_err(TranscriptError::Io)?;

        let (raw_bytes, nul_delimited) = if list_out.exit_code == 0 {
            (list_out.stdout, true)
        } else {
            let posix_args = build_wsl_find_args(&canon_root, &max_find_depth, false);
            let posix_refs: Vec<&str> = posix_args.iter().map(String::as_str).collect();
            let fb = self
                .wsl_runner
                .run_wsl_readonly(distro, wsl_user, &posix_refs, WSL_LIST_STDOUT_CAP_BYTES)
                .map_err(TranscriptError::Io)?;
            if fb.exit_code != 0 {
                return Err(TranscriptError::Io(format!(
                    "WSL transcript discovery failed ({}): {}",
                    fb.exit_code,
                    fb.stderr.trim()
                )));
            }
            (fb.stdout, false)
        };

        let root_prefix = if canon_root == "/" {
            "/".to_owned()
        } else {
            format!("{canon_root}/")
        };

        let sep = if nul_delimited { b'\0' } else { b'\n' };
        let mut entries = Vec::new();
        for rec in raw_bytes.split(|&b| b == sep) {
            if rec.is_empty() || entries.len() >= MAX_DISCOVERY_ENTRIES {
                continue;
            }
            let Ok(line) = std::str::from_utf8(rec) else {
                continue;
            };
            let line = if nul_delimited {
                line
            } else {
                line.trim_end_matches('\r')
            };
            // Format: `<size_bytes>:<mtime_secs>:<full_posix_path>`
            let mut parts = line.splitn(3, ':');
            let (Some(sz_s), Some(mt_s), Some(full_path)) =
                (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            let Ok(size_bytes) = sz_s.parse::<u64>() else {
                continue;
            };
            let Ok(mtime_secs) = mt_s.parse::<u64>() else {
                continue;
            };
            let Some(rel_raw) = full_path.strip_prefix(&root_prefix) else {
                continue;
            };
            let Ok(rel_clean) = validate_relative_path(rel_raw) else {
                continue;
            };
            let rel_path = Path::new(&rel_clean);
            if is_denylisted_relative_or_tail(rel_path)
                || !has_allowed_transcript_extension(rel_path)
                || has_sensitive_system_component(Path::new(&full_path))
            {
                continue;
            }
            entries.push(TranscriptEntry {
                relative_path: rel_clean,
                size_bytes,
                modified_unix_ms: mtime_secs.saturating_mul(1000),
            });
        }

        Ok(entries)
    }

    fn read_wsl2_transcript_slice(
        &self,
        workspace: &WorkspaceConfig,
        relative_path: &str,
        byte_offset: u64,
        requested_max_bytes: Option<usize>,
    ) -> Result<ReadonlyTranscriptChunk, TranscriptError> {
        let normalized_rel = validate_relative_path(relative_path)?;

        // 1. Pre-check denylist & allowed extension BEFORE spawning WSL commands.
        if is_denylisted_relative_or_tail(Path::new(&normalized_rel)) {
            return Err(TranscriptError::ForbiddenCredentialPath(
                relative_path.to_owned(),
            ));
        }
        if !has_allowed_transcript_extension(Path::new(&normalized_rel)) {
            return Err(TranscriptError::DisallowedExtension);
        }

        // 2. Verify non-root WSL identity & resolve canonical workspace root.
        let (distro, wsl_user, canon_root) = self.verify_and_resolve_wsl2_root(workspace)?;
        let candidate_posix = if canon_root == "/" {
            format!("/{normalized_rel}")
        } else {
            format!("{canon_root}/{normalized_rel}")
        };

        // 3. Resolve candidate inside Linux via `/usr/bin/realpath -e` (mandatory symlink resolution!).
        let rp_out = self
            .wsl_runner
            .run_wsl_readonly(
                distro,
                wsl_user,
                &["/usr/bin/realpath", "-e", "--", &candidate_posix],
                WSL_META_STDOUT_CAP_BYTES,
            )
            .map_err(TranscriptError::Io)?;
        if rp_out.exit_code != 0 {
            return Err(TranscriptError::NotFound(relative_path.to_owned()));
        }
        let canon_target = String::from_utf8(rp_out.stdout)
            .map_err(|e| TranscriptError::Io(e.to_string()))?
            .trim_end_matches(['\r', '\n'])
            .to_owned();

        let root_prefix = if canon_root == "/" {
            "/".to_owned()
        } else {
            format!("{canon_root}/")
        };
        let Some(canon_rel_str) = canon_target.strip_prefix(&root_prefix) else {
            return Err(TranscriptError::PathEscapesWorkspace);
        };

        // 4. Re-check credential denylist & extension on the CANONICALIZED target path!
        let canon_rel_path = Path::new(canon_rel_str);
        if is_denylisted_relative_or_tail(canon_rel_path)
            || has_sensitive_system_component(Path::new(&canon_target))
        {
            return Err(TranscriptError::ForbiddenCredentialPath(
                relative_path.to_owned(),
            ));
        }
        if !has_allowed_transcript_extension(canon_rel_path) {
            return Err(TranscriptError::DisallowedExtension);
        }

        // 5. Inspect file type & byte length via `/usr/bin/stat -c %F:%s -- <canon_target>`.
        let st_out = self
            .wsl_runner
            .run_wsl_readonly(
                distro,
                wsl_user,
                &["/usr/bin/stat", "-c", "%F:%s", "--", &canon_target],
                WSL_META_STDOUT_CAP_BYTES,
            )
            .map_err(TranscriptError::Io)?;
        if st_out.exit_code != 0 {
            return Err(TranscriptError::NotFound(relative_path.to_owned()));
        }
        let st_line = String::from_utf8_lossy(&st_out.stdout);
        let st_trimmed = st_line.trim();
        let Some((ftype, size_str)) = st_trimmed.rsplit_once(':') else {
            return Err(TranscriptError::Io(format!(
                "unexpected WSL stat output: '{st_trimmed}'"
            )));
        };
        let ftype_lower = ftype.to_ascii_lowercase();
        if !ftype_lower.contains("regular") {
            return Err(TranscriptError::InvalidRelativePath(
                relative_path.to_owned(),
            ));
        }
        let total_size_bytes: u64 = size_str
            .parse()
            .map_err(|_| TranscriptError::Io(format!("invalid WSL stat size '{size_str}'")))?;

        let actual_offset = byte_offset.min(total_size_bytes);
        let limit = requested_max_bytes
            .unwrap_or(self.max_read_bytes)
            .clamp(1, self.max_read_bytes);
        let to_read = (total_size_bytes - actual_offset).min(limit as u64) as usize;

        // 6. Read strictly bounded `[actual_offset .. actual_offset + to_read]` slice without shell!
        let buf = if to_read == 0 {
            Vec::new()
        } else {
            let if_arg = format!("if={canon_target}");
            let skip_arg = format!("skip={actual_offset}");
            let count_arg = format!("count={to_read}");
            let dd_out = self
                .wsl_runner
                .run_wsl_readonly(
                    distro,
                    wsl_user,
                    &[
                        "/usr/bin/dd",
                        &if_arg,
                        "bs=65536",
                        "iflag=skip_bytes,count_bytes",
                        &skip_arg,
                        &count_arg,
                        "status=none",
                    ],
                    to_read,
                )
                .map_err(TranscriptError::Io)?;

            if dd_out.exit_code == 0 {
                let mut v = dd_out.stdout;
                if v.len() > to_read {
                    v.truncate(to_read);
                }
                v
            } else {
                // Portable POSIX fallback (`tail -c +<1-based offset>`) capped at `to_read` bytes.
                let one_based = format!("+{}", actual_offset.saturating_add(1));
                let tail_out = self
                    .wsl_runner
                    .run_wsl_readonly(
                        distro,
                        wsl_user,
                        &["/usr/bin/tail", "-c", &one_based, "--", &canon_target],
                        to_read,
                    )
                    .map_err(TranscriptError::Io)?;
                if tail_out.exit_code != 0 && !tail_out.stdout_truncated {
                    return Err(TranscriptError::Io(format!(
                        "WSL slice read failed ({}): {}",
                        tail_out.exit_code,
                        tail_out.stderr.trim()
                    )));
                }
                let mut v = tail_out.stdout;
                if v.len() > to_read {
                    v.truncate(to_read);
                }
                v
            }
        };

        Ok(self.package_chunk(normalized_rel, actual_offset, total_size_bytes, buf))
    }

    fn package_chunk(
        &self,
        normalized_rel: String,
        actual_offset: u64,
        total_size_bytes: u64,
        buf: Vec<u8>,
    ) -> ReadonlyTranscriptChunk {
        let eof = actual_offset.saturating_add(buf.len() as u64) >= total_size_bytes;
        let stream_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let rpc_result = TranscriptReadResult {
            stream_id,
            relative_path: normalized_rel,
            byte_offset: actual_offset,
            byte_len: buf.len(),
            total_size_bytes,
            eof,
        };
        let binary_frame = WireFrame::PluginReadonly {
            stream_id,
            byte_offset: actual_offset,
            flags: PluginReadonlyFlags::new(eof),
            payload: buf,
        };
        ReadonlyTranscriptChunk {
            rpc_result,
            binary_frame,
        }
    }
}

fn build_wsl_find_args(canon_root: &str, max_depth: &str, gnu_nul_printf: bool) -> Vec<String> {
    let mut args = vec![
        "/usr/bin/find".to_owned(),
        canon_root.to_owned(),
        "-maxdepth".to_owned(),
        max_depth.to_owned(),
        "(".to_owned(),
    ];
    for (idx, forbidden) in FORBIDDEN_DIR_COMPONENTS.iter().enumerate() {
        if idx > 0 {
            args.push("-o".to_owned());
        }
        args.push("-name".to_owned());
        args.push((*forbidden).to_owned());
    }
    args.extend([
        ")".to_owned(),
        "-prune".to_owned(),
        "-o".to_owned(),
        "-type".to_owned(),
        "f".to_owned(),
        "-exec".to_owned(),
        "/usr/bin/stat".to_owned(),
    ]);
    if gnu_nul_printf {
        args.push("--printf=%s:%Y:%n\\0".to_owned());
    } else {
        args.push("-c".to_owned());
        args.push("%s:%Y:%n".to_owned());
    }
    args.push("--".to_owned());
    args.push("{}".to_owned());
    args.push("+".to_owned());
    args
}

fn resolve_local_workspace_root(workspace: &WorkspaceConfig) -> Result<PathBuf, TranscriptError> {
    if workspace.kind != WorkspaceKind::Local {
        return Err(TranscriptError::UnsupportedWorkspaceKind(
            workspace.id.clone(),
        ));
    }
    let root = fs::canonicalize(&workspace.cwd)
        .map_err(|e| TranscriptError::WorkspaceRootUnavailable(workspace.id.clone(), e.to_string()))?;
    if !root.is_dir() {
        return Err(TranscriptError::WorkspaceRootUnavailable(
            workspace.id.clone(),
            "not a directory".into(),
        ));
    }
    Ok(root)
}

fn validate_relative_path(raw: &str) -> Result<String, TranscriptError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed != raw
        || raw.contains('\0')
        || raw.contains('\\')
        || raw.starts_with('/')
    {
        return Err(TranscriptError::InvalidRelativePath(raw.to_owned()));
    }
    let p = Path::new(raw);
    let mut parts = Vec::new();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| TranscriptError::InvalidRelativePath(raw.to_owned()))?;
                if s.is_empty() {
                    return Err(TranscriptError::InvalidRelativePath(raw.to_owned()));
                }
                parts.push(s);
            }
            _ => return Err(TranscriptError::InvalidRelativePath(raw.to_owned())),
        }
    }
    if parts.is_empty() {
        return Err(TranscriptError::InvalidRelativePath(raw.to_owned()));
    }
    Ok(parts.join("/"))
}

fn collect_safe_transcripts(
    canon_root: &Path,
    cur_dir: &Path,
    depth: usize,
    out: &mut Vec<TranscriptEntry>,
) {
    if depth > MAX_DISCOVERY_DEPTH || out.len() >= MAX_DISCOVERY_ENTRIES {
        return;
    }
    let Ok(rd) = fs::read_dir(cur_dir) else {
        return;
    };
    for entry in rd.flatten() {
        if out.len() >= MAX_DISCOVERY_ENTRIES {
            break;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        // Never traverse symlinked directories.
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        let Ok(rel) = path.strip_prefix(canon_root) else {
            continue;
        };
        if is_denylisted_relative_or_tail(rel) {
            continue;
        }
        if ft.is_dir() {
            collect_safe_transcripts(canon_root, &path, depth + 1, out);
        } else if ft.is_file() && has_allowed_transcript_extension(rel) {
            let Ok(canon_file) = fs::canonicalize(&path) else {
                continue;
            };
            if !canon_file.starts_with(canon_root) || has_sensitive_system_component(&canon_file) {
                continue;
            }
            let Ok(meta) = fs::metadata(&canon_file) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let modified_unix_ms = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let rel_slash = rel
                .components()
                .filter_map(|c| match c {
                    Component::Normal(s) => s.to_str(),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("/");
            if !rel_slash.is_empty() {
                out.push(TranscriptEntry {
                    relative_path: rel_slash,
                    size_bytes: meta.len(),
                    modified_unix_ms,
                });
            }
        }
    }
}

fn has_allowed_transcript_extension(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    let lower = ext.to_ascii_lowercase();
    ALLOWED_TRANSCRIPT_EXTENSIONS.contains(&lower.as_str())
}

fn has_sensitive_system_component(full_path: &Path) -> bool {
    for comp in full_path.components() {
        if let Component::Normal(seg) = comp {
            let lower = seg.to_string_lossy().to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                ".ssh" | ".gnupg" | ".aws" | ".kube" | ".docker" | ".azure"
            ) {
                return true;
            }
        }
    }
    false
}

/// Hardcoded credential & secret denylist (`docs/05 §3.2.2`):
/// Blocks `*credential*`, `*auth*.json`, `.env*`, `~/.ssh/*`, private keys, and MLCA config/device files.
pub fn is_denylisted_relative_or_tail(rel: &Path) -> bool {
    for comp in rel.components() {
        let Component::Normal(seg) = comp else {
            return true;
        };
        let lower = seg.to_string_lossy().to_ascii_lowercase();
        if lower.contains("credential") {
            return true;
        }
        if FORBIDDEN_DIR_COMPONENTS.contains(&lower.as_str()) {
            return true;
        }
        if FORBIDDEN_EXACT_FILENAMES.contains(&lower.as_str()) {
            return true;
        }
        if lower == ".env"
            || lower.starts_with(".env.")
            || lower.starts_with(".env_")
            || lower.starts_with(".env-")
        {
            return true;
        }
        if lower.contains("auth") && lower.ends_with(".json") {
            return true;
        }
        if let Some((_, ext)) = lower.rsplit_once('.') {
            if FORBIDDEN_SECRET_EXTENSIONS.contains(&ext) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn local_ws(dir: &Path) -> WorkspaceConfig {
        WorkspaceConfig {
            id: "ws-test".into(),
            display_name: "Test Workspace".into(),
            kind: WorkspaceKind::Local,
            distro: None,
            wsl_user: None,
            cwd: dir.display().to_string(),
        }
    }

    #[test]
    fn denylist_blocks_credentials_auth_json_dotenv_and_ssh() {
        let blocked = [
            "credentials.json",
            "sub/gcp_credential_token.txt",
            "auth.json",
            "nested/oauth_state.json",
            "webauthn.json",
            ".env",
            ".env.local",
            ".env.production.txt",
            ".ssh/id_rsa",
            "keys/server.key",
            "certs/ca.pem",
            "devices.json",
            "config.toml",
        ];
        for path in blocked {
            assert!(
                is_denylisted_relative_or_tail(Path::new(path)),
                "expected '{path}' to be blocked by credential denylist"
            );
        }

        let allowed = [
            "transcript.jsonl",
            "logs/session_01.log",
            "notes/author_summary.md",
            "history/run_output.txt",
        ];
        for path in allowed {
            assert!(
                !is_denylisted_relative_or_tail(Path::new(path)),
                "expected '{path}' to be allowed"
            );
        }
    }

    #[test]
    fn reads_transcript_slices_and_blocks_traversal_denylist_and_symlinks() {
        let ws_dir = TempDir::new().unwrap();
        let outside_dir = TempDir::new().unwrap();

        fs::create_dir_all(ws_dir.path().join("sessions")).unwrap();
        fs::write(
            ws_dir.path().join("sessions/turn1.jsonl"),
            b"{\"seq\":1,\"msg\":\"hello\"}\n{\"seq\":2,\"msg\":\"world\"}\n",
        )
        .unwrap();

        // Plant secret files inside and outside the workspace.
        fs::write(ws_dir.path().join(".env"), b"API_KEY=super_secret").unwrap();
        fs::write(ws_dir.path().join("oauth_tokens.json"), b"{\"token\":\"sec\"}").unwrap();
        let outside_secret = outside_dir.path().join("outside_secret.log");
        fs::write(&outside_secret, b"OUTSIDE_WORKSPACE_SECRET").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            // Symlink escaping workspace root
            symlink(&outside_secret, ws_dir.path().join("sessions/escape.log")).unwrap();
            // Symlink staying inside workspace root but pointing to a denylisted auth.json!
            symlink(
                ws_dir.path().join("oauth_tokens.json"),
                ws_dir.path().join("sessions/sneaky_alias.log"),
            )
            .unwrap();
        }

        let ws = local_ws(ws_dir.path());
        let adapter = ReadonlyTranscriptAdapter::new(4096);

        // 1. Listing includes ONLY safe transcript files (never .env, oauth_tokens.json, or symlinks).
        let list = adapter.list_workspace_transcripts(&ws).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].relative_path, "sessions/turn1.jsonl");

        // 2. Bounded chunk reading emits exact `0x20 PLUGIN_READONLY` frame + EOF tracking.
        let c1 = adapter
            .read_transcript_slice(&ws, "sessions/turn1.jsonl", 0, Some(24))
            .unwrap();
        assert_eq!(c1.rpc_result.byte_offset, 0);
        assert_eq!(c1.rpc_result.byte_len, 24);
        assert!(!c1.rpc_result.eof);
        assert_eq!(
            c1.binary_frame,
            WireFrame::PluginReadonly {
                stream_id: c1.rpc_result.stream_id,
                byte_offset: 0,
                flags: PluginReadonlyFlags::new(false),
                payload: b"{\"seq\":1,\"msg\":\"hello\"}\n".to_vec(),
            }
        );

        let c2 = adapter
            .read_transcript_slice(&ws, "sessions/turn1.jsonl", 24, Some(64))
            .unwrap();
        assert!(c2.rpc_result.eof);

        // 3. Traversal, `.env`, and `*auth*.json` are strictly denied.
        assert!(matches!(
            adapter.read_transcript_slice(&ws, "../outside_secret.log", 0, None),
            Err(TranscriptError::InvalidRelativePath(_))
        ));
        assert!(matches!(
            adapter.read_transcript_slice(&ws, ".env", 0, None),
            Err(TranscriptError::ForbiddenCredentialPath(_))
        ));
        assert!(matches!(
            adapter.read_transcript_slice(&ws, "oauth_tokens.json", 0, None),
            Err(TranscriptError::ForbiddenCredentialPath(_))
        ));

        // 4. Unix symlinks escaping workspace OR aliasing in-workspace credential files are blocked!
        #[cfg(unix)]
        {
            assert!(matches!(
                adapter.read_transcript_slice(&ws, "sessions/escape.log", 0, None),
                Err(TranscriptError::PathEscapesWorkspace)
            ));
            assert!(matches!(
                adapter.read_transcript_slice(&ws, "sessions/sneaky_alias.log", 0, None),
                Err(TranscriptError::ForbiddenCredentialPath(_))
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn wsl2_workspace_enforces_non_root_realpath_containment_denylist_and_bounded_slices() {
        use std::os::unix::fs::symlink;

        /// Executes real Linux `/usr/bin/realpath`, `/usr/bin/find`, `/usr/bin/stat`, `/usr/bin/dd`,
        /// `/usr/bin/tail` commands against a real Linux directory while simulating `wsl.exe` identity checks.
        struct RealPosixWslSimulator {
            simulated_uid: u32,
            simulated_user: String,
            force_tail_fallback: bool,
        }

        impl WslReadonlyRunner for RealPosixWslSimulator {
            fn run_wsl_readonly(
                &self,
                _distro: &str,
                _wsl_user: &str,
                exec_args: &[&str],
                max_stdout_bytes: usize,
            ) -> Result<WslReadonlyOutput, String> {
                match exec_args {
                    ["/usr/bin/id", "-u"] => Ok(WslReadonlyOutput {
                        exit_code: 0,
                        stdout: format!("{}\n", self.simulated_uid).into_bytes(),
                        stderr: String::new(),
                        stdout_truncated: false,
                    }),
                    ["/usr/bin/id", "-un"] => Ok(WslReadonlyOutput {
                        exit_code: 0,
                        stdout: format!("{}\n", self.simulated_user).into_bytes(),
                        stderr: String::new(),
                        stdout_truncated: false,
                    }),
                    _ if self.force_tail_fallback && exec_args.first() == Some(&"/usr/bin/dd") => {
                        Ok(WslReadonlyOutput {
                            exit_code: 1,
                            stdout: Vec::new(),
                            stderr: "BusyBox dd: unrecognized flag iflag".into(),
                            stdout_truncated: false,
                        })
                    }
                    _ => {
                        let mut cmd = Command::new(exec_args[0]);
                        cmd.args(&exec_args[1..])
                            .stdin(Stdio::null())
                            .stdout(Stdio::piped())
                            .stderr(Stdio::piped());
                        spawn_and_collect_bounded(cmd, max_stdout_bytes, Duration::from_secs(5))
                    }
                }
            }
        }

        let ws_dir = TempDir::new().unwrap();
        let outside_dir = TempDir::new().unwrap();

        fs::create_dir_all(ws_dir.path().join("logs/run 01")).unwrap();
        fs::create_dir_all(ws_dir.path().join("node_modules/pkg")).unwrap();
        fs::write(
            ws_dir.path().join("logs/run 01/agent_trace.jsonl"),
            b"{\"turn\":1,\"status\":\"ok\"}\n{\"turn\":2,\"status\":\"done\"}\n",
        )
        .unwrap();
        // Ignored/pruned directory & secret files
        fs::write(
            ws_dir.path().join("node_modules/pkg/package.json"),
            b"{\"name\":\"ignored\"}",
        )
        .unwrap();
        fs::write(ws_dir.path().join(".env"), b"SECRET=1").unwrap();
        fs::write(ws_dir.path().join("oauth_state.json"), b"{\"tok\":\"x\"}").unwrap();
        let outside_secret = outside_dir.path().join("host_secret.log");
        fs::write(&outside_secret, b"HOST_OUTSIDE_SECRET").unwrap();

        symlink(&outside_secret, ws_dir.path().join("logs/escape.log")).unwrap();
        symlink(
            ws_dir.path().join("oauth_state.json"),
            ws_dir.path().join("logs/alias_auth.log"),
        )
        .unwrap();
        symlink(outside_dir.path(), ws_dir.path().join("logs/sym_dir")).unwrap();

        let wsl_ws = WorkspaceConfig {
            id: "mlca-wsl".into(),
            display_name: "WSL2 Ubuntu".into(),
            kind: WorkspaceKind::Wsl2,
            distro: Some("Ubuntu-24.04".into()),
            wsl_user: Some("dev".into()),
            cwd: ws_dir.path().display().to_string(),
        };

        // 1. UID == 0 (root alias in WSL) -> 100% REJECTED!
        let root_adapter = ReadonlyTranscriptAdapter::with_wsl_runner(
            4096,
            Arc::new(RealPosixWslSimulator {
                simulated_uid: 0,
                simulated_user: "dev".into(),
                force_tail_fallback: false,
            }),
        );
        assert!(matches!(
            root_adapter.list_workspace_transcripts(&wsl_ws),
            Err(TranscriptError::WslUserInvalidOrRoot(_))
        ));
        assert!(matches!(
            root_adapter.read_transcript_slice(&wsl_ws, "logs/run 01/agent_trace.jsonl", 0, None),
            Err(TranscriptError::WslUserInvalidOrRoot(_))
        ));

        // 2. Non-root user (`uid=1000`, `dev`) lists ONLY safe transcripts (handles spaces, prunes node_modules, skips symlinks & secrets).
        let ok_adapter = ReadonlyTranscriptAdapter::with_wsl_runner(
            4096,
            Arc::new(RealPosixWslSimulator {
                simulated_uid: 1000,
                simulated_user: "dev".into(),
                force_tail_fallback: false,
            }),
        );
        let listed = ok_adapter.list_workspace_transcripts(&wsl_ws).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].relative_path, "logs/run 01/agent_trace.jsonl");

        // 3. Slice reading via `dd` primary AND via portable `tail -c` fallback produces identical `0x20` frames!
        let c1 = ok_adapter
            .read_transcript_slice(&wsl_ws, "logs/run 01/agent_trace.jsonl", 0, Some(25))
            .unwrap();
        assert_eq!(c1.rpc_result.byte_len, 25);
        assert!(!c1.rpc_result.eof);

        let fallback_adapter = ReadonlyTranscriptAdapter::with_wsl_runner(
            4096,
            Arc::new(RealPosixWslSimulator {
                simulated_uid: 1000,
                simulated_user: "dev".into(),
                force_tail_fallback: true,
            }),
        );
        let c2 = fallback_adapter
            .read_transcript_slice(&wsl_ws, "logs/run 01/agent_trace.jsonl", 25, Some(64))
            .unwrap();
        assert!(c2.rpc_result.eof);
        assert_eq!(
            c2.binary_frame,
            WireFrame::PluginReadonly {
                stream_id: c2.rpc_result.stream_id,
                byte_offset: 25,
                flags: PluginReadonlyFlags::new(true),
                payload: b"{\"turn\":2,\"status\":\"done\"}\n".to_vec(),
            }
        );

        // 4. Symlink escaping workspace AND in-workspace symlink to `oauth_state.json` are blocked by `realpath` + second-pass denylist!
        assert!(matches!(
            ok_adapter.read_transcript_slice(&wsl_ws, "logs/escape.log", 0, None),
            Err(TranscriptError::PathEscapesWorkspace)
        ));
        assert!(matches!(
            ok_adapter.read_transcript_slice(&wsl_ws, "logs/alias_auth.log", 0, None),
            Err(TranscriptError::ForbiddenCredentialPath(_))
        ));
    }
}
