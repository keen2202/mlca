#![deny(warnings)]
#![forbid(unsafe_code)]

//! Stage 3 Gate-1 Built-In Module: Read-Only Transcript Adapter (`docs/05 §3.2`).
//!
//! Security & Structural Isolation Guarantees:
//! 1. **Zero PTY Write-Back Capability**: This crate does NOT depend on `mlca-pty` and holds zero
//!    session write handles. It can only read bounded byte slices from pre-registered local
//!    workspaces and emit unidirectional `0x20 PLUGIN_READONLY` wire frames.
//! 2. **Zero Outbound Network**: This crate depends on zero networking crates and performs zero
//!    socket operations (`docs/05 §3.2.2`).
//! 3. **Symlink Escape & Credential Denylist Defense**: Every candidate file is checked against a
//!    hardcoded credential/secret denylist both BEFORE and AFTER `std::fs::canonicalize()`, and
//!    verified to reside strictly inside the canonicalized workspace root directory.

use mlca_protocol::{
    PluginReadonlyFlags, TranscriptEntry, TranscriptReadResult, WireFrame, WorkspaceConfig,
    WorkspaceKind, DEFAULT_TRANSCRIPT_MAX_READ_BYTES, MAX_PLUGIN_READONLY_PAYLOAD_BYTES,
};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::UNIX_EPOCH;
use thiserror::Error;

const MAX_DISCOVERY_DEPTH: usize = 4;
const MAX_DISCOVERY_ENTRIES: usize = 200;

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
    #[error("readonly transcript adapter supports local host workspaces only (workspace '{0}' is wsl2)")]
    UnsupportedWorkspaceKind(String),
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

/// Output of a validated read-only slice operation: RPC metadata + unidirectional `0x20` frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadonlyTranscriptChunk {
    pub rpc_result: TranscriptReadResult,
    pub binary_frame: WireFrame,
}

/// Stateless/on-demand read-only transcript reader (spawns 0 threads and 0 file watchers).
pub struct ReadonlyTranscriptAdapter {
    max_read_bytes: usize,
    next_stream_id: AtomicU32,
}

impl Default for ReadonlyTranscriptAdapter {
    fn default() -> Self {
        Self::new(DEFAULT_TRANSCRIPT_MAX_READ_BYTES)
    }
}

impl ReadonlyTranscriptAdapter {
    pub fn new(max_read_bytes: usize) -> Self {
        let clamped = max_read_bytes.clamp(1024, MAX_PLUGIN_READONLY_PAYLOAD_BYTES);
        Self {
            max_read_bytes: clamped,
            next_stream_id: AtomicU32::new(1),
        }
    }

    pub fn list_workspace_transcripts(
        &self,
        workspace: &WorkspaceConfig,
    ) -> Result<Vec<TranscriptEntry>, TranscriptError> {
        let canon_root = resolve_local_workspace_root(workspace)?;
        let mut entries = Vec::new();
        collect_safe_transcripts(&canon_root, &canon_root, 0, &mut entries);
        entries.sort_by(|a, b| {
            b.modified_unix_ms
                .cmp(&a.modified_unix_ms)
                .then_with(|| a.relative_path.cmp(&b.relative_path))
        });
        Ok(entries)
    }

    pub fn read_transcript_slice(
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

        Ok(ReadonlyTranscriptChunk {
            rpc_result,
            binary_frame,
        })
    }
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
}
