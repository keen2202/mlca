#![forbid(unsafe_code)]

//! Stage 3 Gate-3 External Plugin Manifest (`plugin.toml`), Path Containment & SHA-256 Pinning
//! (`docs/05 §5`).

use mlca_protocol::MAX_PLUGIN_READONLY_PAYLOAD_BYTES;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

pub const DEFAULT_PLUGIN_TIMEOUT_SECS: u64 = 5;
pub const MAX_PLUGIN_TIMEOUT_SECS: u64 = 30;
pub const DEFAULT_PLUGIN_MAX_OUTPUT_BYTES: usize = 256 * 1024;
pub const MIN_PLUGIN_MAX_OUTPUT_BYTES: usize = 1024;
pub const MAX_PLUGIN_VIEW_HTML_BYTES: usize = 256 * 1024;

const FORBIDDEN_DIR_COMPONENTS: &[&str] = &[
    ".git",
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".docker",
    ".azure",
    ".config",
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
pub enum ManifestError {
    #[error("failed to read plugin manifest '{path}': {reason}")]
    Io { path: String, reason: String },
    #[error("failed to parse plugin.toml: {0}")]
    Parse(String),
    #[error("invalid plugin manifest field '{field}': {reason}")]
    InvalidField { field: String, reason: String },
    #[error("plugin path '{0}' escapes its manifest directory")]
    PathEscapesManifestDir(String),
    #[error("plugin readonly_subpath '{0}' is forbidden by credential/secret denylist")]
    ForbiddenSecretSubpath(String),
    #[error("SHA-256 integrity mismatch for '{path}' (expected {expected}, got {actual})")]
    Sha256Mismatch {
        path: String,
        expected: String,
        actual: String,
    },
}

/// Declarative `plugin.toml` manifest co-located with an external plugin package.
/// Note (`docs/05 §1`): This manifest is strictly an upper-bound metadata declaration;
/// actual filesystem, network, and subprocess enforcement happens in the OS kernel sandbox!
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginManifest {
    pub id: String,
    pub display_name: String,
    pub version: String,
    /// Relative path (inside manifest directory) to the executable binary/script.
    pub entrypoint: String,
    /// Optional fixed arguments appended before invocation (never shell-interpolated).
    #[serde(default)]
    pub args: Vec<String>,
    /// Optional relative paths inside the bound `local` workspace granted read-only access.
    #[serde(default)]
    pub readonly_subpaths: Vec<String>,
    /// Execution timeout in seconds (1..=30).
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    /// Maximum stdout bytes returned over `0x20 PLUGIN_READONLY` (1 KiB..=2 MiB).
    #[serde(default = "default_max_output_bytes")]
    pub max_output_bytes: usize,
    /// Optional relative path (inside manifest directory) to a sandboxed HTML view.
    #[serde(default)]
    pub view_html: Option<String>,
    /// Optional 64-char lowercase hex SHA-256 of `view_html` (also pin-able in `config.toml`).
    #[serde(default)]
    pub view_html_sha256: Option<String>,
}

#[derive(Debug, Clone)]
pub struct LoadedManifest {
    pub manifest: PluginManifest,
    pub manifest_dir: PathBuf,
    pub entrypoint_path: PathBuf,
    pub view_html_path: Option<PathBuf>,
    pub normalized_subpaths: Vec<String>,
}

pub fn load_and_validate_manifest(manifest_path: &Path) -> Result<LoadedManifest, ManifestError> {
    let canon_manifest = std::fs::canonicalize(manifest_path).map_err(|e| ManifestError::Io {
        path: manifest_path.display().to_string(),
        reason: e.to_string(),
    })?;
    let manifest_dir = canon_manifest
        .parent()
        .ok_or_else(|| ManifestError::InvalidField {
            field: "manifest_path".into(),
            reason: "manifest must reside inside a directory".into(),
        })?
        .to_path_buf();

    let raw = std::fs::read_to_string(&canon_manifest).map_err(|e| ManifestError::Io {
        path: canon_manifest.display().to_string(),
        reason: e.to_string(),
    })?;
    let manifest: PluginManifest =
        toml::from_str(&raw).map_err(|e| ManifestError::Parse(e.to_string()))?;

    validate_plugin_id(&manifest.id)?;
    if manifest.display_name.trim().is_empty() || manifest.display_name.len() > 128 {
        return Err(ManifestError::InvalidField {
            field: "display_name".into(),
            reason: "must be non-empty and <= 128 chars".into(),
        });
    }
    if manifest.version.trim().is_empty() || manifest.version.len() > 64 {
        return Err(ManifestError::InvalidField {
            field: "version".into(),
            reason: "must be non-empty and <= 64 chars".into(),
        });
    }
    if manifest.timeout_secs == 0 || manifest.timeout_secs > MAX_PLUGIN_TIMEOUT_SECS {
        return Err(ManifestError::InvalidField {
            field: "timeout_secs".into(),
            reason: format!("must be in 1..={MAX_PLUGIN_TIMEOUT_SECS}"),
        });
    }
    if manifest.max_output_bytes < MIN_PLUGIN_MAX_OUTPUT_BYTES
        || manifest.max_output_bytes > MAX_PLUGIN_READONLY_PAYLOAD_BYTES
    {
        return Err(ManifestError::InvalidField {
            field: "max_output_bytes".into(),
            reason: format!(
                "must be in {MIN_PLUGIN_MAX_OUTPUT_BYTES}..={MAX_PLUGIN_READONLY_PAYLOAD_BYTES}"
            ),
        });
    }
    for arg in &manifest.args {
        if arg.contains('\0') {
            return Err(ManifestError::InvalidField {
                field: "args".into(),
                reason: "must not contain NUL bytes".into(),
            });
        }
    }

    let entry_rel = validate_safe_relative_path("entrypoint", &manifest.entrypoint)?;
    let entrypoint_path = resolve_contained_file(&manifest_dir, &entry_rel)?;

    let view_html_path = match manifest.view_html.as_deref() {
        Some(raw_view) => {
            let view_rel = validate_safe_relative_path("view_html", raw_view)?;
            Some(resolve_contained_file(&manifest_dir, &view_rel)?)
        }
        None => None,
    };

    if let Some(ref h) = manifest.view_html_sha256 {
        validate_sha256_hex("view_html_sha256", h)?;
    }

    let mut normalized_subpaths = Vec::with_capacity(manifest.readonly_subpaths.len());
    for sub in &manifest.readonly_subpaths {
        let norm = validate_safe_relative_path("readonly_subpaths", sub)?;
        if is_denylisted_secret_path(Path::new(&norm)) {
            return Err(ManifestError::ForbiddenSecretSubpath(sub.clone()));
        }
        normalized_subpaths.push(norm);
    }

    Ok(LoadedManifest {
        manifest,
        manifest_dir,
        entrypoint_path,
        view_html_path,
        normalized_subpaths,
    })
}

pub fn resolve_contained_file(root: &Path, rel: &str) -> Result<PathBuf, ManifestError> {
    let candidate = root.join(rel);
    let canon = std::fs::canonicalize(&candidate).map_err(|e| ManifestError::Io {
        path: candidate.display().to_string(),
        reason: e.to_string(),
    })?;
    if !canon.starts_with(root) {
        return Err(ManifestError::PathEscapesManifestDir(rel.to_owned()));
    }
    let meta = std::fs::metadata(&canon).map_err(|e| ManifestError::Io {
        path: canon.display().to_string(),
        reason: e.to_string(),
    })?;
    if !meta.is_file() {
        return Err(ManifestError::InvalidField {
            field: rel.to_owned(),
            reason: "must resolve to a regular file".into(),
        });
    }
    Ok(canon)
}

pub fn compute_file_sha256_hex(path: &Path) -> Result<String, ManifestError> {
    let mut file = File::open(path).map_err(|e| ManifestError::Io {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf).map_err(|e| ManifestError::Io {
            path: path.display().to_string(),
            reason: e.to_string(),
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

/// Constant-time SHA-256 verification against a 64-char lowercase hex pin.
pub fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<(), ManifestError> {
    let actual = compute_file_sha256_hex(path)?;
    let exp_bytes = expected_hex.as_bytes();
    let act_bytes = actual.as_bytes();
    let mut diff: u8 = if exp_bytes.len() == act_bytes.len() {
        0
    } else {
        1
    };
    for (&a, &b) in exp_bytes.iter().zip(act_bytes.iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err(ManifestError::Sha256Mismatch {
            path: path.display().to_string(),
            expected: expected_hex.to_owned(),
            actual,
        });
    }
    Ok(())
}

pub fn validate_safe_relative_path(field: &str, raw: &str) -> Result<String, ManifestError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed != raw
        || raw.contains('\0')
        || raw.contains('\\')
        || raw.starts_with('/')
    {
        return Err(ManifestError::InvalidField {
            field: field.into(),
            reason: format!("'{raw}' must be a clean relative path using '/' separators"),
        });
    }
    let mut parts = Vec::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| ManifestError::InvalidField {
                    field: field.into(),
                    reason: format!("non-UTF8 path segment in '{raw}'"),
                })?;
                if s.is_empty() {
                    return Err(ManifestError::InvalidField {
                        field: field.into(),
                        reason: format!("empty path segment in '{raw}'"),
                    });
                }
                parts.push(s);
            }
            _ => {
                return Err(ManifestError::InvalidField {
                    field: field.into(),
                    reason: format!("path traversal or root segment forbidden in '{raw}'"),
                });
            }
        }
    }
    if parts.is_empty() {
        return Err(ManifestError::InvalidField {
            field: field.into(),
            reason: "path must not be empty".into(),
        });
    }
    Ok(parts.join("/"))
}

/// Hardcoded credential & secret denylist shared across Gate-1 and Gate-3 (`docs/05 §3.2, §5`).
pub fn is_denylisted_secret_path(rel: &Path) -> bool {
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

pub fn has_sensitive_system_component(full_path: &Path) -> bool {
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

fn validate_plugin_id(id: &str) -> Result<(), ManifestError> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ManifestError::InvalidField {
            field: "id".into(),
            reason: format!("invalid plugin identifier '{id}'"),
        });
    }
    Ok(())
}

fn validate_sha256_hex(field: &str, value: &str) -> Result<(), ManifestError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(ManifestError::InvalidField {
            field: field.into(),
            reason: "must be a 64-character lowercase hex SHA-256 digest".into(),
        });
    }
    Ok(())
}

fn default_timeout_secs() -> u64 {
    DEFAULT_PLUGIN_TIMEOUT_SECS
}

fn default_max_output_bytes() -> usize {
    DEFAULT_PLUGIN_MAX_OUTPUT_BYTES
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_secret_subpaths_and_traversal() {
        for bad in [
            ".env",
            ".env.local",
            "sub/oauth_state.json",
            "keys/tls.pem",
            ".ssh/id_rsa",
            "config.toml",
            "devices.json",
            "my_credentials.txt",
        ] {
            assert!(
                is_denylisted_secret_path(Path::new(bad)),
                "expected '{bad}' to be denied"
            );
        }
        assert!(validate_safe_relative_path("readonly_subpaths", "../etc/passwd").is_err());
        assert!(validate_safe_relative_path("readonly_subpaths", "/etc/passwd").is_err());
        assert!(!is_denylisted_secret_path(Path::new("docs/summary.md")));
    }

    #[test]
    fn validates_manifest_and_constant_time_sha256() {
        let dir = tempfile::TempDir::new().unwrap();
        let bin = dir.path().join("bin/run.sh");
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        std::fs::write(&bin, b"#!/bin/sh\necho ok\n").unwrap();
        let expected_hash = compute_file_sha256_hex(&bin).unwrap();

        let manifest_path = dir.path().join("plugin.toml");
        std::fs::write(
            &manifest_path,
            r#"
id = "demo-plug"
display_name = "Demo Readonly Plugin"
version = "0.1.0"
entrypoint = "bin/run.sh"
readonly_subpaths = ["docs", "README.md"]
timeout_secs = 5
max_output_bytes = 65536
"#,
        )
        .unwrap();

        let loaded = load_and_validate_manifest(&manifest_path).unwrap();
        assert_eq!(loaded.manifest.id, "demo-plug");
        verify_file_sha256(&loaded.entrypoint_path, &expected_hash).unwrap();

        let mut wrong = expected_hash.clone();
        wrong.replace_range(0..1, if wrong.starts_with('a') { "b" } else { "a" });
        assert!(matches!(
            verify_file_sha256(&loaded.entrypoint_path, &wrong),
            Err(ManifestError::Sha256Mismatch { .. })
        ));
    }
}
