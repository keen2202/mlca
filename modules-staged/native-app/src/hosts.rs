//! Multi-Node Host Profile Registry (`~/.config/mlca-native/hosts.toml`).
//!
//! Strictly stores ONLY non-secret connection & public key metadata:
//! - ZERO private keys (stored strictly inside `NativeKeystore`).
//! - ZERO bearer session tokens (process-memory-only `Zeroizing<String>`).
//! - ZERO terminal output or scrollback.

use mlca_protocol::NativeKeyAlgorithm;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use thiserror::Error;

use crate::keystore::write_atomic_restricted;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostProfile {
    pub alias: String,
    pub fqdn: String,
    pub port: u16,
    pub device_id: String,
    pub label: String,
    pub key_alias: String,
    pub algorithm: NativeKeyAlgorithm,
    pub keystore_backend: String,
    pub paired_at_unix_ms: u64,
    /// Optional TCP dial override used exclusively in automated test harnesses while
    /// preserving strict TLS SNI/SAN verification against `fqdn`. Never serialized to disk.
    #[serde(skip)]
    pub connect_override: Option<SocketAddr>,
}

impl HostProfile {
    pub fn authority(&self) -> String {
        format!("{}:{}", self.fqdn, self.port)
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct HostsFile {
    version: u32,
    #[serde(default)]
    hosts: Vec<HostProfile>,
}

#[derive(Debug, Error)]
pub enum HostStoreError {
    #[error("invalid host alias '{0}': must be 1..=64 chars of [a-zA-Z0-9._-]")]
    InvalidAlias(String),
    #[error("host '{0}' not found in paired hosts registry")]
    NotFound(String),
    #[error("failed to read/write hosts store: {0}")]
    Io(String),
    #[error("failed to parse hosts.toml: {0}")]
    Parse(String),
}

pub fn validate_host_alias(alias: &str) -> Result<(), HostStoreError> {
    if alias.is_empty()
        || alias.len() > 64
        || !alias
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(HostStoreError::InvalidAlias(alias.to_owned()));
    }
    Ok(())
}

/// Resolves default config directory for `mlca-native` (`~/.config/mlca-native`).
pub fn default_native_config_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
        return PathBuf::from(home).join(".config").join("mlca-native");
    }
    PathBuf::from(".mlca-native")
}

/// Persists multi-node host profiles atomically in `<dir>/hosts.toml` (mode `0o600`).
#[derive(Debug, Clone)]
pub struct HostStore {
    path: PathBuf,
}

impl HostStore {
    pub fn new(config_dir: &Path) -> Self {
        Self {
            path: config_dir.join("hosts.toml"),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn list(&self) -> Result<Vec<HostProfile>, HostStoreError> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let raw = std::fs::read_to_string(&self.path)
            .map_err(|e| HostStoreError::Io(e.to_string()))?;
        let parsed: HostsFile =
            toml::from_str(&raw).map_err(|e| HostStoreError::Parse(e.to_string()))?;
        Ok(parsed.hosts)
    }

    pub fn get(&self, alias: &str) -> Result<HostProfile, HostStoreError> {
        self.list()?
            .into_iter()
            .find(|h| h.alias == alias)
            .ok_or_else(|| HostStoreError::NotFound(alias.to_owned()))
    }

    pub fn upsert(&self, profile: HostProfile) -> Result<(), HostStoreError> {
        validate_host_alias(&profile.alias)?;
        let mut hosts = self.list()?;
        if let Some(existing) = hosts.iter_mut().find(|h| h.alias == profile.alias) {
            *existing = profile;
        } else {
            hosts.push(profile);
        }
        hosts.sort_by(|a, b| a.alias.cmp(&b.alias));
        self.save(&hosts)
    }

    pub fn remove(&self, alias: &str) -> Result<Option<HostProfile>, HostStoreError> {
        let mut hosts = self.list()?;
        let pos = hosts.iter().position(|h| h.alias == alias);
        let removed = pos.map(|idx| hosts.remove(idx));
        if removed.is_some() {
            self.save(&hosts)?;
        }
        Ok(removed)
    }

    fn save(&self, hosts: &[HostProfile]) -> Result<(), HostStoreError> {
        let file = HostsFile {
            version: 1,
            hosts: hosts.to_vec(),
        };
        let rendered =
            toml::to_string_pretty(&file).map_err(|e| HostStoreError::Parse(e.to_string()))?;
        write_atomic_restricted(&self.path, rendered.as_bytes())
            .map_err(|e| HostStoreError::Io(e.to_string()))
    }
}

/// Parses `"host.tailnet.ts.net:8443"` or `"host.tailnet.ts.net"` (default port 8443).
pub fn parse_host_authority(input: &str) -> Result<(String, u16), String> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.contains("://") || trimmed.contains('/') {
        return Err(
            "expected bare host[:port] without scheme or path (e.g. box.tailnet.ts.net:8443)"
                .into(),
        );
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        let port: u16 = port_str
            .parse()
            .map_err(|_| format!("invalid port '{port_str}'"))?;
        if host.is_empty() || port == 0 {
            return Err("invalid host or port".into());
        }
        Ok((host.to_owned(), port))
    } else {
        Ok((trimmed.to_owned(), mlca_protocol::config::DEFAULT_LISTEN_PORT))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn host_store_roundtrip_never_persists_connect_override() {
        let dir = tempdir().unwrap();
        let store = HostStore::new(dir.path());
        let p = HostProfile {
            alias: "win-box".into(),
            fqdn: "win-box.tailnet.ts.net".into(),
            port: 8443,
            device_id: "dev-1".into(),
            label: "Linux-Laptop".into(),
            key_alias: "mlca-key-win-box".into(),
            algorithm: NativeKeyAlgorithm::Es256,
            keystore_backend: "encrypted-file-vault".into(),
            paired_at_unix_ms: 12345,
            connect_override: Some("127.0.0.1:9999".parse().unwrap()),
        };
        store.upsert(p).unwrap();

        let loaded = store.get("win-box").unwrap();
        assert_eq!(loaded.fqdn, "win-box.tailnet.ts.net");
        assert_eq!(loaded.port, 8443);
        assert!(loaded.connect_override.is_none());

        assert!(store.remove("win-box").unwrap().is_some());
        assert!(store.list().unwrap().is_empty());
    }
}
