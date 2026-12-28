//! Strict Trusted TLS Client Configuration for MLCA Native Clients (`docs/02 §2.2, §3.4`).
//!
//! - Uses Mozilla WebPKI roots + OS native trust store roots by default (matching `tailscale cert`
//!   Let's Encrypt certificates and enterprise private CAs installed in the OS root store).
//! - NEVER provides an insecure / skip-verification mode; self-signed, expired, untrusted, or
//!   SAN-mismatched certificates are unconditionally rejected.

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use tracing::warn;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Error)]
pub enum NativeTlsError {
    #[error("failed to load trusted TLS root certificates: {0}")]
    RootStore(String),
    #[error("invalid server FQDN '{0}' for TLS SNI verification")]
    InvalidServerName(String),
    #[error("TCP connection to '{target}' failed: {reason}")]
    TcpConnect { target: String, reason: String },
    #[error("TLS handshake/verification failed for '{fqdn}': {reason}")]
    TlsHandshake { fqdn: String, reason: String },
}

/// Trusted TLS client configuration shared across HTTPS REST and WSS WebSocket transports.
#[derive(Clone)]
pub struct NativeTlsConfig {
    root_store: Arc<RootCertStore>,
}

impl std::fmt::Debug for NativeTlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeTlsConfig")
            .field("roots_count", &self.root_store.len())
            .finish()
    }
}

impl NativeTlsConfig {
    /// Loads default system + WebPKI trusted roots (`docs/02 §2.2`).
    pub fn default_trusted() -> Result<Self, NativeTlsError> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        let native = rustls_native_certs::load_native_certs();
        for err in &native.errors {
            warn!(error = %err, "non-fatal error loading OS native root certificate");
        }
        let _ = roots.add_parsable_certificates(native.certs);
        if roots.is_empty() {
            return Err(NativeTlsError::RootStore(
                "no trusted root certificates found in WebPKI or OS trust store".into(),
            ));
        }
        Ok(Self {
            root_store: Arc::new(roots),
        })
    }

    /// Creates a strict verifier pinned to an explicit trusted `RootCertStore`
    /// (for private enterprise CAs or integration test PKI; still performs full WebPKI chain + SAN checks).
    pub fn with_custom_roots(root_store: Arc<RootCertStore>) -> Self {
        Self { root_store }
    }

    pub fn build_connector(&self) -> Result<TlsConnector, NativeTlsError> {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| NativeTlsError::RootStore(e.to_string()))?
            .with_root_certificates(Arc::clone(&self.root_store))
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(TlsConnector::from(Arc::new(cfg)))
    }

    /// Connects TCP to `connect_override` (or `{fqdn}:{port}`) and performs strict TLS SNI +
    /// certificate trust-chain verification against `fqdn`.
    pub async fn connect_tls(
        &self,
        fqdn: &str,
        port: u16,
        connect_override: Option<SocketAddr>,
    ) -> Result<TlsStream<TcpStream>, NativeTlsError> {
        let target = match connect_override {
            Some(addr) => addr.to_string(),
            None => format!("{fqdn}:{port}"),
        };
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&target))
            .await
            .map_err(|_| NativeTlsError::TcpConnect {
                target: target.clone(),
                reason: "connection timed out".into(),
            })?
            .map_err(|e| NativeTlsError::TcpConnect {
                target: target.clone(),
                reason: e.to_string(),
            })?;

        let sni = ServerName::try_from(fqdn.to_owned())
            .map_err(|_| NativeTlsError::InvalidServerName(fqdn.to_owned()))?;
        let connector = self.build_connector()?;
        let tls = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(sni, tcp))
            .await
            .map_err(|_| NativeTlsError::TlsHandshake {
                fqdn: fqdn.to_owned(),
                reason: "TLS handshake timed out".into(),
            })?
            .map_err(|e| NativeTlsError::TlsHandshake {
                fqdn: fqdn.to_owned(),
                reason: e.to_string(),
            })?;
        Ok(tls)
    }
}
