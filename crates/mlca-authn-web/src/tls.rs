use rustls::client::danger::ServerCertVerifier;
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::ring::sign::any_supported_type;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::RootCertStore;
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tracing::{info, warn};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};

#[derive(Debug, Clone)]
pub struct ValidatedCertInfo {
    pub matched_fqdn: String,
    pub not_after_unix: i64,
}

#[derive(Debug, Error)]
pub enum TlsError {
    #[error("failed to read TLS file '{path}': {reason}")]
    Io { path: PathBuf, reason: String },
    #[error("no certificates found in PEM file '{0}'")]
    NoCertificates(PathBuf),
    #[error("no private key found in PEM file '{0}'")]
    NoPrivateKey(PathBuf),
    #[error("failed to parse private key: {0}")]
    InvalidPrivateKey(String),
    #[error("failed to parse X.509 certificate in chain: {0}")]
    InvalidX509(String),
    #[error("self-signed leaf certificate rejected; configure a CA-signed or tailscale cert")]
    SelfSignedRejected,
    #[error("TLS certificate is not valid at current time (not_before={not_before}, not_after={not_after})")]
    CertificateExpiredOrNotYetValid { not_before: i64, not_after: i64 },
    #[error("TLS certificate SAN does not match configured tailnet_fqdn '{expected_fqdn}'")]
    SanMismatch { expected_fqdn: String },
    #[error("failed to build trusted TLS root certificate store: {0}")]
    TrustStoreError(String),
    #[error("TLS certificate chain failed full trust-chain verification: {0}")]
    UntrustedOrInvalidChain(String),
    #[error("TLS private key does not match leaf certificate public key")]
    KeyCertMismatch,
}

/// Builds the default trusted TLS root store combining Mozilla WebPKI public roots
/// (e.g. Let's Encrypt ISRG Root X1/X2 used by `tailscale cert`) and host OS native
/// trust store roots (supporting private CAs installed into the OS trust store, `docs/02 §2.2`).
pub fn load_default_root_store() -> Result<RootCertStore, TlsError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let native = rustls_native_certs::load_native_certs();
    if !native.errors.is_empty() {
        for err in &native.errors {
            warn!(error = %err, "non-fatal error loading some native OS root certificates");
        }
    }
    let _ = roots.add_parsable_certificates(native.certs);

    if roots.is_empty() {
        return Err(TlsError::TrustStoreError(
            "no trusted root certificates loaded from WebPKI or OS trust store".into(),
        ));
    }
    Ok(roots)
}

/// Validates PEM cert chain & key against `tailnet_fqdn` and the default system + WebPKI trust store,
/// building a `CertifiedKey`. Rejects missing, expired, self-signed, incomplete-chain, untrusted-CA,
/// mismatched-key, or SAN-mismatched certificates (`docs/02 §2.2`).
pub fn load_and_validate_certified_key(
    cert_path: &Path,
    key_path: &Path,
    expected_fqdn: &str,
) -> Result<(Arc<CertifiedKey>, ValidatedCertInfo), TlsError> {
    let root_store = Arc::new(load_default_root_store()?);
    load_and_validate_certified_key_with_roots(cert_path, key_path, expected_fqdn, root_store)
}

/// Validates PEM cert chain & key against `tailnet_fqdn` and an explicit `RootCertStore`.
/// Performs full WebPKI path verification (`leaf -> intermediates -> root_store`) without AIA fetching,
/// matching strict mobile browser (iOS Safari / Android Chrome) trust-chain verification.
pub fn load_and_validate_certified_key_with_roots(
    cert_path: &Path,
    key_path: &Path,
    expected_fqdn: &str,
    root_store: Arc<RootCertStore>,
) -> Result<(Arc<CertifiedKey>, ValidatedCertInfo), TlsError> {
    let cert_file = File::open(cert_path).map_err(|e| TlsError::Io {
        path: cert_path.to_path_buf(),
        reason: e.to_string(),
    })?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TlsError::Io {
            path: cert_path.to_path_buf(),
            reason: e.to_string(),
        })?;
    if certs.is_empty() {
        return Err(TlsError::NoCertificates(cert_path.to_path_buf()));
    }

    let key_file = File::open(key_path).map_err(|e| TlsError::Io {
        path: key_path.to_path_buf(),
        reason: e.to_string(),
    })?;
    let mut key_reader = BufReader::new(key_file);
    let key_der = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| TlsError::Io {
            path: key_path.to_path_buf(),
            reason: e.to_string(),
        })?
        .ok_or_else(|| TlsError::NoPrivateKey(key_path.to_path_buf()))?;

    let (_, leaf) = X509Certificate::from_der(certs[0].as_ref())
        .map_err(|e| TlsError::InvalidX509(e.to_string()))?;

    // Validate every bundled intermediate certificate parses cleanly as X.509 DER.
    for (idx, cert_der) in certs.iter().enumerate().skip(1) {
        X509Certificate::from_der(cert_der.as_ref()).map_err(|e| {
            TlsError::InvalidX509(format!("chain entry #{idx} is invalid X.509: {e}"))
        })?;
    }

    // Reject self-signed leaf certificates (`docs/02 §2.2`: no self-signed fallback).
    if leaf.issuer() == leaf.subject() {
        return Err(TlsError::SelfSignedRejected);
    }

    // Check validity period at current UTC time.
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let not_before = leaf.validity().not_before.timestamp();
    let not_after = leaf.validity().not_after.timestamp();
    if now_secs < not_before || now_secs > not_after {
        return Err(TlsError::CertificateExpiredOrNotYetValid {
            not_before,
            not_after,
        });
    }

    // Check exact SAN DNSName match against `tailnet_fqdn`.
    let san_matches = leaf
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|ext| {
            ext.value.general_names.iter().any(|gn| match gn {
                GeneralName::DNSName(dns) => dns.eq_ignore_ascii_case(expected_fqdn),
                _ => false,
            })
        })
        .unwrap_or(false);
    if !san_matches {
        return Err(TlsError::SanMismatch {
            expected_fqdn: expected_fqdn.to_owned(),
        });
    }

    // Verify complete X.509 trust chain (leaf + bundled intermediates -> trusted root store)
    // including signatures, intermediate validity, CA BasicConstraints, EKU (serverAuth),
    // and DNSName matching — without AIA fetching, matching mobile browsers!
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = WebPkiServerVerifier::builder_with_provider(root_store, provider)
        .build()
        .map_err(|e| TlsError::TrustStoreError(e.to_string()))?;
    let server_name =
        ServerName::try_from(expected_fqdn.to_owned()).map_err(|_| TlsError::SanMismatch {
            expected_fqdn: expected_fqdn.to_owned(),
        })?;
    verifier
        .verify_server_cert(&certs[0], &certs[1..], &server_name, &[], UnixTime::now())
        .map_err(|e| TlsError::UntrustedOrInvalidChain(e.to_string()))?;

    let signing_key =
        any_supported_type(&key_der).map_err(|e| TlsError::InvalidPrivateKey(e.to_string()))?;
    let certified_key = CertifiedKey::new(certs, signing_key);
    certified_key
        .keys_match()
        .map_err(|_| TlsError::KeyCertMismatch)?;

    Ok((
        Arc::new(certified_key),
        ValidatedCertInfo {
            matched_fqdn: expected_fqdn.to_owned(),
            not_after_unix: not_after,
        },
    ))
}

#[derive(Debug)]
struct CachedCertState {
    key: Arc<CertifiedKey>,
    cert_mtime: Option<SystemTime>,
    key_mtime: Option<SystemTime>,
}

/// Hot-reloading `rustls::server::ResolvesServerCert` implementation (`docs/02 §2.2`).
/// Atomically swaps in renewed certificates after full trust-chain/SAN/expiry/key validation.
#[derive(Debug)]
pub struct HotReloadCertResolver {
    cert_path: PathBuf,
    key_path: PathBuf,
    tailnet_fqdn: String,
    root_store: Arc<RootCertStore>,
    current: RwLock<CachedCertState>,
}

impl HotReloadCertResolver {
    pub fn load(
        cert_path: PathBuf,
        key_path: PathBuf,
        tailnet_fqdn: String,
    ) -> Result<(Arc<Self>, ValidatedCertInfo), TlsError> {
        let root_store = Arc::new(load_default_root_store()?);
        Self::load_with_roots(cert_path, key_path, tailnet_fqdn, root_store)
    }

    pub fn load_with_roots(
        cert_path: PathBuf,
        key_path: PathBuf,
        tailnet_fqdn: String,
        root_store: Arc<RootCertStore>,
    ) -> Result<(Arc<Self>, ValidatedCertInfo), TlsError> {
        let (key, info) = load_and_validate_certified_key_with_roots(
            &cert_path,
            &key_path,
            &tailnet_fqdn,
            Arc::clone(&root_store),
        )?;
        let cert_mtime = file_mtime(&cert_path);
        let key_mtime = file_mtime(&key_path);
        let resolver = Arc::new(Self {
            cert_path,
            key_path,
            tailnet_fqdn,
            root_store,
            current: RwLock::new(CachedCertState {
                key,
                cert_mtime,
                key_mtime,
            }),
        });
        Ok((resolver, info))
    }

    /// Re-reads and validates disk certs (including full trust chain) if mtime changed (or force=true);
    /// keeps active key on failure.
    pub fn reload_if_changed(&self, force: bool) -> Result<bool, TlsError> {
        let new_cert_mtime = file_mtime(&self.cert_path);
        let new_key_mtime = file_mtime(&self.key_path);
        if !force {
            let guard = self.current.read().expect("cert lock poisoned");
            if guard.cert_mtime == new_cert_mtime && guard.key_mtime == new_key_mtime {
                return Ok(false);
            }
        }
        let (new_key, info) = load_and_validate_certified_key_with_roots(
            &self.cert_path,
            &self.key_path,
            &self.tailnet_fqdn,
            Arc::clone(&self.root_store),
        )?;
        let mut guard = self.current.write().expect("cert lock poisoned");
        guard.key = new_key;
        guard.cert_mtime = new_cert_mtime;
        guard.key_mtime = new_key_mtime;
        info!(
            fqdn = %info.matched_fqdn,
            not_after = info.not_after_unix,
            "hot-reloaded TLS server certificate"
        );
        Ok(true)
    }

    /// Spawns a periodic file watcher task for zero-downtime certificate renewal.
    pub fn spawn_reload_watcher(self: &Arc<Self>, interval: Duration) -> tokio::task::JoinHandle<()> {
        let resolver = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                if let Err(err) = resolver.reload_if_changed(false) {
                    warn!(error = %err, "TLS certificate reload rejected; keeping active cert");
                }
            }
        })
    }

    /// Build a `rustls::ServerConfig` enforcing TLS 1.2+ with this hot-reload resolver.
    pub fn build_server_config(self: &Arc<Self>) -> Result<rustls::ServerConfig, TlsError> {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cloned = Arc::clone(self);
        let resolver: Arc<dyn ResolvesServerCert> = cloned;
        let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| TlsError::InvalidPrivateKey(e.to_string()))?
            .with_no_client_auth()
            .with_cert_resolver(resolver);
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(cfg)
    }
}

impl ResolvesServerCert for HotReloadCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.current.read().ok().map(|g| Arc::clone(&g.key))
    }
}

fn file_mtime(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).ok().and_then(|m| m.modified().ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, KeyPair, KeyUsagePurpose,
    };
    use tempfile::tempdir;

    struct TestPkiChain {
        root_store: Arc<RootCertStore>,
        full_chain_pem: String,
        leaf_only_pem: String,
        leaf_key_pem: String,
    }

    fn generate_three_tier_chain(
        san: &str,
        inter_is_ca: bool,
        inter_expired: bool,
        leaf_ekus: Vec<ExtendedKeyUsagePurpose>,
    ) -> TestPkiChain {
        let mut root_params = CertificateParams::default();
        let mut root_dn = DistinguishedName::new();
        root_dn.push(DnType::CommonName, "MLCA Test Root CA");
        root_params.distinguished_name = root_dn;
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let root_key = KeyPair::generate().unwrap();
        let root_cert = root_params.self_signed(&root_key).unwrap();

        let mut inter_params = CertificateParams::default();
        let mut inter_dn = DistinguishedName::new();
        inter_dn.push(DnType::CommonName, "MLCA Test Intermediate CA");
        inter_params.distinguished_name = inter_dn;
        inter_params.is_ca = if inter_is_ca {
            IsCa::Ca(BasicConstraints::Constrained(0))
        } else {
            IsCa::NoCa
        };
        inter_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        if inter_expired {
            inter_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
            inter_params.not_after = rcgen::date_time_ymd(2020, 1, 2);
        }
        let inter_key = KeyPair::generate().unwrap();
        let inter_cert = inter_params
            .signed_by(&inter_key, &root_cert, &root_key)
            .unwrap();

        let mut leaf_params = CertificateParams::new(vec![san.to_owned()]).unwrap();
        let mut leaf_dn = DistinguishedName::new();
        leaf_dn.push(DnType::CommonName, san);
        leaf_params.distinguished_name = leaf_dn;
        leaf_params.extended_key_usages = leaf_ekus;
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &inter_cert, &inter_key)
            .unwrap();

        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(root_cert.der().to_vec()))
            .unwrap();

        TestPkiChain {
            root_store: Arc::new(roots),
            full_chain_pem: format!("{}\n{}", leaf_cert.pem(), inter_cert.pem()),
            leaf_only_pem: leaf_cert.pem(),
            leaf_key_pem: leaf_key.serialize_pem(),
        }
    }

    #[test]
    fn accepts_valid_full_chain_and_hot_reloads() {
        let dir = tempdir().unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");

        let pki1 = generate_three_tier_chain(
            "box.tailnet.ts.net",
            true,
            false,
            vec![ExtendedKeyUsagePurpose::ServerAuth],
        );
        std::fs::write(&cert_path, &pki1.full_chain_pem).unwrap();
        std::fs::write(&key_path, &pki1.leaf_key_pem).unwrap();

        let (resolver, info) = HotReloadCertResolver::load_with_roots(
            cert_path.clone(),
            key_path.clone(),
            "box.tailnet.ts.net".into(),
            Arc::clone(&pki1.root_store),
        )
        .unwrap();
        assert_eq!(info.matched_fqdn, "box.tailnet.ts.net");

        // Hot-reload with an incomplete chain (missing intermediate) MUST be rejected while keeping active cert!
        std::fs::write(&cert_path, &pki1.leaf_only_pem).unwrap();
        assert!(matches!(
            resolver.reload_if_changed(true),
            Err(TlsError::UntrustedOrInvalidChain(_))
        ));

        // Restoring complete valid chain reloads cleanly.
        std::fs::write(&cert_path, &pki1.full_chain_pem).unwrap();
        assert!(resolver.reload_if_changed(true).unwrap());
    }

    #[test]
    fn rejects_self_signed_san_mismatch_missing_intermediate_untrusted_ca_and_bad_chain() {
        let dir = tempdir().unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");

        // 1. Self-signed leaf MUST be rejected.
        let self_signed =
            rcgen::generate_simple_self_signed(vec!["box.tailnet.ts.net".into()]).unwrap();
        std::fs::write(&cert_path, self_signed.cert.pem()).unwrap();
        std::fs::write(&key_path, self_signed.key_pair.serialize_pem()).unwrap();
        assert!(matches!(
            HotReloadCertResolver::load(
                cert_path.clone(),
                key_path.clone(),
                "box.tailnet.ts.net".into()
            ),
            Err(TlsError::SelfSignedRejected)
        ));

        // 2. Wrong SAN MUST be rejected.
        let pki_wrong_san = generate_three_tier_chain(
            "other.tailnet.ts.net",
            true,
            false,
            vec![ExtendedKeyUsagePurpose::ServerAuth],
        );
        std::fs::write(&cert_path, &pki_wrong_san.full_chain_pem).unwrap();
        std::fs::write(&key_path, &pki_wrong_san.leaf_key_pem).unwrap();
        assert!(matches!(
            HotReloadCertResolver::load_with_roots(
                cert_path.clone(),
                key_path.clone(),
                "box.tailnet.ts.net".into(),
                Arc::clone(&pki_wrong_san.root_store),
            ),
            Err(TlsError::SanMismatch { .. })
        ));

        // 3. Missing intermediate (leaf-only PEM) MUST be rejected (mobile browsers fail without AIA).
        let pki_valid = generate_three_tier_chain(
            "box.tailnet.ts.net",
            true,
            false,
            vec![ExtendedKeyUsagePurpose::ServerAuth],
        );
        std::fs::write(&cert_path, &pki_valid.leaf_only_pem).unwrap();
        std::fs::write(&key_path, &pki_valid.leaf_key_pem).unwrap();
        assert!(matches!(
            HotReloadCertResolver::load_with_roots(
                cert_path.clone(),
                key_path.clone(),
                "box.tailnet.ts.net".into(),
                Arc::clone(&pki_valid.root_store),
            ),
            Err(TlsError::UntrustedOrInvalidChain(_))
        ));

        // 4. Untrusted CA (not in default system + WebPKI root store) MUST be rejected!
        std::fs::write(&cert_path, &pki_valid.full_chain_pem).unwrap();
        std::fs::write(&key_path, &pki_valid.leaf_key_pem).unwrap();
        assert!(matches!(
            HotReloadCertResolver::load(
                cert_path.clone(),
                key_path.clone(),
                "box.tailnet.ts.net".into(),
            ),
            Err(TlsError::UntrustedOrInvalidChain(_))
        ));

        // 5. Expired intermediate MUST be rejected even if leaf is valid!
        let pki_exp_inter = generate_three_tier_chain(
            "box.tailnet.ts.net",
            true,
            true,
            vec![ExtendedKeyUsagePurpose::ServerAuth],
        );
        std::fs::write(&cert_path, &pki_exp_inter.full_chain_pem).unwrap();
        std::fs::write(&key_path, &pki_exp_inter.leaf_key_pem).unwrap();
        assert!(matches!(
            HotReloadCertResolver::load_with_roots(
                cert_path.clone(),
                key_path.clone(),
                "box.tailnet.ts.net".into(),
                Arc::clone(&pki_exp_inter.root_store),
            ),
            Err(TlsError::UntrustedOrInvalidChain(_))
        ));

        // 6. Non-CA intermediate MUST be rejected!
        let pki_non_ca = generate_three_tier_chain(
            "box.tailnet.ts.net",
            false,
            false,
            vec![ExtendedKeyUsagePurpose::ServerAuth],
        );
        std::fs::write(&cert_path, &pki_non_ca.full_chain_pem).unwrap();
        std::fs::write(&key_path, &pki_non_ca.leaf_key_pem).unwrap();
        assert!(matches!(
            HotReloadCertResolver::load_with_roots(
                cert_path.clone(),
                key_path.clone(),
                "box.tailnet.ts.net".into(),
                Arc::clone(&pki_non_ca.root_store),
            ),
            Err(TlsError::UntrustedOrInvalidChain(_))
        ));

        // 7. Leaf with ClientAuth-only EKU (missing ServerAuth) MUST be rejected!
        let pki_bad_eku = generate_three_tier_chain(
            "box.tailnet.ts.net",
            true,
            false,
            vec![ExtendedKeyUsagePurpose::ClientAuth],
        );
        std::fs::write(&cert_path, &pki_bad_eku.full_chain_pem).unwrap();
        std::fs::write(&key_path, &pki_bad_eku.leaf_key_pem).unwrap();
        assert!(matches!(
            HotReloadCertResolver::load_with_roots(
                cert_path,
                key_path,
                "box.tailnet.ts.net".into(),
                Arc::clone(&pki_bad_eku.root_store),
            ),
            Err(TlsError::UntrustedOrInvalidChain(_))
        ));
    }
}
