//! Multi-Node Orchestrator (`docs/01 §1.1`: 跨平台原生客户端多节点视图).
//!
//! Concurrently authenticates across all paired Tailnet hosts using each host's isolated
//! keystore keypair, collects workspace catalogs, Exit Node hygiene warnings, and active
//! managed sessions, and cleanly logs out ephemeral inspection tokens.

use mlca_protocol::{CatalogListResult, SessionSummary};
use serde::Serialize;
use std::sync::Arc;
use tokio::task::JoinSet;

use crate::auth_client::NativeAuthClient;
use crate::hosts::{HostProfile, HostStore};
use crate::keystore::NativeKeystore;
use crate::session_client::{AutoRenewPolicy, NativeSessionClient};
use crate::tls::NativeTlsConfig;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostNodeSnapshot {
    pub alias: String,
    pub fqdn: String,
    pub port: u16,
    pub device_id: String,
    pub keystore_backend: String,
    pub online: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catalog: Option<CatalogListResult>,
    pub sessions: Vec<SessionSummary>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiNodeOverview {
    pub hosts: Vec<HostNodeSnapshot>,
    pub total_hosts: usize,
    pub online_hosts: usize,
    pub total_sessions: usize,
}

/// Coordinates parallel discovery & session access across multiple paired MLCA Tailnet hosts.
pub struct MultiNodeManager {
    keystore: Arc<dyn NativeKeystore>,
    tls: NativeTlsConfig,
}

impl MultiNodeManager {
    pub fn new(keystore: Arc<dyn NativeKeystore>, tls: NativeTlsConfig) -> Self {
        Self { keystore, tls }
    }

    /// Queries every paired host in `store` concurrently, using per-host TLS configurations if overridden.
    pub async fn fetch_overview_from_store(
        &self,
        store: &HostStore,
    ) -> Result<MultiNodeOverview, crate::hosts::HostStoreError> {
        let hosts = store.list()?;
        Ok(self
            .fetch_overview_with_tls(
                hosts
                    .into_iter()
                    .map(|h| (h, self.tls.clone()))
                    .collect(),
            )
            .await)
    }

    /// Queries an explicit list of `(HostProfile, NativeTlsConfig)` pairs concurrently
    /// (supports distinct enterprise CAs / test roots per Tailnet node).
    pub async fn fetch_overview_with_tls(
        &self,
        targets: Vec<(HostProfile, NativeTlsConfig)>,
    ) -> MultiNodeOverview {
        let mut set = JoinSet::new();
        for (profile, tls_cfg) in targets {
            let ks = Arc::clone(&self.keystore);
            set.spawn(async move { query_single_host(profile, ks, tls_cfg).await });
        }

        let mut snapshots = Vec::new();
        while let Some(res) = set.join_next().await {
            if let Ok(snap) = res {
                snapshots.push(snap);
            }
        }
        snapshots.sort_by(|a, b| a.alias.cmp(&b.alias));

        let total_hosts = snapshots.len();
        let online_hosts = snapshots.iter().filter(|h| h.online).count();
        let total_sessions = snapshots.iter().map(|h| h.sessions.len()).sum();
        MultiNodeOverview {
            hosts: snapshots,
            total_hosts,
            online_hosts,
            total_sessions,
        }
    }
}

async fn query_single_host(
    profile: HostProfile,
    keystore: Arc<dyn NativeKeystore>,
    tls: NativeTlsConfig,
) -> HostNodeSnapshot {
    let auth = NativeAuthClient::from_profile(&profile, tls.clone());
    let (token, _) = match auth.login(&profile, keystore.as_ref()).await {
        Ok(res) => res,
        Err(err) => {
            return HostNodeSnapshot {
                alias: profile.alias,
                fqdn: profile.fqdn,
                port: profile.port,
                device_id: profile.device_id,
                keystore_backend: profile.keystore_backend,
                online: false,
                error: Some(err.to_string()),
                catalog: None,
                sessions: Vec::new(),
            };
        }
    };

    let (client, _events) = match NativeSessionClient::connect(
        profile.clone(),
        token.clone(),
        tls,
        AutoRenewPolicy::ManualOnly,
    )
    .await
    {
        Ok(pair) => pair,
        Err(err) => {
            let _ = auth.logout(&token).await;
            return HostNodeSnapshot {
                alias: profile.alias,
                fqdn: profile.fqdn,
                port: profile.port,
                device_id: profile.device_id,
                keystore_backend: profile.keystore_backend,
                online: false,
                error: Some(err.to_string()),
                catalog: None,
                sessions: Vec::new(),
            };
        }
    };

    let catalog_res = client.catalog_list().await;
    let sessions_res = client.session_list().await;
    client.close();
    let _ = auth.logout(&token).await;

    match (catalog_res, sessions_res) {
        (Ok(catalog), Ok(sess)) => HostNodeSnapshot {
            alias: profile.alias,
            fqdn: profile.fqdn,
            port: profile.port,
            device_id: profile.device_id,
            keystore_backend: profile.keystore_backend,
            online: true,
            error: None,
            catalog: Some(catalog),
            sessions: sess.sessions,
        },
        (Err(e), _) | (_, Err(e)) => HostNodeSnapshot {
            alias: profile.alias,
            fqdn: profile.fqdn,
            port: profile.port,
            device_id: profile.device_id,
            keystore_backend: profile.keystore_backend,
            online: false,
            error: Some(e.to_string()),
            catalog: None,
            sessions: Vec::new(),
        },
    }
}
