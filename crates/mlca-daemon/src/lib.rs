#![deny(warnings)]

//! MLCA Daemon core assembly:
//! - Host unprivileged gate (Exit Code 77) & core-dump/dumpable hardening
//! - WebSocket binary + JSON-RPC 2.0 session controller with per-frame expiry/revocation enforcement
//! - Local-only Admin IPC (`mlca pair`, `mlca devices list/update/revoke`)
//! - Tailnet-only HTTPS + TLS hot-reload server

pub mod admin_ipc;
pub mod config_init;
pub mod doctor;
pub mod security;
pub mod server;
pub mod ws_session;

include!(concat!(env!("OUT_DIR"), "/embedded_web_assets.rs"));
