//! slim-sshd entry point: parse CLI, wire up the pluggable layers, run server.

mod auth;
mod config;
mod host_keys;
mod platform;
mod pty_bridge;
mod session;
mod shell;

use std::sync::Arc;

use clap::Parser;
use russh::server::{Config, Server};
use tracing_subscriber::EnvFilter;

use crate::auth::{AuthProvider, StaticAuthStore};
use crate::config::ServerConfig;
use crate::platform::PtyBackend;
use crate::shell::ShellProvider;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cfg = ServerConfig::parse();
    let verbose = cfg.verbose;
    let resolved = cfg.resolve()?;

    init_tracing(verbose);

    // Ensure the data directory exists so host key / authorized keys can be
    // written there.
    if let Some(parent) = resolved.host_key_path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent)?;
        }
    }

    // Host key.
    let host_key = host_keys::load_or_generate(&resolved.host_key_path)?;

    // Auth store.
    let auth: Arc<dyn AuthProvider> = Arc::new(StaticAuthStore::new(
        resolved.allowed_users.clone(),
        resolved.password.clone(),
        &resolved.authorized_keys_path,
        resolved.password_enabled,
        resolved.pubkey_enabled,
    )?);

    // PTY backend.
    let pty: Arc<dyn PtyBackend> = Arc::from(platform::default_backend());

    // Shell provider.
    let shell: Arc<dyn ShellProvider> = Arc::from(shell::from_name(&resolved.shell)?);

    // Home directory for spawned shells.
    let home = dirs_or_userprofile();

    // russh server config.
    let server_cfg = Config {
        keys: vec![host_key],
        methods: build_method_set(auth.password_enabled(), auth.pubkey_enabled()),
        auth_rejection_time: std::time::Duration::from_millis(500),
        ..Config::default()
    };
    let server_cfg = Arc::new(server_cfg);

    let factory = session::ServerFactory {
        auth: auth.clone(),
        shell: shell.clone(),
        pty: pty.clone(),
        home: home.clone(),
    };

    let addr: std::net::SocketAddr = format!("{}:{}", resolved.bind, resolved.port)
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid bind address {}:{}: {e}", resolved.bind, resolved.port))?;

    let methods_str = format!(
        "pubkey={}, password={}",
        if auth.pubkey_enabled() { "on" } else { "off" },
        if auth.password_enabled() { "on" } else { "off" }
    );
    tracing::info!(
        "slim-sshd listening on {} (host key ed25519, auth: {}, shell: {})",
        addr,
        methods_str,
        resolved.shell
    );
    println!(
        "slim-sshd listening on {addr} — auth: {methods_str}, shell: {}",
        resolved.shell
    );

    // Run until Ctrl-C.
    let mut server = factory;
    let server_fut = server.run_on_address(server_cfg, addr);
    tokio::pin!(server_fut);

    tokio::select! {
        res = &mut server_fut => {
            if let Err(e) = res {
                return Err(anyhow::anyhow!("server error: {e}"));
            }
        }
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("Ctrl-C received, shutting down");
        }
    }

    Ok(())
}

fn init_tracing(verbose: u8) {
    let level = match verbose {
        0 => "warn,slim_sshd=info",
        1 => "info",
        2 => "debug",
        _ => "trace",
    };
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level));
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

fn build_method_set(password: bool, pubkey: bool) -> russh::MethodSet {
    use russh::MethodKind;
    let mut set = russh::MethodSet::empty();
    if pubkey {
        set.push(MethodKind::PublicKey);
    }
    if password {
        set.push(MethodKind::Password);
    }
    set
}

/// Resolve a home directory for the spawned shell's environment.
fn dirs_or_userprofile() -> std::path::PathBuf {
    if let Some(h) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        return std::path::PathBuf::from(h);
    }
    std::path::PathBuf::new()
}

// Re-export so `russh::MethodSet` / `MethodKind` resolve without extra crate deps.
use russh::{MethodKind, MethodSet};

// Silence unused import on some targets.
#[allow(dead_code)]
fn _unused() {
    let _ = (MethodKind::Password, MethodSet::empty());
}
