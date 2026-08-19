//! SSH session handler — the orchestration layer.
//!
//! Implements `russh::server::Handler` by dispatching SSH requests to the
//! pluggable `AuthProvider`, `PtyBackend` and `ShellProvider` traits. This
//! module contains no platform-specific code.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use portable_pty::{CommandBuilder, PtySize};
use russh::server::{Auth, ChannelOpenHandle, Handler, Msg, Server, Session};
use russh::{Channel, ChannelId, ChannelMsg, Pty};
use tracing::{debug, info, warn};

use crate::auth::AuthProvider;
use crate::platform::PtyBackend;
use crate::pty_bridge::{spawn_and_bridge, PtySessionHandle};
use crate::shell::{ShellEnv, ShellProvider};

/// Per-channel state for a session channel.
#[allow(dead_code)]
enum ChannelState {
    Session {
        /// Pending PTY allocated by `pty_request`, consumed by `shell_request`/`exec_request`.
        pty: Option<crate::platform::PtyHandle>,
        /// Accumulated env vars from `env_request`.
        env: Vec<(String, String)>,
        /// Term string from `pty_request` (if any).
        term: Option<String>,
        /// Active bridge once a shell/exec has been spawned.
        bridge: Option<PtySessionHandle>,
    },
    /// Other channel kinds (direct-tcpip, etc.) are rejected in the MVP.
    Unsupported,
}

/// Connection-scoped handler. One instance per client connection.
pub struct SessionHandler {
    auth: Arc<dyn AuthProvider>,
    shell: Arc<dyn ShellProvider>,
    pty: Arc<dyn PtyBackend>,
    home: PathBuf,
    auth_user: Option<String>,
    channels: HashMap<ChannelId, ChannelState>,
}

impl SessionHandler {
    pub fn new(
        auth: Arc<dyn AuthProvider>,
        shell: Arc<dyn ShellProvider>,
        pty: Arc<dyn PtyBackend>,
        home: PathBuf,
    ) -> Self {
        Self {
            auth,
            shell,
            pty,
            home,
            auth_user: None,
            channels: HashMap::new(),
        }
    }

    fn build_env(&self, term: Option<&str>, extra: &[(String, String)]) -> ShellEnv {
        ShellEnv {
            user: self.auth_user.clone().unwrap_or_default(),
            home: self.home.clone(),
            term: term.map(|s| s.to_string()),
            extra: extra.to_vec(),
        }
    }

    /// Synchronously prepare and spawn a shell/exec command on a PTY for the
    /// given channel. Returns `Ok(())` on success or an error describing why
    /// the spawn failed. The bridge is stored in the channel state.
    fn spawn_on_pty(
        &mut self,
        channel_id: ChannelId,
        command: CommandBuilder,
        session: &mut Session,
    ) -> Result<(), anyhow::Error> {
        // Take the PTY allocated by an earlier pty_request, if any; otherwise
        // open a fresh one so we still capture stdout/stderr uniformly (this
        // handles `ssh user@host <cmd>` without an explicit pty-req).
        let pty_handle = match self.channels.get_mut(&channel_id) {
            Some(ChannelState::Session { pty, .. }) => pty.take(),
            _ => None,
        };
        let pty_handle = match pty_handle {
            Some(h) => h,
            None => self.pty.open_pty(PtySize::default())?,
        };

        let handle = session.handle();
        let bridge = spawn_and_bridge(pty_handle, command, channel_id, handle)?;
        if let Some(ChannelState::Session { bridge: b, .. }) = self.channels.get_mut(&channel_id) {
            *b = Some(bridge);
        }
        Ok(())
    }
}

impl Handler for SessionHandler {
    type Error = anyhow::Error;

    fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> impl std::future::Future<Output = Result<Auth, Self::Error>> + Send {
        let res = self.auth.check_password(user, password);
        async move {
            match res {
                crate::auth::AuthResult::Accept => {
                    info!("password auth accepted for user `{user}`");
                    self.auth_user = Some(user.to_string());
                    Ok(Auth::Accept)
                }
                crate::auth::AuthResult::Reject => {
                    info!("password auth rejected for user `{user}`");
                    Ok(Auth::reject())
                }
            }
        }
    }

    fn auth_publickey(
        &mut self,
        user: &str,
        public_key: &ssh_key::PublicKey,
    ) -> impl std::future::Future<Output = Result<Auth, Self::Error>> + Send {
        let res = self.auth.check_pubkey(user, public_key);
        async move {
            match res {
                crate::auth::AuthResult::Accept => {
                    info!(
                        "pubkey auth accepted for user `{user}` (fingerprint: {})",
                        public_key.fingerprint(ssh_key::HashAlg::Sha256)
                    );
                    self.auth_user = Some(user.to_string());
                    Ok(Auth::Accept)
                }
                crate::auth::AuthResult::Reject => {
                    info!("pubkey auth rejected for user `{user}`");
                    Ok(Auth::reject())
                }
            }
        }
    }

    #[allow(clippy::manual_async_fn)]
    fn auth_succeeded(
        &mut self,
        _session: &mut Session,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send {
        async { Ok(()) }
    }

    fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send {
        let id = channel.id();
        self.channels.insert(
            id,
            ChannelState::Session {
                pty: None,
                env: Vec::new(),
                term: None,
                bridge: None,
            },
        );
        debug!("channel_open_session: id={:?}", id);
        async move {
            reply.accept().await;
            Ok(())
        }
    }

    fn channel_open_direct_tcpip(
        &mut self,
        _channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send {
        warn!(
            "direct-tcpip forwarding not supported in MVP (target {host_to_connect}:{port_to_connect}); rejecting"
        );
        async move {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            Ok(())
        }
    }

    fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send {
        let result = (|| -> Result<(), anyhow::Error> {
            let size = PtySize {
                rows: row_height as u16,
                cols: col_width as u16,
                pixel_width: pix_width as u16,
                pixel_height: pix_height as u16,
            };
            let pty_handle = self.pty.open_pty(size)?;
            if let Some(ChannelState::Session { pty, term: t, .. }) = self.channels.get_mut(&channel)
            {
                *pty = Some(pty_handle);
                *t = Some(term.to_string());
            }
            Ok(())
        })();
        async move {
            match result {
                Ok(()) => {
                    let _ = session.channel_success(channel);
                }
                Err(e) => {
                    warn!("pty_request failed: {e:#}");
                    let _ = session.channel_failure(channel);
                }
            }
            Ok(())
        }
    }

    fn env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut Session,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send {
        if let Some(ChannelState::Session { env, .. }) = self.channels.get_mut(&channel) {
            env.push((variable_name.to_string(), variable_value.to_string()));
        }
        async move {
            let _ = session.channel_success(channel);
            Ok(())
        }
    }

    fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send {
        let (term, env) = match self.channels.get(&channel) {
            Some(ChannelState::Session { term, env, .. }) => (term.clone(), env.clone()),
            _ => (None, Vec::new()),
        };
        let shell_env = self.build_env(term.as_deref(), &env);
        let command = self.shell.shell_command(&shell_env);
        let spawn_result = self.spawn_on_pty(channel, command, session);
        async move {
            match spawn_result {
                Ok(()) => {
                    let _ = session.channel_success(channel);
                }
                Err(e) => {
                    warn!("shell_request spawn failed: {e:#}");
                    let _ = session.channel_failure(channel);
                }
            }
            Ok(())
        }
    }

    fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send {
        let spawn_result: Result<(), anyhow::Error> = (|| {
            let command_str = std::str::from_utf8(data)
                .map_err(|_| anyhow::anyhow!("exec command is not valid UTF-8"))?
                .to_string();
            let (term, env) = match self.channels.get(&channel) {
                Some(ChannelState::Session { term, env, .. }) => (term.clone(), env.clone()),
                _ => (None, Vec::new()),
            };
            let shell_env = self.build_env(term.as_deref(), &env);
            let command = self.shell.exec_command(&command_str, &shell_env);
            self.spawn_on_pty(channel, command, session)
        })();
        async move {
            match spawn_result {
                Ok(()) => {
                    let _ = session.channel_success(channel);
                }
                Err(e) => {
                    warn!("exec_request spawn failed: {e:#}");
                    let _ = session.channel_failure(channel);
                }
            }
            Ok(())
        }
    }

    fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send {
        warn!(
            "subsystem `{name}` requested on channel {:?}; SFTP not supported in MVP",
            channel
        );
        async move {
            let _ = session.channel_failure(channel);
            Ok(())
        }
    }

    fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send {
        // Clone the bridge's writer sender synchronously, then forward the
        // bytes inside the async block without borrowing `self` across await.
        let sender_opt: Option<tokio::sync::mpsc::Sender<Vec<u8>>> =
            match self.channels.get(&channel) {
                Some(ChannelState::Session { bridge: Some(b), .. }) => Some(b.writer_sender()),
                _ => None,
            };
        let chunk = data.to_vec();
        async move {
            if let Some(tx) = sender_opt {
                let _ = tx.send(chunk).await;
            }
            Ok(())
        }
    }

    fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        session: &mut Session,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send {
        let result = (|| -> Result<(), anyhow::Error> {
            if let Some(ChannelState::Session { bridge, .. }) = self.channels.get(&channel) {
                if let Some(bridge) = bridge.as_ref() {
                    bridge.resize(col_width as u16, row_height as u16)?;
                }
            }
            Ok(())
        })();
        async move {
            match result {
                Ok(()) => {
                    let _ = session.channel_success(channel);
                }
                Err(e) => {
                    warn!("window_change_request failed: {e:#}");
                    let _ = session.channel_failure(channel);
                }
            }
            Ok(())
        }
    }

    fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send {
        debug!("channel_eof: {:?}", channel);
        async { Ok(()) }
    }

    fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send {
        debug!("channel_close: {:?}", channel);
        if let Some(ChannelState::Session { bridge, .. }) = self.channels.get_mut(&channel) {
            if let Some(b) = bridge.as_mut() {
                b.shutdown();
            }
            *bridge = None;
        }
        self.channels.remove(&channel);
        async { Ok(()) }
    }

    fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        _session: &mut Session,
    ) -> impl std::future::Future<Output = Result<bool, Self::Error>> + Send {
        warn!("tcpip_forward ({address}:{}) not supported in MVP; denying", *port);
        async move { Ok(false) }
    }

    fn cancel_tcpip_forward(
        &mut self,
        address: &str,
        port: u32,
        _session: &mut Session,
    ) -> impl std::future::Future<Output = Result<bool, Self::Error>> + Send {
        let _ = (address, port);
        async move { Ok(true) }
    }
}

/// Server factory: produces a new `SessionHandler` per connection.
pub struct ServerFactory {
    pub auth: Arc<dyn AuthProvider>,
    pub shell: Arc<dyn ShellProvider>,
    pub pty: Arc<dyn PtyBackend>,
    pub home: PathBuf,
}

impl Server for ServerFactory {
    type Handler = SessionHandler;

    fn new_client(&mut self, _peer_addr: Option<std::net::SocketAddr>) -> Self::Handler {
        SessionHandler::new(
            self.auth.clone(),
            self.shell.clone(),
            self.pty.clone(),
            self.home.clone(),
        )
    }
}

// Keep `ChannelMsg` referenced so the import isn't flagged; it documents the
// protocol message types the bridge consumes.
#[allow(dead_code)]
fn _channel_msg_ref(_: ChannelMsg) {}
