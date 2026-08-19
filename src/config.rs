//! CLI configuration and path resolution.

use std::path::{Path, PathBuf};

use clap::Parser;

/// Lightweight standalone SSH server.
///
/// Runs a complete SSH service independent of the system sshd: separate port,
/// separate host keys, separate authorized keys, separate auth data.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "slim-sshd",
    version,
    about = "Lightweight standalone SSH server — one command, independent of the system sshd."
)]
pub struct ServerConfig {
    /// TCP port to listen on.
    #[arg(short, long, default_value_t = 2222, env = "SLIM_SSHD_PORT")]
    pub port: u16,

    /// Bind address.
    #[arg(short, long, default_value = "0.0.0.0", env = "SLIM_SSHD_BIND")]
    pub bind: String,

    /// Data directory holding host keys and authorized keys.
    #[arg(long, default_value = "./.slim-sshd", env = "SLIM_SSHD_DATA_DIR")]
    pub data_dir: PathBuf,

    /// Host key file path. Defaults to `<data-dir>/host_ed25519`.
    #[arg(short = 'H', long, env = "SLIM_SSHD_HOST_KEY")]
    pub host_key: Option<PathBuf>,

    /// Allowed login user name. Repeatable. Defaults to the current system user.
    #[arg(long, value_delimiter = ',', env = "SLIM_SSHD_USER")]
    pub user: Vec<String>,

    /// Password for password authentication. Also readable via env.
    #[arg(long, env = "SLIM_SSHD_PASSWORD")]
    pub password: Option<String>,

    /// Read password from the first line of this file.
    #[arg(long, env = "SLIM_SSHD_PASSWORD_FILE")]
    pub password_file: Option<PathBuf>,

    /// Authorized public keys file. Defaults to `<data-dir>/authorized_keys`.
    #[arg(long, env = "SLIM_SSHD_AUTHORIZED_KEYS")]
    pub authorized_keys: Option<PathBuf>,

    /// Disable password authentication.
    #[arg(long, env = "SLIM_SSHD_NO_PASSWORD", default_value_t = false)]
    pub no_password: bool,

    /// Disable public key authentication.
    #[arg(long, env = "SLIM_SSHD_NO_PUBKEY", default_value_t = false)]
    pub no_pubkey: bool,

    /// Override default shell: `cmd` or `powershell` (Windows MVP).
    #[arg(long, default_value = "cmd", env = "SLIM_SSHD_SHELL")]
    pub shell: String,

    /// Increase log verbosity. Repeatable (`-v`, `-vv`).
    #[arg(short, long, action = clap::ArgAction::Count)]
    pub verbose: u8,
}

/// Resolved configuration with all paths normalized.
#[derive(Debug, Clone)]
pub struct ResolvedConfig {
    pub bind: String,
    pub port: u16,
    pub host_key_path: PathBuf,
    pub authorized_keys_path: PathBuf,
    pub allowed_users: Vec<String>,
    pub password: Option<String>,
    pub password_enabled: bool,
    pub pubkey_enabled: bool,
    pub shell: String,
}

impl ServerConfig {
    /// Resolve default paths and env-derived values into a finalized config.
    pub fn resolve(self) -> anyhow::Result<ResolvedConfig> {
        let host_key_path = match self.host_key {
            Some(p) => p,
            None => self.data_dir.join("host_ed25519"),
        };
        let authorized_keys_path = match self.authorized_keys {
            Some(p) => p,
            None => self.data_dir.join("authorized_keys"),
        };

        let allowed_users = if self.user.is_empty() {
            vec![whoami::username()]
        } else {
            self.user
        };

        let password = match (self.password.clone(), self.password_file) {
            (Some(p), _) => Some(p),
            (None, Some(path)) => Some(read_first_line(&path)?),
            (None, None) => None,
        };

        let password_enabled = !self.no_password && password.is_some();
        let pubkey_enabled = !self.no_pubkey;

        if !password_enabled && !pubkey_enabled {
            anyhow::bail!("all authentication methods disabled; enable at least one of password or pubkey");
        }
        if !password_enabled && self.password.is_none() && !self.no_password {
            tracing::warn!(
                "password authentication disabled: no password provided via --password, \
                 --password-file or SLIM_SSHD_PASSWORD"
            );
        }

        Ok(ResolvedConfig {
            bind: self.bind,
            port: self.port,
            host_key_path,
            authorized_keys_path,
            allowed_users,
            password,
            password_enabled,
            pubkey_enabled,
            shell: self.shell,
        })
    }
}

fn read_first_line(path: &Path) -> anyhow::Result<String> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("failed to read password file {}: {e}", path.display()))?;
    let line = content
        .lines()
        .next()
        .ok_or_else(|| anyhow::anyhow!("password file {} is empty", path.display()))?;
    Ok(line.to_string())
}
