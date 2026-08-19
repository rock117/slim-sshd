//! Shell selection abstraction.
//!
//! `ShellProvider` is the pluggable trait used by the session layer to build
//! the command to spawn for an interactive shell or a single command. The MVP
//! ships `WindowsCmd` and `WindowsPwsh`. A future `UnixShell` can be added
//! without touching the session layer.

use std::path::PathBuf;
use portable_pty::CommandBuilder;

#[cfg(windows)]
pub mod windows;

#[cfg(windows)]
pub use windows::{WindowsCmd, WindowsPwsh};

/// Environment passed to a spawned shell/command.
#[derive(Debug, Clone)]
pub struct ShellEnv {
    pub user: String,
    pub home: PathBuf,
    pub term: Option<String>,
    pub extra: Vec<(String, String)>,
}

/// Pluggable shell provider.
pub trait ShellProvider: Send + Sync {
    /// Build the command for an interactive shell session.
    fn shell_command(&self, env: &ShellEnv) -> CommandBuilder;

    /// Build the command to execute a single command string.
    fn exec_command(&self, command: &str, env: &ShellEnv) -> CommandBuilder;
}

/// Construct the platform-default shell provider from a name.
pub fn from_name(name: &str) -> anyhow::Result<Box<dyn ShellProvider>> {
    #[cfg(windows)]
    {
        match name {
            "cmd" | "" => Ok(Box::new(WindowsCmd)),
            "powershell" | "pwsh" => Ok(Box::new(WindowsPwsh)),
            other => Err(anyhow::anyhow!(
                "unknown shell `{other}`; supported values on Windows: cmd, powershell"
            )),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = name;
        compile_error!("no ShellProvider implementation for this platform yet; see plan Phase 4");
    }
}
