//! Windows shell providers: `cmd.exe` and `powershell.exe`.

use portable_pty::CommandBuilder;

use super::{ShellEnv, ShellProvider};

/// `cmd.exe` shell provider.
pub struct WindowsCmd;

impl WindowsCmd {
    fn apply_env(cmd: &mut CommandBuilder, env: &ShellEnv) {
        if let Some(term) = &env.term {
            cmd.env("TERM", term);
        }
        cmd.env("USERNAME", &env.user);
        cmd.env("USER", &env.user);
        if !env.home.as_os_str().is_empty() {
            cmd.env("USERPROFILE", &env.home);
            cmd.env("HOME", &env.home);
        }
        for (k, v) in &env.extra {
            cmd.env(k, v);
        }
    }
}

impl ShellProvider for WindowsCmd {
    fn shell_command(&self, env: &ShellEnv) -> CommandBuilder {
        let mut cmd = CommandBuilder::new("cmd.exe");
        Self::apply_env(&mut cmd, env);
        cmd
    }

    fn exec_command(&self, command: &str, env: &ShellEnv) -> CommandBuilder {
        let mut cmd = CommandBuilder::new("cmd.exe");
        cmd.arg("/C");
        cmd.arg(command);
        Self::apply_env(&mut cmd, env);
        cmd
    }
}

/// `powershell.exe` shell provider.
pub struct WindowsPwsh;

impl WindowsPwsh {
    fn apply_env(cmd: &mut CommandBuilder, env: &ShellEnv) {
        if let Some(term) = &env.term {
            cmd.env("TERM", term);
        }
        cmd.env("USERNAME", &env.user);
        cmd.env("USER", &env.user);
        if !env.home.as_os_str().is_empty() {
            cmd.env("USERPROFILE", &env.home);
            cmd.env("HOME", &env.home);
        }
        for (k, v) in &env.extra {
            cmd.env(k, v);
        }
    }
}

impl ShellProvider for WindowsPwsh {
    fn shell_command(&self, env: &ShellEnv) -> CommandBuilder {
        let mut cmd = CommandBuilder::new("powershell.exe");
        cmd.arg("-NoLogo");
        cmd.arg("-NoExit");
        Self::apply_env(&mut cmd, env);
        cmd
    }

    fn exec_command(&self, command: &str, env: &ShellEnv) -> CommandBuilder {
        let mut cmd = CommandBuilder::new("powershell.exe");
        cmd.arg("-NoLogo");
        cmd.arg("-NoProfile");
        cmd.arg("-Command");
        cmd.arg(command);
        Self::apply_env(&mut cmd, env);
        cmd
    }
}
