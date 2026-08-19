# slim-sshd

A lightweight, standalone SSH server for Windows. One binary, one command —
spin up a complete SSH service that runs **independently of the system sshd**:
separate port, separate host keys, separate authorized keys, separate auth
data. Nothing touches `/etc/ssh` or the Windows OpenSSH service config.

> **Status (Phase 1 / Windows MVP):** password + public-key authentication,
> interactive shell (`cmd.exe` / `powershell.exe` via ConPTY), single-command
> execution. SFTP, port forwarding and Linux support are planned for later
> phases (see [Roadmap](#roadmap)).

## Quick start

```powershell
# Build (requires Rust 1.85+ / edition 2024)
cargo build --release

# Run — picks a user name and password, listens on 2222
.\target\release\slim-sshd.exe --user alice --password hunter2

# From another terminal / machine:
ssh -p 2222 alice@localhost
# enter password -> you get a cmd.exe prompt
```

On first launch slim-sshd auto-generates an Ed25519 host key under
`./.slim-sshd/host_ed25519` and reuses it on subsequent launches.

## Why "standalone"?

| Concern            | System OpenSSH service         | slim-sshd                         |
|--------------------|--------------------------------|-----------------------------------|
| Port               | 22                             | 2222 (configurable)               |
| Host keys          | `C:\ProgramData\ssh\`          | `./.slim-sshd/host_ed25519`       |
| Authorized keys    | `administrators_authorized_keys` / `~/.ssh` | `./.slim-sshd/authorized_keys` |
| User database      | Windows accounts / PAM         | CLI / env (`--user`, `--password`)|
| Privileges         | Runs as a service (SYSTEM)     | Plain user process                |

Both can run side by side without interfering.

## CLI reference

```
slim-sshd [OPTIONS]

Options:
  -p, --port <PORT>              TCP port to listen on [default: 2222]
  -b, --bind <ADDR>              Bind address [default: 0.0.0.0]
      --data-dir <DIR>           Data dir for host/authorized keys [default: ./.slim-sshd]
  -H, --host-key <PATH>          Host key file (default: <data-dir>/host_ed25519)
      --user <USER>              Allowed login user (repeatable; default: current user)
      --password <PASS>          Password (or set SLIM_SSHD_PASSWORD)
      --password-file <PATH>     Read password from the first line of this file
      --authorized-keys <PATH>   Authorized public keys file (default: <data-dir>/authorized_keys)
      --no-password              Disable password authentication
      --no-pubkey                Disable public key authentication
      --shell <CMD>              Shell to spawn: cmd | powershell [default: cmd]
  -v, --verbose                  Increase log verbosity (repeatable: -v, -vv, -vvv)
  -h, --help                     Show help
  -V, --version                  Show version
```

Every option can also be supplied via an environment variable prefixed
`SLIM_SSHD_` (e.g. `SLIM_SSHD_PORT`, `SLIM_SSHD_PASSWORD`, `SLIM_SSHD_SHELL`).

## Authentication

### Password

```powershell
slim-sshd --user alice --password hunter2
# or
$env:SLIM_SSHD_PASSWORD = "hunter2"
slim-sshd --user alice
```

If no password is provided and `--no-password` is not set, password auth is
silently disabled with a warning.

### Public key

```powershell
# Generate a keypair (on the client)
ssh-keygen -t ed25519 -f mykey

# Put the public key into the authorized keys file
Get-Content mykey.pub | Out-File -Encoding ascii .\.slim-sshd\authorized_keys

# Start the server (omit --password to use pubkey-only)
slim-sshd --user alice --no-password

# Connect
ssh -p 2222 -i mykey alice@localhost
```

The `authorized_keys` file uses the standard OpenSSH format, one key per line.
Blank lines and lines starting with `#` are ignored.

## Shells

| `--shell` value | Interactive shell | Single command (`ssh user@host <cmd>`) |
|-----------------|-------------------|----------------------------------------|
| `cmd` (default) | `cmd.exe`         | `cmd.exe /C "<cmd>"`                   |
| `powershell`    | `powershell.exe -NoLogo -NoExit` | `powershell.exe -NoLogo -NoProfile -Command "<cmd>"` |

## Requirements

- Windows 10 1809+ (ConPTY). Older builds may fall back to a degraded PTY.
- Rust 1.85+ to build (edition 2024).

## Architecture

slim-sshd is built around pluggable traits so platforms, shells and auth
backends can be swapped without touching the session orchestration layer:

```
main.rs            CLI / logging / assembly / startup
config.rs          ServerConfig (clap) + path resolution
auth/              AuthProvider trait + StaticAuthStore
platform/          PtyBackend trait + WindowsPtyBackend (ConPTY)
shell/             ShellProvider trait + WindowsCmd / WindowsPwsh
session.rs         russh Handler — dispatches SSH requests to the traits
host_keys.rs       Ed25519 host key load / generate
pty_bridge.rs      PTY <-> SSH byte bridge (blocking IO on dedicated threads)
```

`session.rs` contains no platform-specific code; adding Linux support means
implementing `platform::UnixPtyBackend` and `shell::UnixShell` (Roadmap Phase 4).

## Roadmap

- **Phase 1 (this release):** Windows, password + pubkey auth, interactive
  shell, single-command exec.
- **Phase 2:** SFTP subsystem (`russh-sftp`).
- **Phase 3:** Local (`-L`) and remote (`-R`) TCP port forwarding.
- **Phase 4:** Linux support (`UnixPtyBackend`, `UnixShell`, `chmod 600`).
- Later: TOML config file, per-user shells, rate limiting / fail2ban, audit log.

## Security notes

- The host key file should be access-restricted. On Windows, restrict the
  `.slim-sshd` directory ACL; slim-sshd prints a reminder on first generation.
- For production, prefer public-key authentication and disable password auth
  (`--no-password`) to avoid brute-force exposure. Rate limiting / account
  lockout is not implemented yet.
- SFTP and port forwarding are **not** available in this release; clients
  requesting them will receive a failure.
- The server spawns shells as the **current process user** — it does not
  impersonate or switch users.

## License

MIT.
