//! Platform abstraction for PTY allocation.
//!
//! `PtyBackend` is the pluggable trait used by the session layer to create
//! pseudo-terminals. The MVP ships `WindowsPtyBackend` (ConPTY via
//! `portable-pty`). A future `UnixPtyBackend` can be added without touching
//! the session layer.

use anyhow::Result;
use portable_pty::PtySize;

#[cfg(windows)]
pub mod windows;

#[cfg(windows)]
pub use windows::WindowsPtyBackend;

/// Owned PTY handle: master (read/write) + slave (spawn).
pub struct PtyHandle {
    pub master: Box<dyn portable_pty::MasterPty + Send>,
    pub slave: Box<dyn portable_pty::SlavePty + Send>,
}

/// Pluggable PTY backend.
pub trait PtyBackend: Send + Sync {
    /// Open a new PTY with the given initial size.
    fn open_pty(&self, size: PtySize) -> Result<PtyHandle>;
}

/// Construct the platform-default PTY backend.
pub fn default_backend() -> Box<dyn PtyBackend> {
    #[cfg(windows)]
    {
        Box::new(WindowsPtyBackend)
    }
    #[cfg(not(windows))]
    {
        compile_error!("no PtyBackend implementation for this platform yet; see plan Phase 4");
    }
}
