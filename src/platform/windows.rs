//! Windows PTY backend backed by ConPTY (via `portable-pty`).

use anyhow::Result;
use portable_pty::{native_pty_system, PtySize};

use super::{PtyBackend, PtyHandle};

/// Windows ConPTY-backed PTY backend.
pub struct WindowsPtyBackend;

impl PtyBackend for WindowsPtyBackend {
    fn open_pty(&self, size: PtySize) -> Result<PtyHandle> {
        let pair = native_pty_system().openpty(size)?;
        Ok(PtyHandle {
            master: pair.master,
            slave: pair.slave,
        })
    }
}
