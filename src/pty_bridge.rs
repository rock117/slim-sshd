//! PTY <-> SSH byte bridge.
//!
//! Spawns a child process on a PTY and shuttles bytes between the PTY and the
//! SSH channel. `portable-pty` exposes synchronous `std::io` handles, so the
//! blocking reads/writes run on dedicated blocking threads and cross over to
//! async tasks via channels for the async `Handle` writes.

use std::sync::Arc;

use anyhow::{anyhow, Result};
use portable_pty::{ChildKiller, MasterPty, PtySize};
use russh::server::Handle;
use russh::ChannelId;
use tokio::sync::mpsc;
use tracing::{debug, warn};

use crate::platform::PtyHandle;

/// Handle to a running PTY session, used for cleanup and resize.
pub struct PtySessionHandle {
    killer: Box<dyn ChildKiller + Send + Sync>,
    writer_tx: mpsc::Sender<Vec<u8>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    master: Option<Box<dyn MasterPty + Send>>,
}

impl PtySessionHandle {
    /// Send data (from the SSH client) to the PTY's stdin.
    #[allow(dead_code)]
    pub async fn write(&self, data: Vec<u8>) -> Result<()> {
        self.writer_tx
            .send(data)
            .await
            .map_err(|_| anyhow!("pty writer closed"))
    }

    /// Clone the writer sender so callers (e.g. the `data` handler) can push
    /// bytes into the PTY without borrowing the handle.
    pub fn writer_sender(&self) -> mpsc::Sender<Vec<u8>> {
        self.writer_tx.clone()
    }

    /// Resize the PTY.
    pub fn resize(&self, cols: u16, rows: u16) -> Result<()> {
        if let Some(master) = &self.master {
            master.resize(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })?;
        }
        Ok(())
    }

    /// Tear down the session: kill the child, abort bridge tasks.
    pub fn shutdown(&mut self) {
        let _ = self.killer.kill();
        for t in self.tasks.drain(..) {
            t.abort();
        }
        // Drop master last to close the PTY.
        drop(self.master.take());
    }
}

impl Drop for PtySessionHandle {
    fn drop(&mut self) {
        let _ = self.killer.kill();
    }
}

/// Spawn `command` on `pty` and bridge bytes to/from SSH channel `channel_id`
/// using `handle` for outbound SSH writes.
pub fn spawn_and_bridge(
    pty: PtyHandle,
    command: portable_pty::CommandBuilder,
    channel_id: ChannelId,
    handle: Handle,
) -> Result<PtySessionHandle> {
    let child = pty.slave.spawn_command(command)?;
    let killer = child.clone_killer();

    let reader = pty
        .master
        .try_clone_reader()
        .map_err(|e| anyhow!("failed to clone pty reader: {e}"))?;
    let writer = pty
        .master
        .take_writer()
        .map_err(|e| anyhow!("failed to take pty writer: {e}"))?;

    // SSH -> PTY direction: async `data` callback pushes into this channel; a
    // blocking thread drains it and writes to the PTY.
    let (writer_tx, writer_rx) = mpsc::channel::<Vec<u8>>(64);

    // PTY -> SSH direction: a blocking thread reads the PTY and pushes chunks
    // through an unbounded channel; an async task drains it and calls
    // `handle.data().await`.
    let (reader_tx, reader_rx) = mpsc::unbounded_channel::<Vec<u8>>();

    // Clone the handle for each task that needs to write back to the SSH
    // channel; the original `handle` is consumed by the waiter task.
    let reader_handle = handle.clone();
    let waiter_handle = handle.clone();

    let mut tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();

    // 1. Blocking PTY reader thread.
    tasks.push(tokio::task::spawn_blocking(move || {
        use std::io::Read as _;
        let mut reader = reader;
        let mut buf = vec![0u8; 8 * 1024];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if reader_tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
                Err(e) => {
                    debug!("pty reader error: {e}");
                    break;
                }
            }
        }
        debug!("pty reader thread done for channel {:?}", channel_id);
    }));

    // 2. Async task: forward PTY output to the SSH channel.
    tasks.push(tokio::task::spawn(async move {
        let mut rx = reader_rx;
        while let Some(chunk) = rx.recv().await {
            if reader_handle.data(channel_id, chunk).await.is_err() {
                debug!("pty->ssh: channel data send failed, stopping");
                break;
            }
        }
        debug!("pty->ssh forwarder done for channel {:?}", channel_id);
    }));

    // 3. Blocking PTY writer thread.
    tasks.push(tokio::task::spawn_blocking(move || {
        use std::io::Write as _;
        let mut writer = writer;
        let mut rx = writer_rx;
        while let Some(data) = rx.blocking_recv() {
            if data.is_empty() {
                continue;
            }
            if let Err(e) = writer.write_all(&data) {
                debug!("pty writer error: {e}");
                break;
            }
            let _ = writer.flush();
        }
        debug!("pty writer thread done for channel {:?}", channel_id);
    }));

    // 4. Async task: wait for child exit, then signal exit-status/eof/close.
    {
        let killer = killer.clone_killer();
        tasks.push(tokio::task::spawn(async move {
            let status = tokio::task::spawn_blocking(move || {
                let mut child = child;
                child.wait()
            })
            .await;
            let code = match status {
                Ok(Ok(s)) => s.exit_code(),
                Ok(Err(e)) => {
                    warn!("pty child wait error: {e}");
                    1
                }
                Err(e) => {
                    warn!("pty child wait join error: {e}");
                    1
                }
            };
            debug!(
                "pty child exited with code {code} on channel {:?}",
                channel_id
            );
            let _ = waiter_handle.exit_status_request(channel_id, code).await;
            let _ = waiter_handle.eof(channel_id).await;
            let _ = waiter_handle.close(channel_id).await;
            drop(killer);
        }));
    }

    Ok(PtySessionHandle {
        killer,
        writer_tx,
        tasks,
        master: Some(pty.master),
    })
}

/// Shared, mutex-protected handle for storing a session in a map.
#[allow(dead_code)]
pub type SharedPtySession = Arc<tokio::sync::Mutex<PtySessionHandle>>;
