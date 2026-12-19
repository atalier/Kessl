//! The host's side of file transfer with one guest: what the guest sends goes to
//! `Downloads\kessl`; when it asks for files, a picker opens on this computer's screen (which
//! the guest sees and controls). Runs in the host, or in a process of the signed-in user for
//! the service's host ([`crate::FileAccess::Delegate`]).

use anyhow::Result;
use kessl_net::files::{FileCmd, FileEvent, FileEvents, PacketSink, PacketSource};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::mpsc;

/// Runs file transfer with `guest` (its name, for the picker and the log) until either side
/// ends it.
pub async fn serve(send: impl PacketSink, recv: impl PacketSource, guest: String) -> Result<()> {
    let (cmds_tx, cmds) = mpsc::unbounded_channel();
    let picking = Arc::new(AtomicBool::new(false));
    let events: FileEvents = Arc::new(move |e| match e {
        FileEvent::Received { path, size } => tracing::info!("{guest} sent {} ({size} bytes)", path.display()),
        FileEvent::Sent { name } => tracing::info!("sent {name} to {guest}"),
        FileEvent::Failed { name, reason } => tracing::warn!("file {name} with {guest}: {reason}"),
        FileEvent::Sending { .. } => {}
        FileEvent::PickRequested => {
            if picking.swap(true, Ordering::Relaxed) {
                return; // one picker at a time
            }
            let cmds = cmds_tx.clone();
            let picking = picking.clone();
            let title = format!("Send files to {guest} — Kessl");
            std::thread::spawn(move || {
                match kessl_media::shell::pick_files(&title, None) {
                    Ok(paths) if !paths.is_empty() => {
                        let _ = cmds.send(FileCmd::Send(paths));
                    }
                    Ok(_) => {}
                    Err(e) => tracing::warn!("file picker: {e:#}"),
                }
                picking.store(false, Ordering::Relaxed);
            });
        }
    });
    kessl_net::files::run(send, recv, kessl_net::files::default_inbox(), cmds, events).await
}
