//! File transfer, both ways, on a reliable kyproto data endpoint of its own (so a big file
//! never delays control messages). Each packet starts with a kind byte:
//! * [`CTL`]: a [`FileCtl`] message (MessagePack),
//! * [`CHUNK`]: a file id (u32, big endian), then the next bytes of that file.
//!
//! The sender offers a file (name and size), sends its chunks in order, then says it is done;
//! the receiver writes it to its inbox folder as `<name>.part` and renames it once complete
//! (to a free name: an existing file is never replaced). Either side may cancel. Names are
//! reduced to a plain file name: a peer cannot write outside the inbox.
//!
//! The transfer may run in another process than the connection: the kessl service's host
//! runs as LocalSystem, and has file transfer run as the signed-in user ([`relay`] in the host,
//! [`run`] over [`over_stream`] in a process of the user).

use anyhow::{Context, Result, bail};
use kymux_types::{DataPacket, ProtocolRecv, ProtocolSend};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

const CTL: u8 = 0;
const CHUNK: u8 = 1;
/// Bytes of a file per packet.
const CHUNK_SIZE: usize = 32 * 1024;
/// Files a transfer may hold at once (each side).
const MAX_OPEN: usize = 64;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum FileCtl {
    /// A file follows: its chunks, then [`FileCtl::Done`].
    Offer { id: u32, name: String, size: u64 },
    Done { id: u32 },
    /// Either side gives up on a file.
    Cancel { id: u32, reason: String },
    /// The receiver kept the file (under this name).
    Saved { id: u32, name: String },
    /// Guest to host: show a file picker on the host's screen, and send what is chosen.
    Pick,
    /// Files cannot be exchanged now (the service's host, with nobody signed in): what was
    /// offered or asked for is refused. Last, so that older peers read the other messages as
    /// before (they ignore this one).
    Refused { reason: String },
}

/// What the UI hears.
#[derive(Debug, Clone)]
pub enum FileEvent {
    Sending { name: String, size: u64 },
    /// The peer kept a file we sent.
    Sent { name: String },
    Received { path: PathBuf, size: u64 },
    Failed { name: String, reason: String },
    /// The peer asks for files (host side: show a picker).
    PickRequested,
}

/// What the UI asks.
#[derive(Debug)]
pub enum FileCmd {
    Send(Vec<PathBuf>),
    /// Guest: ask the host for files.
    Pick,
}

pub type FileEvents = Arc<dyn Fn(FileEvent) + Send + Sync>;

/// Where file transfer sends its packets: the connection's data endpoint, or a stream to the
/// process doing the transfer ([`over_stream`]).
pub trait PacketSink: Send {
    fn send_packet(&mut self, packet: DataPacket) -> impl Future<Output = Result<()>> + Send;
}

/// Where file transfer reads its packets (`None`: the peer is done).
pub trait PacketSource: Send {
    fn recv_packet(&mut self) -> impl Future<Output = Result<Option<DataPacket>>> + Send;
}

impl PacketSink for ProtocolSend<DataPacket> {
    async fn send_packet(&mut self, packet: DataPacket) -> Result<()> {
        Ok(self.send(packet).await?)
    }
}

impl PacketSource for ProtocolRecv<DataPacket> {
    async fn recv_packet(&mut self) -> Result<Option<DataPacket>> {
        Ok(self.recv().await?)
    }
}

/// The largest packet on a stream: a chunk and its header, or a message.
const MAX_FRAME: usize = CHUNK_SIZE + 64 * 1024;

/// Packets written to a byte stream: a length (u32, big endian), then the packet.
pub struct StreamSink<W>(W);

/// Packets read from a byte stream written by a [`StreamSink`].
pub struct StreamSource<R>(R);

impl<W: AsyncWrite + Unpin + Send> PacketSink for StreamSink<W> {
    async fn send_packet(&mut self, packet: DataPacket) -> Result<()> {
        let mut frame = Vec::with_capacity(4 + packet.payload.len());
        frame.extend_from_slice(&(packet.payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(&packet.payload);
        self.0.write_all(&frame).await?;
        Ok(self.0.flush().await?)
    }
}

impl<R: AsyncRead + Unpin + Send> PacketSource for StreamSource<R> {
    async fn recv_packet(&mut self) -> Result<Option<DataPacket>> {
        let len = match self.0.read_u32().await {
            Ok(len) => len as usize,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        if len > MAX_FRAME {
            bail!("file transfer: a packet of {len} bytes");
        }
        let mut payload = vec![0u8; len];
        self.0.read_exact(&mut payload).await?;
        Ok(Some(DataPacket { payload: payload.into() }))
    }
}

/// File transfer packets over a byte stream (a pipe between two processes).
pub fn over_stream<S: AsyncRead + AsyncWrite + Send>(
    stream: S,
) -> (StreamSink<tokio::io::WriteHalf<S>>, StreamSource<tokio::io::ReadHalf<S>>) {
    let (read, write) = tokio::io::split(stream);
    (StreamSink(write), StreamSource(read))
}

/// A byte stream both ways, boxed ([`relay`]).
pub trait Duplex: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Duplex for T {}

/// The transfer packets that start something on the other side: an offer, or a request for files.
fn starts_something(payload: &[u8]) -> bool {
    match payload.split_first() {
        Some((&CTL, body)) => matches!(rmp_serde::from_slice(body), Ok(FileCtl::Offer { .. } | FileCtl::Pick)),
        _ => false,
    }
}

/// The answer to a packet when files cannot be exchanged: a refused offer, or a request for
/// files that cannot be met.
fn refusal(payload: &[u8], reason: &str) -> Option<DataPacket> {
    let Some((&CTL, body)) = payload.split_first() else { return None };
    match rmp_serde::from_slice(body) {
        Ok(FileCtl::Offer { id, .. }) => Some(ctl(&FileCtl::Cancel { id, reason: reason.to_string() })),
        Ok(FileCtl::Pick) => Some(ctl(&FileCtl::Refused { reason: reason.to_string() })),
        _ => None,
    }
}

/// File transfer done by another process: relays the endpoint's packets to it and back.
/// `open` starts that process and gives the stream to it, when the peer first offers or asks
/// for something (and again after it ended); `None` when it cannot run now, and the peer is
/// told `unavailable` until a later offer finds it can.
pub async fn relay<O, F>(
    mut send: impl PacketSink,
    mut recv: impl PacketSource,
    mut open: O,
    unavailable: &str,
) -> Result<()>
where
    O: FnMut() -> F + Send,
    F: Future<Output = Option<Box<dyn Duplex>>> + Send,
{
    let (to_peer, mut outgoing) = mpsc::channel::<DataPacket>(16);
    let writer = async move {
        while let Some(p) = outgoing.recv().await {
            send.send_packet(p).await?;
        }
        anyhow::Ok(())
    };
    struct Process {
        sink: StreamSink<tokio::io::WriteHalf<Box<dyn Duplex>>>,
        /// Copies what the process sends to the peer.
        reader: tokio::task::JoinHandle<()>,
    }
    let mut process: Option<Process> = None;
    let main = async {
        while let Some(packet) = recv.recv_packet().await? {
            if process.as_ref().is_some_and(|p| p.reader.is_finished()) {
                process = None;
            }
            if process.is_none()
                && starts_something(&packet.payload)
                && let Some(stream) = open().await
            {
                let (sink, mut source) = over_stream(stream);
                let to_peer = to_peer.clone();
                let reader = tokio::spawn(async move {
                    while let Ok(Some(p)) = source.recv_packet().await {
                        if to_peer.send(p).await.is_err() {
                            break;
                        }
                    }
                });
                process = Some(Process { sink, reader });
            }
            let delivered = match &mut process {
                Some(p) => match p.sink.send_packet(packet.clone()).await {
                    Ok(()) => true,
                    Err(e) => {
                        tracing::warn!("file transfer process: {e:#}");
                        p.reader.abort();
                        process = None;
                        false
                    }
                },
                None => false,
            };
            if !delivered && let Some(answer) = refusal(&packet.payload, unavailable) {
                to_peer.send(answer).await?;
            }
        }
        anyhow::Ok(())
    };
    let res = tokio::select! {
        r = writer => r,
        r = main => r,
    };
    if let Some(p) = process {
        p.reader.abort();
    }
    res
}

fn ctl(msg: &FileCtl) -> DataPacket {
    let mut payload = vec![CTL];
    payload.extend(rmp_serde::to_vec(msg).expect("serializable"));
    DataPacket { payload: payload.into() }
}

/// A peer's file name as a safe name in the inbox: the last component, without characters
/// Windows refuses, never empty, a device name or hidden.
pub fn safe_name(name: &str) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let mut clean: String = last
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
        .collect();
    clean = clean.trim().trim_start_matches('.').trim_end_matches(['.', ' ']).to_string();
    if clean.chars().count() > 150 {
        // keep the extension
        let ext = Path::new(&clean).extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
        let stem: String = clean.chars().take(150 - ext.chars().count().min(20)).collect();
        clean = format!("{stem}{}", &ext[..ext.len().min(21)]);
    }
    let stem = Path::new(&clean).file_stem().map(|s| s.to_string_lossy().to_ascii_uppercase()).unwrap_or_default();
    const DEVICES: [&str; 22] = [
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1",
        "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if clean.is_empty() || DEVICES.contains(&stem.as_str()) {
        clean = format!("file {clean}").trim().to_string();
    }
    clean
}

/// `dir/name`, or `dir/name (2)`... if taken.
fn free_path(dir: &Path, name: &str) -> PathBuf {
    let first = dir.join(name);
    if !first.exists() {
        return first;
    }
    let p = Path::new(name);
    let stem = p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let ext = p.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
    (2..)
        .map(|n| dir.join(format!("{stem} ({n}){ext}")))
        .find(|p| !p.exists())
        .expect("a free name")
}

/// The folder received files go to: `Downloads\kessl` of this user.
pub fn default_inbox() -> PathBuf {
    let home = std::env::var_os("USERPROFILE").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    home.join("Downloads").join("Kessl")
}

struct Incoming {
    name: String,
    part: PathBuf,
    file: tokio::fs::File,
    size: u64,
    written: u64,
}

/// Runs file transfer on an endpoint's two halves until either ends: received files go to
/// `inbox`, `cmds` sends files or asks for some, `events` tells the UI.
pub async fn run(
    mut send: impl PacketSink,
    mut recv: impl PacketSource,
    inbox: PathBuf,
    mut cmds: mpsc::UnboundedReceiver<FileCmd>,
    events: FileEvents,
) -> Result<()> {
    // everything to send goes through one queue (small: it holds file reads back)
    let (out_tx, mut out_rx) = mpsc::channel::<DataPacket>(16);
    let writer = async move {
        while let Some(p) = out_rx.recv().await {
            send.send_packet(p).await?;
        }
        anyhow::Ok(())
    };
    let next_id = Arc::new(AtomicU32::new(1));
    // files we send, by id: their names (for the peer's answers)
    let sending: Arc<parking_lot::Mutex<HashMap<u32, String>>> = Arc::default();
    let mut incoming: HashMap<u32, Incoming> = HashMap::new();
    let main = async {
        loop {
            tokio::select! {
                cmd = cmds.recv() => match cmd {
                    Some(FileCmd::Send(paths)) => {
                        for path in paths {
                            let out = out_tx.clone();
                            let id = next_id.fetch_add(1, Ordering::Relaxed);
                            let events = events.clone();
                            let sending = sending.clone();
                            tokio::spawn(async move {
                                let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                                sending.lock().insert(id, name.clone());
                                if let Err(e) = send_file(&out, id, &path, &name, &events, &sending).await {
                                    sending.lock().remove(&id);
                                    let reason = format!("{e:#}");
                                    let _ = out.send(ctl(&FileCtl::Cancel { id, reason: reason.clone() })).await;
                                    events(FileEvent::Failed { name, reason });
                                }
                            });
                        }
                    }
                    Some(FileCmd::Pick) => { out_tx.send(ctl(&FileCtl::Pick)).await?; }
                    None => return anyhow::Ok(()),
                },
                packet = recv.recv_packet() => {
                    let Some(packet) = packet? else { return Ok(()) };
                    on_packet(&packet.payload, &mut incoming, &inbox, &out_tx, &sending, &events).await?;
                }
            }
        }
    };
    let res = tokio::select! {
        r = writer => r,
        r = main => r,
    };
    for (_, f) in incoming {
        drop(f.file);
        let _ = tokio::fs::remove_file(&f.part).await;
    }
    res
}

async fn send_file(
    out: &mpsc::Sender<DataPacket>,
    id: u32,
    path: &Path,
    name: &str,
    events: &FileEvents,
    sending: &parking_lot::Mutex<HashMap<u32, String>>,
) -> Result<()> {
    // before opening: Windows refuses to open a folder ("access denied")
    if tokio::fs::metadata(path).await.is_ok_and(|m| !m.is_file()) {
        bail!("{name} is not a file (folders cannot be sent: zip it first)");
    }
    let mut file = tokio::fs::File::open(path).await.with_context(|| format!("cannot open {}", path.display()))?;
    let meta = file.metadata().await?;
    let size = meta.len();
    events(FileEvent::Sending { name: name.to_string(), size });
    out.send(ctl(&FileCtl::Offer { id, name: name.to_string(), size })).await?;
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut sent = 0u64;
    while sent < size {
        if !sending.lock().contains_key(&id) {
            return Ok(()); // the peer cancelled it (and was told why)
        }
        let n = file.read(&mut buf).await?;
        if n == 0 {
            bail!("{name} got shorter while being sent");
        }
        let mut payload = Vec::with_capacity(5 + n);
        payload.push(CHUNK);
        payload.extend_from_slice(&id.to_be_bytes());
        payload.extend_from_slice(&buf[..n]);
        out.send(DataPacket { payload: payload.into() }).await?;
        sent += n as u64;
    }
    out.send(ctl(&FileCtl::Done { id })).await?;
    Ok(())
}

async fn on_packet(
    payload: &[u8],
    incoming: &mut HashMap<u32, Incoming>,
    inbox: &Path,
    out: &mpsc::Sender<DataPacket>,
    sending: &parking_lot::Mutex<HashMap<u32, String>>,
    events: &FileEvents,
) -> Result<()> {
    let Some((&kind, body)) = payload.split_first() else { return Ok(()) };
    match kind {
        CHUNK if body.len() >= 4 => {
            let id = u32::from_be_bytes(body[..4].try_into().unwrap());
            let data = &body[4..];
            let Some(f) = incoming.get_mut(&id) else { return Ok(()) }; // cancelled
            let failed = if f.written + data.len() as u64 > f.size {
                Some("more data than announced".to_string())
            } else {
                f.file.write_all(data).await.err().map(|e| format!("cannot write {}: {e}", f.part.display()))
            };
            f.written += data.len() as u64;
            if let Some(reason) = failed {
                let f = incoming.remove(&id).expect("present");
                drop(f.file);
                let _ = tokio::fs::remove_file(&f.part).await;
                out.send(ctl(&FileCtl::Cancel { id, reason: reason.clone() })).await?;
                events(FileEvent::Failed { name: f.name, reason });
            }
        }
        CTL => {
            let msg: FileCtl = match rmp_serde::from_slice(body) {
                Ok(m) => m,
                Err(e) => {
                    tracing::debug!("file transfer: unreadable message: {e}");
                    return Ok(());
                }
            };
            match msg {
                FileCtl::Offer { id, name, size } => {
                    let name = safe_name(&name);
                    let refuse = if incoming.len() >= MAX_OPEN { Some("too many files at once".to_string()) } else { None };
                    let opened = match refuse {
                        Some(r) => Err(anyhow::anyhow!(r)),
                        None => async {
                            tokio::fs::create_dir_all(inbox).await.with_context(|| format!("cannot create {}", inbox.display()))?;
                            let part = free_path(inbox, &format!("{name}.part"));
                            let file = tokio::fs::File::create(&part).await.with_context(|| format!("cannot create {}", part.display()))?;
                            anyhow::Ok((part, file))
                        }
                        .await,
                    };
                    match opened {
                        Ok((part, file)) => {
                            incoming.insert(id, Incoming { name, part, file, size, written: 0 });
                        }
                        Err(e) => {
                            let reason = format!("{e:#}");
                            out.send(ctl(&FileCtl::Cancel { id, reason: reason.clone() })).await?;
                            events(FileEvent::Failed { name, reason });
                        }
                    }
                }
                FileCtl::Done { id } => {
                    let Some(mut f) = incoming.remove(&id) else { return Ok(()) };
                    let flushed = f.file.flush().await;
                    drop(f.file);
                    let result = match flushed {
                        Err(e) => Err(anyhow::anyhow!("cannot write {}: {e}", f.part.display())),
                        Ok(()) if f.written != f.size => Err(anyhow::anyhow!("incomplete ({} of {} bytes)", f.written, f.size)),
                        Ok(()) => {
                            let path = free_path(inbox, &f.name);
                            tokio::fs::rename(&f.part, &path).await.map(|_| path).map_err(anyhow::Error::from)
                        }
                    };
                    match result {
                        Ok(path) => {
                            tracing::info!("received {} ({} bytes)", path.display(), f.size);
                            let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                            out.send(ctl(&FileCtl::Saved { id, name })).await?;
                            events(FileEvent::Received { path, size: f.size });
                        }
                        Err(e) => {
                            let _ = tokio::fs::remove_file(&f.part).await;
                            let reason = format!("{e:#}");
                            out.send(ctl(&FileCtl::Cancel { id, reason: reason.clone() })).await?;
                            events(FileEvent::Failed { name: f.name, reason });
                        }
                    }
                }
                FileCtl::Cancel { id, reason } => {
                    if let Some(f) = incoming.remove(&id) {
                        drop(f.file);
                        let _ = tokio::fs::remove_file(&f.part).await;
                        events(FileEvent::Failed { name: f.name, reason });
                    } else if let Some(name) = sending.lock().remove(&id) {
                        // the peer refused one of ours: its sending task stops at the next chunk
                        events(FileEvent::Failed { name, reason });
                    }
                }
                FileCtl::Saved { id, name } => {
                    sending.lock().remove(&id);
                    events(FileEvent::Sent { name });
                }
                FileCtl::Pick => events(FileEvent::PickRequested),
                FileCtl::Refused { reason } => events(FileEvent::Failed { name: "Files".into(), reason }),
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_stay_in_the_inbox() {
        assert_eq!(safe_name("report.pdf"), "report.pdf");
        assert_eq!(safe_name("..\\..\\Windows\\System32\\evil.dll"), "evil.dll");
        assert_eq!(safe_name("/etc/passwd"), "passwd");
        assert_eq!(safe_name("C:evil.txt"), "Cevil.txt");
        assert_eq!(safe_name(".."), "file");
        assert_eq!(safe_name(""), "file");
        assert_eq!(safe_name("NUL.txt"), "file NUL.txt");
        assert_eq!(safe_name("a\u{0}b?.txt "), "ab.txt");
        assert_eq!(safe_name(".hidden"), "hidden");
        let long = format!("{}.txt", "x".repeat(400));
        let safe = safe_name(&long);
        assert!(safe.ends_with(".txt") && safe.chars().count() <= 151, "{safe}");
    }

    #[test]
    fn free_names() {
        let dir = std::env::temp_dir().join(format!("kessl-files-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(free_path(&dir, "a.txt"), dir.join("a.txt"));
        std::fs::write(dir.join("a.txt"), b"1").unwrap();
        assert_eq!(free_path(&dir, "a.txt"), dir.join("a (2).txt"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
