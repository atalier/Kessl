//! Network session (tokio): Kyber connection, control channel, one video endpoint per watched
//! host display, input endpoint. Events go to the platform's UI thread through an
//! [`EventSink`]; input comes and goes through the platform's [`InputBridge`].

use crate::ClientConfig;
use crate::quality;
use crate::stats::Stats;
use anyhow::{Result, bail};
use crossbeam_channel::{Receiver, Sender};
use kessl_net::control::{self, ControlSender};
use kessl_net::kymux_types::{AVPacket, InputEndpoint, InputPacket, VideoClientEndpoint};
use kessl_net::kyproto::{AudioProtocol, VideoProtocol};
use kessl_proto::media::{AudioCodec, FrameHeader};
use kessl_proto::msg::{ClientMsg, DisplayInfo, Hello, HostMsg, StreamPrefs, VideoStreamInfo, Welcome};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::AtomicU64;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};

/// The platform's input, as the session sees it: keyboard, mouse, gamepad... packets for the
/// host, and what the host sends back (pointer shape, clipboard).
pub trait InputBridge: Send + Sync + 'static {
    /// The input endpoint is up: the packets to send to the host from now on.
    fn connect(&self) -> mpsc::UnboundedReceiver<InputPacket>;
    /// A packet from the host.
    fn receive(&self, packet: InputPacket);
    /// The input endpoint is gone: stop sending.
    fn disconnect(&self);
    /// Called once connected, with the host's primary display (test aids).
    fn connected(&self, _primary_display: u32) {}
}

/// One encoded frame, ready to decode.
pub struct VideoAu {
    pub data: Vec<u8>,
    pub keyframe: bool,
    pub pts_us: u64,
}

/// Session → UI thread notifications.
pub enum UiEvent {
    Welcome { welcome: Welcome, control: ControlSender<ClientMsg>, relayed: bool },
    StreamReady { info: VideoStreamInfo, frames: Receiver<VideoAu>, stats: Arc<Stats> },
    StreamEnded { stream_id: u8 },
    DisplayError { display_id: u32, reason: String },
    /// The host's displays changed: the new list.
    Displays(Vec<DisplayInfo>),
    /// Shared control: who has the keyboard and mouse (see `HostMsg::Control`).
    Control { holder: Option<String>, you: bool, guests: u32 },
    /// File transfer is open: send files or ask for some with this.
    Files(tokio::sync::mpsc::UnboundedSender<kessl_net::files::FileCmd>),
    /// A file transfer went on.
    File(kessl_net::files::FileEvent),
    /// Adaptive bitrate: the video runs at `kbps` now (`max_kbps`: the chosen bitrate);
    /// `reason`: why it went down.
    Bitrate { kbps: u32, max_kbps: u32, reason: Option<String> },
    /// The session is over (`Err`: why).
    Ended(Result<()>),
}

type Waker = Box<dyn Fn() + Send + Sync>;

/// Delivers session events to the UI thread and wakes it.
#[derive(Clone)]
pub struct EventSink {
    tx: std::sync::mpsc::Sender<UiEvent>,
    waker: Arc<Mutex<Option<Waker>>>,
}

impl EventSink {
    pub fn new() -> (Self, std::sync::mpsc::Receiver<UiEvent>) {
        let (tx, rx) = std::sync::mpsc::channel();
        (Self { tx, waker: Default::default() }, rx)
    }

    /// Called after each event, to wake the UI thread (a window message, a looper...).
    pub fn set_waker(&self, waker: impl Fn() + Send + Sync + 'static) {
        *self.waker.lock().unwrap_or_else(PoisonError::into_inner) = Some(Box::new(waker));
    }

    pub fn send(&self, event: UiEvent) {
        let _ = self.tx.send(event);
        if let Some(wake) = self.waker.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
            wake();
        }
    }
}

pub async fn run(
    cfg: ClientConfig,
    events: EventSink,
    mut shutdown: watch::Receiver<bool>,
    rtt_us: Arc<AtomicU64>,
    input: Option<Arc<dyn InputBridge>>,
    audio: Option<Arc<dyn crate::audio::AudioOutput>>,
    quality: Option<quality::Slot>,
) -> Result<()> {
    if cfg.codecs.is_empty() {
        bail!("none of the requested codecs can be decoded here");
    }
    let cc = match &cfg.target {
        crate::Target::Link(link) => kessl_net::endpoint::connect(link).await?,
        crate::Target::Computer { server, token, computer_id } => {
            // KESSL_FORCE_RELAY: skip direct attempts (to test the relay)
            let force_relay = std::env::var_os("KESSL_FORCE_RELAY").is_some();
            kessl_net::rendezvous::connect_computer(server, token, *computer_id, force_relay, cfg.reports).await?
        }
        crate::Target::Code { server, code } => {
            let force_relay = std::env::var_os("KESSL_FORCE_RELAY").is_some();
            kessl_net::rendezvous::connect_code(server, code, force_relay).await?
        }
    };
    tracing::info!("connected to {}{}", cc.remote, if cc.relayed { " through the server's relay" } else { "" });
    let conn = &cc.conn;

    let endpoint = conn.connect_data_endpoint(kessl_proto::CONTROL_ENDPOINT_ID)?;
    let (send, recv) = endpoint.ready().await?;
    let (tx, mut rx) = control::channel::<ClientMsg, HostMsg>(send, recv);

    tx.send(ClientMsg::Hello(Hello {
        protocol_version: kessl_proto::PROTOCOL_VERSION,
        client_name: cfg.client_name.clone(),
        prefs: StreamPrefs {
            codecs: cfg.codecs.clone(),
            max_fps: cfg.max_fps,
            bitrate_kbps: cfg.bitrate_kbps,
            audio: cfg.audio && audio.is_some(),
            input: input.is_some(),
            displays: cfg.displays.ids(),
            adaptive: cfg.adaptive,
        },
    }))?;

    let welcome = match rx.recv().await? {
        Some(HostMsg::Welcome(w)) => w,
        Some(HostMsg::Bye { reason }) => bail!("the host refused the connection: {reason}"),
        other => bail!("expected Welcome, got {other:?}"),
    };
    log_displays(&welcome.displays);
    // the host is this computer: playing its sound here would feed it back into itself
    let audio = audio.filter(|_| {
        let same = welcome.host_name.eq_ignore_ascii_case(&cfg.client_name);
        if same && cfg.audio {
            tracing::info!("the host is this computer: its sound is not played here (echo)");
        }
        !same
    });
    let primary = welcome.displays.iter().find(|d| d.primary).or(welcome.displays.first()).map_or(0, |d| d.id);
    // the report's: from now on (sampled with the pings)
    let quality = quality.inspect(|slot| {
        let host_computer_id = match &cfg.target {
            crate::Target::Computer { computer_id, .. } => Some(*computer_id),
            crate::Target::Link(_) | crate::Target::Code { .. } => None,
        };
        let meta = quality::Meta {
            host_name: welcome.host_name.clone(),
            session: cc.session,
            host_computer_id,
            relayed: cc.relayed,
            bitrate_kbps: cfg.bitrate_kbps,
            max_fps: cfg.max_fps,
        };
        *slot.lock().unwrap() = Some(quality::Collector::new(meta));
    });
    events.send(UiEvent::Welcome { welcome, control: tx.clone(), relayed: cc.relayed });

    let mut ping = tokio::time::interval(Duration::from_secs(1));
    let mut seq = 0u32;
    let mut tasks = tokio::task::JoinSet::new();
    let mut videos: HashMap<u8, tokio::task::AbortHandle> = HashMap::new();
    let result = loop {
        tokio::select! {
            _ = ping.tick() => {
                seq += 1;
                tx.send(ClientMsg::Ping { seq, client_time_us: kessl_net::now_us() })?;
                let dropped = conn.protocol_stats().dropped_packets.unwrap_or(0);
                quality::update(&quality, |c| c.tick(rtt_us.load(Relaxed), dropped));
            }
            msg = rx.recv() => match msg? {
                Some(HostMsg::VideoStream(info)) => {
                    tracing::info!("video stream {}: display {} {}x{}@{} {:?} (endpoint {})",
                        info.stream_id, info.display_id, info.width, info.height, info.fps, info.codec, info.endpoint_id);
                    let endpoint = conn.connect_video_endpoint(info.endpoint_id, VideoProtocol::UnreliableFec)?;
                    let (frames_tx, frames) = crossbeam_channel::unbounded();
                    let stats = Arc::new(Stats::default());
                    let task = tokio::spawn(recv_video(endpoint, info.stream_id, frames_tx, tx.clone(), stats.clone()));
                    if let Some(old) = videos.insert(info.stream_id, task.abort_handle()) {
                        old.abort();
                    }
                    quality::update(&quality, |c| c.stream_started(info.clone(), stats.clone()));
                    events.send(UiEvent::StreamReady { info, frames, stats });
                }
                Some(HostMsg::StreamEnded { stream_id }) => {
                    if let Some(task) = videos.remove(&stream_id) {
                        task.abort();
                    }
                    quality::update(&quality, |c| c.stream_ended(stream_id));
                    events.send(UiEvent::StreamEnded { stream_id });
                }
                Some(HostMsg::DisplayError { display_id, reason }) => {
                    tracing::warn!("host display {display_id}: {reason}");
                    events.send(UiEvent::DisplayError { display_id, reason });
                }
                Some(HostMsg::Displays { displays }) => {
                    tracing::info!("the host's displays changed:");
                    log_displays(&displays);
                    events.send(UiEvent::Displays(displays));
                }
                Some(HostMsg::AudioStream(info)) => {
                    if let Some(output) = &audio
                        && info.codec == AudioCodec::Opus
                    {
                        let endpoint = conn.connect_audio_endpoint(info.endpoint_id, AudioProtocol::UnreliableFec)?;
                        tasks.spawn(crate::audio::recv_audio(endpoint, output.clone()));
                    }
                }
                Some(HostMsg::InputStream { endpoint_id }) => {
                    if let Some(input) = &input {
                        let endpoint = conn.connect_input_endpoint(endpoint_id)?;
                        tasks.spawn(bridge_input(endpoint, input.clone(), primary));
                    }
                }
                Some(HostMsg::Control { holder, you, guests }) => {
                    events.send(UiEvent::Control { holder, you, guests });
                }
                Some(HostMsg::FileStream { endpoint_id }) if cfg.files => {
                    let endpoint = conn.connect_data_endpoint(endpoint_id)?;
                    let (cmds_tx, cmds) = tokio::sync::mpsc::unbounded_channel();
                    let sink = events.clone();
                    let file_events: kessl_net::files::FileEvents = Arc::new(move |e| sink.send(UiEvent::File(e)));
                    tasks.spawn(async move {
                        let (send, recv) = endpoint.ready().await?;
                        kessl_net::files::run(send, recv, kessl_net::files::default_inbox(), cmds, file_events).await
                    });
                    events.send(UiEvent::Files(cmds_tx));
                }
                Some(HostMsg::Bitrate { kbps, max_kbps, reason }) => {
                    match &reason {
                        Some(r) => tracing::info!("the host lowered the bitrate to {kbps} kbit/s ({r})"),
                        None => tracing::debug!("bitrate {kbps} kbit/s (max {max_kbps})"),
                    }
                    events.send(UiEvent::Bitrate { kbps, max_kbps, reason });
                }
                Some(HostMsg::Pong { client_time_us, .. }) => {
                    rtt_us.store(kessl_net::now_us().saturating_sub(client_time_us), Relaxed);
                }
                Some(HostMsg::Bye { reason }) => {
                    tracing::info!("host closed the session: {reason}");
                    break Err(anyhow::anyhow!("the host closed the session: {reason}"));
                }
                None => break Ok(()),
                Some(other) => tracing::debug!("unhandled {other:?}"),
            },
            Some(res) = tasks.join_next() => {
                if let Ok(Err(e)) = res {
                    tracing::warn!("input or audio stream ended: {e:#}");
                }
            }
            _ = shutdown.changed() => {
                let _ = tx.send(ClientMsg::Bye);
                tokio::time::sleep(Duration::from_millis(50)).await;
                break Ok(());
            }
            res = conn.closed() => {
                break match res {
                    Ok(()) => Ok(()),
                    Err(e) => {
                        tracing::warn!("connection lost: {e}");
                        Err(anyhow::anyhow!("connection lost: {e}"))
                    }
                };
            }
        }
    };
    for (_, task) in videos {
        task.abort();
    }
    tasks.abort_all();
    conn.close();
    result
}

fn log_displays(displays: &[DisplayInfo]) {
    for d in displays {
        tracing::info!(
            "host display #{}: {} {}x{}@{}Hz at ({},{}){}",
            d.id, d.name, d.width, d.height, d.refresh_hz, d.x, d.y, if d.primary { " (primary)" } else { "" }
        );
    }
}

/// Receives one Kyber video endpoint, detects lost frames (asks for a keyframe) and hands
/// complete access units to the render thread.
async fn recv_video(
    endpoint: VideoClientEndpoint,
    stream_id: u8,
    frames: Sender<VideoAu>,
    control: ControlSender<ClientMsg>,
    stats: Arc<Stats>,
) -> Result<()> {
    let mut recv = endpoint.ready().await?;
    let mut config: Option<bytes::Bytes> = None;
    let mut expected: Option<u32> = None;
    let mut waiting_keyframe = true;
    let mut last_request = Instant::now();
    while let Some(packet) = recv.recv().await? {
        let media = match packet {
            AVPacket::Media(m) => m,
            AVPacket::Codec(c) => {
                tracing::debug!("codec packet {:#x}", c.header.codec);
                continue;
            }
            AVPacket::Hole(_) => continue,
        };
        if media.header.is_config {
            config = Some(media.payload);
            continue;
        }
        let Some((header, data)) = FrameHeader::read(&media.payload) else { continue };
        stats.frames_received.fetch_add(1, Relaxed);
        stats.bytes_received.fetch_add(media.payload.len() as u64, Relaxed);
        stats.encode_us_total.fetch_add(header.encode_us as u64, Relaxed);
        if let Some(exp) = expected
            && header.frame_number != exp {
                let lost = header.frame_number.wrapping_sub(exp) as u64;
                stats.frames_lost.fetch_add(lost.min(1000), Relaxed);
                tracing::debug!("lost {lost} frame(s) before #{}", header.frame_number);
                waiting_keyframe = true;
            }
        expected = Some(header.frame_number.wrapping_add(1));
        if waiting_keyframe {
            if media.header.is_key {
                waiting_keyframe = false;
            } else {
                if last_request.elapsed() > Duration::from_millis(150) {
                    control.send(ClientMsg::RequestKeyframe { stream_id })?;
                    stats.keyframe_requests.fetch_add(1, Relaxed);
                    last_request = Instant::now();
                }
                continue;
            }
        }
        let mut au = Vec::with_capacity(data.len() + config.as_ref().map_or(0, |c| c.len()));
        if media.header.is_key
            && let Some(c) = &config {
                au.extend_from_slice(c);
            }
        au.extend_from_slice(data);
        if frames.send(VideoAu { data: au, keyframe: media.header.is_key, pts_us: media.header.pts }).is_err() {
            break;
        }
    }
    Ok(())
}

/// Connects the platform's input to the host over the Kyber input endpoint.
async fn bridge_input(endpoint: InputEndpoint, input: Arc<dyn InputBridge>, display_id: u32) -> Result<()> {
    let (mut send, mut recv) = endpoint.ready().await?;
    let mut outgoing = input.connect();
    tracing::info!("input connected");
    input.connected(display_id);
    let to_host = async {
        while let Some(p) = outgoing.recv().await {
            send.send(p).await?;
        }
        anyhow::Ok(())
    };
    let from_host = async {
        while let Some(p) = recv.recv().await? {
            input.receive(p);
        }
        anyhow::Ok(())
    };
    let res = tokio::select! {
        r = to_host => r,
        r = from_host => r,
    };
    input.disconnect();
    res
}
