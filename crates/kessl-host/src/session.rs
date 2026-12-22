//! One guest session: control channel, then media/input endpoints.

use crate::audio::{AudioHub, AudioPacket};
use crate::input::InputHub;
use crate::rate::{Congestion, LinkSample, RateController};
use crate::video::{CursorSink, PipelineConfig, VideoPacket, VideoPipeline};
use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use parking_lot::{Mutex, RwLock};
use kessl_media::display::{self, Display, DisplayIds};
use kessl_net::control::{self, ControlSender};
use kessl_net::kymux_types::{
    AVPacket, AudioServerEndpoint, CodecPacket, CodecPacketHeader, MediaPacket, MediaPacketHeader, VideoServerEndpoint,
};
use kessl_net::kyproto::{AudioProtocol, VideoProtocol};
use kessl_proto::media::{AudioCodec, VideoCodec};
use kessl_proto::msg::{AudioStreamInfo, ClientMsg, Hello, HostMsg, StreamPrefs, VideoStreamInfo, Welcome};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

/// The host's displays, as last applied.
struct Desktop {
    displays: Arc<Vec<Display>>,
    virtual_screen: (i32, i32, i32, i32),
}

impl Desktop {
    fn same(&self, other: &Desktop) -> bool {
        self.virtual_screen == other.virtual_screen && display::same_layouts(&self.displays, &other.displays)
    }
}

pub struct HostContext {
    pub host_name: String,
    pub test_pattern: bool,
    desktop: RwLock<Desktop>,
    ids: Mutex<DisplayIds>,
    /// A new desktop seen by the last check, applied if the next one sees it too.
    pending: Mutex<Option<Desktop>>,
    /// Signalled when the displays change.
    changed: watch::Sender<()>,
    /// `None` when input is disabled on this host (view only).
    pub input: Option<Arc<InputHub>>,
    pipelines: Mutex<HashMap<u32, Arc<VideoPipeline>>>,
    /// The computer's sound, for guests that want it.
    audio: Arc<AudioHub>,
    /// File transfer with the guest in control.
    files: crate::FileAccess,
}

impl HostContext {
    pub fn new(
        host_name: String,
        test_pattern: bool,
        mut displays: Vec<Display>,
        input: Option<Arc<InputHub>>,
        files: crate::FileAccess,
    ) -> Self {
        let mut ids = DisplayIds::default();
        ids.assign(&mut displays);
        let desktop = Desktop { displays: Arc::new(displays), virtual_screen: display::virtual_screen() };
        Self {
            host_name,
            test_pattern,
            files,
            desktop: RwLock::new(desktop),
            ids: Mutex::new(ids),
            pending: Mutex::new(None),
            changed: watch::Sender::new(()),
            input,
            pipelines: Mutex::new(HashMap::new()),
            audio: Arc::default(),
        }
    }

    pub fn displays(&self) -> Arc<Vec<Display>> {
        self.desktop.read().displays.clone()
    }

    /// Checks the displays (blocking, call about every second). A new desktop is applied once
    /// two checks in a row agree, so that a reconfiguration in progress is not followed step
    /// by step: kynput gets the new layout (mouse positions), guests the new list, and
    /// streams of displays that changed restart.
    pub fn poll_displays(&self) {
        let mut displays = match display::enumerate() {
            Ok(d) => d,
            Err(e) => {
                tracing::debug!("cannot list the displays: {e:#}");
                return;
            }
        };
        self.ids.lock().assign(&mut displays);
        let seen = Desktop { displays: Arc::new(displays), virtual_screen: display::virtual_screen() };
        {
            let mut pending = self.pending.lock();
            if seen.same(&self.desktop.read()) {
                *pending = None;
                return;
            }
            if !pending.as_ref().is_some_and(|p| seen.same(p)) {
                *pending = Some(seen);
                return;
            }
            *pending = None;
        }
        tracing::info!("the displays changed:");
        crate::log_displays(&seen.displays);
        if let Some(input) = &self.input {
            input.set_displays(&seen.displays);
        }
        *self.desktop.write() = seen;
        self.changed.send_replace(());
    }

    fn cursor_sink(&self) -> Option<CursorSink> {
        let hub = self.input.clone()?;
        Some(Arc::new(move |ev| hub.cursor(ev)))
    }

    fn primary_display(&self) -> Option<u32> {
        let displays = self.displays();
        displays.iter().find(|d| d.primary).or(displays.first()).map(|d| d.id)
    }

    /// Returns the running pipeline of a display, or starts one (blocking).
    fn pipeline_for(&self, display_id: u32, prefs: &StreamPrefs) -> Result<Arc<VideoPipeline>> {
        let displays = self.displays();
        let display = displays
            .iter()
            .find(|d| d.id == display_id)
            .ok_or_else(|| anyhow!("display {display_id} is not connected to the host"))?;
        let mut pipelines = self.pipelines.lock();
        if let Some(p) = pipelines.get(&display_id) {
            if p.display.same_layout(display) {
                return Ok(p.clone());
            }
            // started before the display changed: its guests move to a new one as they notice
            pipelines.remove(&display_id);
        }
        let fps = prefs.max_fps.clamp(10, 240).min(display.refresh_hz.max(30));
        let mut codecs = prefs.codecs.clone();
        if codecs.is_empty() {
            codecs.push(VideoCodec::H264);
        }
        let mut last_err = anyhow!("no codec");
        for codec in codecs {
            let cfg = PipelineConfig {
                codec,
                fps,
                bitrate_bps: prefs.bitrate_kbps.clamp(500, 500_000) * 1000,
                test_pattern: self.test_pattern,
                cursor_sink: self.cursor_sink(),
            };
            match VideoPipeline::start(display, cfg) {
                Ok(p) => {
                    let p = Arc::new(p);
                    pipelines.insert(display_id, p.clone());
                    return Ok(p);
                }
                Err(e) => {
                    tracing::warn!("cannot stream display {display_id} with {codec:?}: {e:#}");
                    last_err = e;
                }
            }
        }
        Err(last_err)
    }

    /// Drops a guest's hold on a pipeline, and stops it when nobody watches it anymore
    /// (blocking: joins its capture thread).
    fn release_pipeline(&self, pipeline: Arc<VideoPipeline>) {
        let display_id = pipeline.display.id;
        let removed = {
            let mut pipelines = self.pipelines.lock();
            match pipelines.get(&display_id) {
                // another pipeline may have replaced it (display changed): leave that one
                Some(p) if Arc::ptr_eq(p, &pipeline) && p.subscriber_count() == 0 => pipelines.remove(&display_id),
                _ => None,
            }
        };
        if removed.is_some() || Arc::strong_count(&pipeline) == 1 {
            tracing::info!("stopping video of display {display_id} (no more viewers)");
        }
        drop(removed);
        drop(pipeline);
    }
}

/// Video bitrates a guest may choose (kbit/s).
const MIN_KBPS: u32 = 500;
const MAX_KBPS: u32 = 500_000;
/// Through a relay that caps the bitrate: the video's share of the cap, percent (the rest is
/// forward error correction, 30 % more packets, and QUIC).
const RELAY_VIDEO_SHARE: u32 = 70;

/// The highest video bitrate for a guest, kbit/s: `relay_kbps`, the relay's cap, if any.
fn max_video_kbps(relay_kbps: Option<u32>) -> u32 {
    relay_kbps.map_or(MAX_KBPS, |cap| (cap / 100 * RELAY_VIDEO_SHARE).clamp(MIN_KBPS, MAX_KBPS))
}

/// "10 Mbit/s", "2.5 Mbit/s".
fn mbps(kbps: u32) -> String {
    if kbps.is_multiple_of(1000) { format!("{} Mbit/s", kbps / 1000) } else { format!("{:.1} Mbit/s", f64::from(kbps) / 1000.0) }
}

/// The QUIC link to one guest, sampled for adaptive bitrate.
struct Link {
    quic: kessl_net::quinn::Connection,
    /// The highest bitrate the guest may choose (lower through a relay that caps it).
    max_kbps: u32,
    /// None: the guest wants a fixed bitrate.
    rate: Option<RateController>,
    prev: Option<kessl_net::quinn::ConnectionStats>,
    /// Since the last tick.
    keyframe_requests: u32,
}

impl Link {
    fn sample(&mut self) -> LinkSample {
        let now = self.quic.stats();
        let (sent, lost) = match &self.prev {
            Some(p) => (now.path.sent_packets - p.path.sent_packets, now.path.lost_packets - p.path.lost_packets),
            None => (0, 0),
        };
        let space = self.quic.datagram_send_buffer_space();
        let sample = LinkSample {
            rtt: now.path.rtt,
            sent_packets: sent,
            lost_packets: lost,
            queued_bytes: kessl_net::endpoint::DATAGRAM_SEND_BUFFER.saturating_sub(space) as u64,
            keyframe_requests: std::mem::take(&mut self.keyframe_requests),
        };
        self.prev = Some(now);
        sample
    }
}

fn reason(why: Congestion) -> &'static str {
    match why {
        Congestion::Loss => "packet loss",
        Congestion::Delay => "rising latency",
        Congestion::Backlog => "the link is too slow",
        Congestion::Recovery => "lost frames",
    }
}

/// Most displays one guest may watch at once.
const MAX_STREAMS: usize = 4;

struct Stream {
    stream_id: u8,
    display_id: u32,
    pipeline: Arc<VideoPipeline>,
    subscriber: u64,
    task: tokio::task::AbortHandle,
}

/// The video streams of one guest. Dropping it (session end, whatever the reason)
/// unsubscribes and stops pipelines nobody watches anymore.
struct Streams {
    ctx: Arc<HostContext>,
    conn: Arc<kessl_net::kyproto::Connection>,
    tx: ControlSender<HostMsg>,
    prefs: StreamPrefs,
    /// The bitrate this guest's link carries now (adaptive), `prefs.bitrate_kbps` at most.
    current_kbps: Arc<AtomicU32>,
    /// The QUIC connection under `conn` (its send buffer says when video waits).
    quic: kessl_net::quinn::Connection,
    next_id: u8,
    active: Vec<Stream>,
    /// Displays the guest asked for, in order.
    wanted: Vec<u32>,
    /// Wanted displays the host does not have (reported once).
    missing: HashSet<u32>,
}

impl Streams {
    fn get(&self, stream_id: u8) -> Option<&Stream> {
        self.active.iter().find(|s| s.stream_id == stream_id)
    }

    /// Starts streaming a display (the pipeline is shared with other guests watching it).
    async fn add(&mut self, display_id: u32) -> Result<()> {
        let ctx = self.ctx.clone();
        let prefs = self.prefs.clone();
        let pipeline = tokio::task::spawn_blocking(move || ctx.pipeline_for(display_id, &prefs))
            .await?
            .with_context(|| format!("cannot stream display {display_id}"))?;
        let stream_id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let (endpoint_id, endpoint) = self.conn.register_video_endpoint(VideoProtocol::UnreliableFec).await?;
        self.tx.send(HostMsg::VideoStream(VideoStreamInfo {
            stream_id,
            endpoint_id,
            display_id,
            codec: pipeline.codec,
            width: pipeline.width,
            height: pipeline.height,
            fps: pipeline.fps,
        }))?;
        let (subscriber, frames) = pipeline.subscribe(self.current_kbps.load(Ordering::Relaxed) * 1000);
        let sender = VideoSender {
            pipeline: pipeline.clone(),
            quic: self.quic.clone(),
            kbps: self.current_kbps.clone(),
        };
        let task = tokio::spawn(async move {
            if let Err(e) = sender.run(endpoint, frames).await {
                tracing::debug!("video stream {stream_id} ended: {e:#}");
            }
        })
        .abort_handle();
        self.active.push(Stream { stream_id, display_id, pipeline, subscriber, task });
        Ok(())
    }

    /// This guest's bitrate (each display it watches encodes at the lowest of its guests').
    fn set_bitrate(&mut self, kbps: u32) {
        self.current_kbps.store(kbps, Ordering::Relaxed);
        for s in &self.active {
            s.pipeline.set_subscriber_bitrate(s.subscriber, kbps * 1000);
        }
    }

    fn stop(&self, s: Stream) {
        s.task.abort();
        s.pipeline.unsubscribe(s.subscriber);
        let ctx = self.ctx.clone();
        let pipeline = s.pipeline;
        // joining the capture thread may take a few ms: keep it off the async workers
        std::thread::spawn(move || ctx.release_pipeline(pipeline));
    }

    /// Makes the watched displays exactly `displays` (in order, duplicates ignored).
    async fn set(&mut self, displays: &[u32]) -> Result<()> {
        self.wanted.clear();
        for d in displays {
            if !self.wanted.contains(d) && self.wanted.len() < MAX_STREAMS {
                self.wanted.push(*d);
            }
        }
        self.missing.clear();
        self.reconcile().await
    }

    /// Streams the wanted displays the host has, each from a pipeline started for its current
    /// layout: ends the others, restarts those whose display changed, starts those that are
    /// back.
    async fn reconcile(&mut self) -> Result<()> {
        let displays = self.ctx.displays();
        let current = |s: &Stream| displays.iter().any(|d| d.id == s.display_id && d.same_layout(&s.pipeline.display));
        let (keep, gone): (Vec<Stream>, Vec<Stream>) = std::mem::take(&mut self.active)
            .into_iter()
            .partition(|s| self.wanted.contains(&s.display_id) && current(s));
        self.active = keep;
        for s in gone {
            if !self.wanted.contains(&s.display_id) {
                tracing::info!("guest stops watching display {}", s.display_id);
            } else if displays.iter().any(|d| d.id == s.display_id) {
                tracing::info!("display {} changed: restarting its stream", s.display_id);
            } else {
                tracing::info!("display {} disconnected: ending its stream", s.display_id);
            }
            self.tx.send(HostMsg::StreamEnded { stream_id: s.stream_id })?;
            self.stop(s);
        }
        for d in self.wanted.clone() {
            if self.active.iter().any(|s| s.display_id == d) {
                continue;
            }
            if !displays.iter().any(|x| x.id == d) {
                if self.missing.insert(d) {
                    let reason = "This display is not connected to the host.".to_string();
                    self.tx.send(HostMsg::DisplayError { display_id: d, reason })?;
                }
                continue;
            }
            self.missing.remove(&d);
            if let Err(e) = self.add(d).await {
                tracing::warn!("{e:#}");
                self.tx.send(HostMsg::DisplayError { display_id: d, reason: format!("{e:#}") })?;
            }
        }
        Ok(())
    }
}

impl Drop for Streams {
    fn drop(&mut self) {
        for s in std::mem::take(&mut self.active) {
            self.stop(s);
        }
    }
}

/// `connected`: called with the guest's name once it is let in.
pub async fn run_guest(
    ctx: Arc<HostContext>,
    conn: kessl_net::kyproto::Connection,
    quic: kessl_net::quinn::Connection,
    remote: SocketAddr,
    relay_kbps: Option<u32>,
    connected: impl FnOnce(&str),
) -> Result<()> {
    let conn = Arc::new(conn);
    // The control endpoint must be the first one registered (id 0, known by the client).
    let (endpoint_id, endpoint) = conn.register_data_endpoint().await?;
    debug_assert_eq!(endpoint_id, kessl_proto::CONTROL_ENDPOINT_ID);
    let (send, recv) = endpoint.ready().await?;
    let (tx, mut rx) = control::channel::<HostMsg, ClientMsg>(send, recv);

    let hello: Hello = match rx.recv().await? {
        Some(ClientMsg::Hello(h)) => h,
        other => bail!("expected Hello, got {other:?}"),
    };
    if hello.protocol_version != kessl_proto::PROTOCOL_VERSION {
        tx.send(HostMsg::Bye {
            reason: format!(
                "protocol version mismatch (host v{}, guest v{}): use the same Kessl version on both sides",
                kessl_proto::PROTOCOL_VERSION, hello.protocol_version
            ),
        })?;
        bail!("guest {remote} uses protocol v{}", hello.protocol_version);
    }
    tracing::info!("guest {remote} is '{}' prefs={:?}", hello.client_name, hello.prefs);

    connected(&hello.client_name);

    // subscribed before the list is read: no change goes unnoticed
    let mut display_changes = ctx.changed.subscribe();
    tx.send(HostMsg::Welcome(Welcome {
        protocol_version: kessl_proto::PROTOCOL_VERSION,
        host_name: ctx.host_name.clone(),
        displays: ctx.displays().iter().map(|d| d.to_info()).collect(),
    }))?;
    let max_kbps = max_video_kbps(relay_kbps);
    if let Some(cap) = relay_kbps
        && hello.prefs.bitrate_kbps > max_kbps
    {
        let reason = format!("the server's relay limits this connection to {}", mbps(cap));
        tracing::info!("guest {remote}: video up to {max_kbps} kbit/s ({reason})");
        tx.send(HostMsg::Bitrate { kbps: max_kbps, max_kbps, reason: Some(reason) })?;
    }

    let mut tasks = JoinSet::new();
    let mut streams = Streams {
        ctx: ctx.clone(),
        conn: conn.clone(),
        tx: tx.clone(),
        prefs: StreamPrefs { bitrate_kbps: hello.prefs.bitrate_kbps.clamp(MIN_KBPS, max_kbps), ..hello.prefs.clone() },
        current_kbps: Arc::new(AtomicU32::new(hello.prefs.bitrate_kbps.clamp(MIN_KBPS, max_kbps))),
        quic: quic.clone(),
        next_id: 0,
        active: Vec::new(),
        wanted: Vec::new(),
        missing: HashSet::new(),
    };
    let wanted: Vec<u32> = if hello.prefs.displays.is_empty() {
        ctx.primary_display().into_iter().collect()
    } else {
        hello.prefs.displays.clone()
    };
    streams.set(&wanted).await?;
    if streams.active.is_empty() {
        bail!("none of the requested displays can be streamed");
    }

    if hello.prefs.audio {
        let (endpoint_id, endpoint) = conn.register_audio_endpoint(AudioProtocol::UnreliableFec).await?;
        tx.send(HostMsg::AudioStream(AudioStreamInfo {
            endpoint_id,
            codec: AudioCodec::Opus,
            sample_rate: crate::audio::SAMPLE_RATE,
            channels: crate::audio::CHANNELS,
        }))?;
        tasks.spawn(send_audio(endpoint, ctx.audio.subscribe()));
    }

    if hello.prefs.input {
        match &ctx.input {
            Some(hub) => {
                let (endpoint_id, endpoint) = conn.register_input_endpoint().await?;
                tx.send(HostMsg::InputStream { endpoint_id })?;
                let id = hub.guest_id();
                tasks.spawn(crate::input::serve_guest(hub.clone(), endpoint, id, hello.client_name.clone()));
                // tell this guest who has control, as it changes
                let mut floor = hub.floor.watch();
                let to_guest = tx.clone();
                tasks.spawn(async move {
                    loop {
                        let view = floor.borrow_and_update().clone();
                        let msg = HostMsg::Control {
                            holder: view.holder.as_ref().map(|(_, name)| name.clone()),
                            you: view.holder.as_ref().is_some_and(|(h, _)| *h == id),
                            guests: view.guests,
                        };
                        if to_guest.send(msg).is_err() || floor.changed().await.is_err() {
                            return anyhow::Ok(());
                        }
                    }
                });
                tracing::info!("guest {remote} controls keyboard, mouse and clipboard");
                // who controls the computer may also send files to it, and take some
                match &ctx.files {
                    crate::FileAccess::Off => {}
                    crate::FileAccess::Here => {
                        let (endpoint_id, endpoint) = conn.register_data_endpoint().await?;
                        tx.send(HostMsg::FileStream { endpoint_id })?;
                        let guest = hello.client_name.clone();
                        tasks.spawn(async move {
                            let (send, recv) = endpoint.ready().await?;
                            crate::files::serve(send, recv, guest).await
                        });
                    }
                    crate::FileAccess::Delegate(open) => {
                        let (endpoint_id, endpoint) = conn.register_data_endpoint().await?;
                        tx.send(HostMsg::FileStream { endpoint_id })?;
                        let (open, guest) = (open.clone(), hello.client_name.clone());
                        tasks.spawn(async move {
                            let (send, recv) = endpoint.ready().await?;
                            let unavailable = "nobody is signed in on this computer: files can be exchanged once someone is";
                            kessl_net::files::relay(send, recv, || open(guest.clone()), unavailable).await
                        });
                    }
                }
            }
            None => tracing::info!("guest {remote} asked for input, but input is disabled on this host"),
        }
    }

    let rate = hello.prefs.adaptive.then(|| RateController::new(streams.prefs.bitrate_kbps));
    let link = Link { quic, max_kbps, rate, prev: None, keyframe_requests: 0 };
    let result = control_loop(&mut streams, &tx, &mut rx, &conn, &mut tasks, &mut display_changes, link).await;
    tasks.abort_all();
    result
}

async fn control_loop(
    streams: &mut Streams,
    tx: &ControlSender<HostMsg>,
    rx: &mut control::ControlReceiver<ClientMsg>,
    conn: &kessl_net::kyproto::Connection,
    tasks: &mut JoinSet<Result<()>>,
    display_changes: &mut watch::Receiver<()>,
    mut link: Link,
) -> Result<()> {
    let mut tick = tokio::time::interval(crate::rate::TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = tick.tick() => {
                let sample = link.sample();
                if let Some(rate) = &mut link.rate
                    && let Some((kbps, why)) = rate.update(sample)
                {
                    match why {
                        Some(why) => tracing::info!("guest bitrate down to {} kbit/s ({}; {sample:?})", kbps, reason(why)),
                        None => tracing::debug!("guest bitrate up to {kbps} kbit/s"),
                    }
                    streams.set_bitrate(kbps);
                    let max_kbps = rate.ceiling_kbps();
                    tx.send(HostMsg::Bitrate { kbps, max_kbps, reason: why.map(|w| reason(w).to_string()) })?;
                }
            }
            // the context (and its sender) outlives every guest
            Ok(()) = display_changes.changed() => {
                let displays = streams.ctx.displays().iter().map(|d| d.to_info()).collect();
                tx.send(HostMsg::Displays { displays })?;
                streams.reconcile().await?;
            }
            msg = rx.recv() => match msg? {
                Some(ClientMsg::Ping { seq, client_time_us }) => tx.send(HostMsg::Pong { seq, client_time_us })?,
                Some(ClientMsg::RequestKeyframe { stream_id }) => {
                    link.keyframe_requests += 1;
                    if let Some(s) = streams.get(stream_id) {
                        s.pipeline.request_keyframe();
                    }
                }
                Some(ClientMsg::SetBitrate { kbps }) => {
                    let kbps = kbps.clamp(MIN_KBPS, link.max_kbps);
                    streams.prefs.bitrate_kbps = kbps;
                    let now = match &mut link.rate {
                        Some(rate) => {
                            rate.set_ceiling(kbps);
                            rate.current_kbps()
                        }
                        None => kbps,
                    };
                    streams.set_bitrate(now);
                    tx.send(HostMsg::Bitrate { kbps: now, max_kbps: kbps, reason: None })?;
                }
                Some(ClientMsg::SetDisplays { displays }) => streams.set(&displays).await?,
                Some(ClientMsg::Bye) | None => return Ok(()),
                Some(other) => tracing::debug!("unhandled {other:?}"),
            },
            Some(res) = tasks.join_next() => {
                match res {
                    Ok(Err(e)) => tracing::debug!("session task ended: {e:#}"),
                    Err(e) if e.is_panic() => bail!("session task panicked"),
                    _ => {}
                }
            }
            res = conn.closed() => return res.map_err(Into::into),
        }
    }
}

fn media(is_config: bool, is_key: bool, pts: u64, payload: Bytes) -> AVPacket {
    AVPacket::Media(MediaPacket {
        header: MediaPacketHeader { is_config, is_key, pts, size: payload.len() as u32 },
        payload,
    })
}

/// The Opus identification header (RFC 7845): stereo, no pre-skip, 48 kHz, no gain.
const OPUS_HEAD: [u8; 19] = *b"OpusHead\x01\x02\0\0\x80\xbb\0\0\0\0\0";

/// Forwards the computer's sound to one guest over a Kyber audio endpoint (QUIC datagrams +
/// RaptorQ). The codec packet gives the frame size: the guest's receiver counts the samples
/// of lost frames with it. It hands over no frame before a config packet: Opus needs none, but
/// without it guests hear nothing. (Guests that do not skip it get a packet Opus refuses.)
async fn send_audio(endpoint: AudioServerEndpoint, mut frames: mpsc::Receiver<Arc<AudioPacket>>) -> Result<()> {
    let mut send = endpoint.ready().await?;
    send.send(AVPacket::Codec(CodecPacket {
        header: CodecPacketHeader { codec: AudioCodec::Opus.kyber_id(), rotation: 0, frame_size: crate::audio::FRAME as u16 },
    }))
    .await?;
    send.send(media(true, false, 0, Bytes::from_static(&OPUS_HEAD))).await?;
    while let Some(p) = frames.recv().await {
        send.send(media(false, true, p.pts_us, p.data.clone())).await?;
    }
    Ok(())
}

/// Sends one display's frames to one guest. Frames are not queued behind video the link has
/// not carried yet: past [`BACKLOG`] of it waiting in QUIC's send buffer, frames are skipped
/// until it drains, and the stream resumes with a keyframe (late video is worse than none).
struct VideoSender {
    pipeline: Arc<VideoPipeline>,
    quic: kessl_net::quinn::Connection,
    /// This guest's bitrate now.
    kbps: Arc<AtomicU32>,
}

/// Video waiting to be sent, at most (as time at the current bitrate).
const BACKLOG: std::time::Duration = std::time::Duration::from_millis(100);

impl VideoSender {
    /// Bytes waiting in QUIC's send buffer, and the most allowed.
    fn backlog(&self) -> (usize, usize) {
        let queued = kessl_net::endpoint::DATAGRAM_SEND_BUFFER.saturating_sub(self.quic.datagram_send_buffer_space());
        let bytes_per_s = self.kbps.load(Ordering::Relaxed) as usize * 1000 / 8;
        let limit = (bytes_per_s as f64 * BACKLOG.as_secs_f64()) as usize;
        (queued, limit.max(64 * 1024))
    }

    async fn run(self, endpoint: VideoServerEndpoint, mut frames: mpsc::Receiver<Arc<VideoPacket>>) -> Result<()> {
        let mut send = endpoint.ready().await?;
        let codec = self.pipeline.codec;
        send.send(AVPacket::Codec(CodecPacket {
            header: CodecPacketHeader { codec: codec.kyber_id(), rotation: 0, frame_size: 0 },
        }))
        .await?;
        let mut skipping = false;
        let mut skipped = 0u32;
        while let Some(p) = frames.recv().await {
            let (queued, limit) = self.backlog();
            if skipping {
                if queued > limit / 2 {
                    skipped += 1;
                    continue;
                }
                if !p.keyframe {
                    self.pipeline.request_keyframe();
                    skipped += 1;
                    continue;
                }
                tracing::debug!("video resumes after {skipped} frames skipped (send buffer drained)");
                skipping = false;
            } else if queued > limit {
                tracing::debug!("video skips frames: {} KB waiting to be sent", queued / 1024);
                skipping = true;
                skipped = 1;
                continue;
            }
            if let Some(config) = &p.config {
                send.send(media(true, false, p.pts_us, config.clone())).await?;
            }
            send.send(media(false, p.keyframe, p.pts_us, p.payload.clone())).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_cap() {
        assert_eq!(max_video_kbps(None), MAX_KBPS);
        assert_eq!(max_video_kbps(Some(10_000)), 7_000);
        assert_eq!(max_video_kbps(Some(300)), MIN_KBPS);
        assert_eq!(mbps(10_000), "10 Mbit/s");
        assert_eq!(mbps(2_500), "2.5 Mbit/s");
    }

    /// The host's sound over a real (loopback) Kyber connection, to the guest's player.
    #[tokio::test(flavor = "multi_thread")]
    async fn sound_reaches_the_guest() {
        use kessl_client_core::audio::{AudioOutput, AudioRing};
        struct Player(Arc<Mutex<Option<Arc<AudioRing>>>>);
        impl AudioOutput for Player {
            fn start(&self, ring: Arc<AudioRing>) -> Result<Box<dyn Send>> {
                *self.0.lock() = Some(ring);
                Ok(Box::new(()))
            }
        }
        kessl_net::init();
        let dir = std::env::temp_dir().join(format!("kessl-audio-it-{}", std::process::id()));
        let identity = kessl_net::identity::HostIdentity::load_or_create(&dir, false).unwrap();
        let (server, _raw) =
            kessl_net::endpoint::server_endpoint("127.0.0.1:0".parse().unwrap(), identity.cert.clone(), identity.key()).unwrap();
        let link = kessl_proto::link::ShareLink {
            host: "127.0.0.1".into(),
            port: server.local_addr().unwrap().port(),
            token: identity.token.clone(),
            fingerprint: identity.fingerprint.clone(),
        };
        let token = identity.token.clone();
        let (id_tx, id_rx) = tokio::sync::oneshot::channel();
        let host = tokio::spawn(async move {
            let incoming = server.accept().await.unwrap();
            let (conn, _, _) = kessl_net::endpoint::accept_guest(incoming, |t| t == token).await.unwrap();
            let (id, endpoint) = conn.register_audio_endpoint(AudioProtocol::UnreliableFec).await.unwrap();
            let _ = id_tx.send(id);
            let (frames, rx) = mpsc::channel(20);
            let sending = tokio::spawn(send_audio(endpoint, rx));
            // 200 frames of a tone, 10 ms each
            let mut encoder = crate::audio::Encoder::new().unwrap();
            for n in 0..200usize {
                let pcm: Vec<f32> = (0..crate::audio::FRAME)
                    .flat_map(|i| [((n * crate::audio::FRAME + i) as f32 * 0.0576).sin() * 0.5; 2])
                    .collect();
                let data = encoder.encode(&pcm).unwrap();
                if frames.send(Arc::new(AudioPacket { pts_us: n as u64 * 10_000, data })).await.is_err() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            sending.abort();
        });
        let cc = kessl_net::endpoint::connect(&link).await.unwrap();
        let endpoint = cc.conn.connect_audio_endpoint(id_rx.await.unwrap(), AudioProtocol::UnreliableFec).unwrap();
        let ring = Arc::new(Mutex::new(None));
        let guest = tokio::spawn(kessl_client_core::audio::recv_audio(endpoint, Arc::new(Player(ring.clone()))));
        let mut peak = 0f32;
        for _ in 0..300 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            let mut out = vec![0f32; 960];
            if let Some(ring) = ring.lock().as_ref() {
                ring.pull(&mut out);
            }
            peak = out.iter().fold(peak, |m, v| m.max(v.abs()));
        }
        guest.abort();
        host.abort();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(peak > 0.3, "the guest hears nothing (peak {peak})");
    }
}
