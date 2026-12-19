//! Per-display video pipeline: capture → encode, on one high-priority thread. Encoded frames
//! are fanned out to every subscribed guest (encode once, send N times).
//!
//! Windows ([`win`]): DXGI capture → D3D11 NV12 conversion → hardware encoder, on the GPU.
//! Linux ([`linux`]): X11 or screen-cast portal capture → FFmpeg encoder.

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use parking_lot::Mutex;
use kessl_media::capture::PointerShape;
use kessl_media::display::Display;
use kessl_media::encoder::EncodedFrame;
use kessl_proto::media::{FrameHeader, VideoCodec};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod win;
#[cfg(target_os = "linux")]
use linux::capture_loop;
#[cfg(windows)]
use win::capture_loop;

/// One encoded access unit, ready for kyproto.
pub struct VideoPacket {
    /// Parameter sets, sent as a kyproto config packet before keyframes.
    pub config: Option<Bytes>,
    /// [`FrameHeader`] + Annex B frame data.
    pub payload: Bytes,
    pub keyframe: bool,
    pub pts_us: u64,
}

/// Host pointer change on a streamed display: its shape or visibility, or (with
/// `moved_only`) just its position, for clients that draw the pointer where the host has it
/// (TVs) rather than where their own mouse is.
pub struct CursorEvent {
    pub display_id: u32,
    /// Hidden by an application (games): the client should switch to relative mouse mode.
    pub hidden: bool,
    /// Top left of the pointer shape, relative to the display.
    pub x: i32,
    pub y: i32,
    pub shape: Arc<PointerShape>,
    /// Only the position changed.
    pub moved_only: bool,
}

pub type CursorSink = Arc<dyn Fn(CursorEvent) + Send + Sync>;

#[derive(Clone)]
pub struct PipelineConfig {
    pub codec: VideoCodec,
    pub fps: u32,
    pub bitrate_bps: u32,
    /// Synthetic moving pattern instead of the desktop (tests, privacy).
    pub test_pattern: bool,
    /// Pointer changes seen by the capture (Windows; kynput reports them on Linux).
    #[cfg_attr(not(windows), allow(dead_code))]
    pub cursor_sink: Option<CursorSink>,
}

struct Subscriber {
    id: u64,
    tx: mpsc::Sender<Arc<VideoPacket>>,
    waiting_keyframe: bool,
    /// What this guest's link carries (adaptive bitrate): the encoder runs at the lowest.
    bitrate_bps: u32,
}

struct Shared {
    codec: VideoCodec,
    subscribers: Mutex<Vec<Subscriber>>,
    keyframe_requested: AtomicBool,
    bitrate_bps: AtomicU32,
    stop: AtomicBool,
    frame_number: AtomicU32,
    next_subscriber: AtomicU64,
    last_config: Mutex<Option<Bytes>>,
}

pub struct VideoPipeline {
    /// The display as it was when the pipeline started (a new layout needs a new pipeline).
    pub display: Display,
    pub codec: VideoCodec,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl Shared {
    /// One encode for every guest: at the bitrate of the slowest link.
    fn apply_bitrate(&self, subs: &[Subscriber]) {
        if let Some(min) = subs.iter().map(|s| s.bitrate_bps).min() {
            self.bitrate_bps.store(min, Ordering::Relaxed);
        }
    }
}

impl VideoPipeline {
    pub fn start(display: &Display, cfg: PipelineConfig) -> Result<Self> {
        let shared = Arc::new(Shared {
            codec: cfg.codec,
            subscribers: Mutex::new(Vec::new()),
            keyframe_requested: AtomicBool::new(true),
            bitrate_bps: AtomicU32::new(cfg.bitrate_bps),
            stop: AtomicBool::new(false),
            frame_number: AtomicU32::new(0),
            next_subscriber: AtomicU64::new(1),
            last_config: Mutex::new(None),
        });
        let (init_tx, init_rx) = std::sync::mpsc::channel::<Result<(u32, u32)>>();
        let display2 = display.clone();
        let shared2 = shared.clone();
        let (codec, fps) = (cfg.codec, cfg.fps);
        let thread = std::thread::Builder::new()
            .name(format!("kessl-video-{}", display.id))
            .spawn(move || {
                #[cfg(windows)]
                kessl_media::mf::com_init_thread();
                kessl_media::boost_thread_priority("Capture");
                if let Err(e) = capture_loop(&display2, cfg, &shared2, &init_tx) {
                    tracing::error!("video pipeline for display {} failed: {e:#}", display2.id);
                    let _ = init_tx.send(Err(e));
                }
            })?;
        let (width, height) = match init_rx.recv_timeout(Duration::from_secs(10)) {
            Ok(started) => started?,
            Err(e) => {
                // Left running, a late pipeline streamed to nobody and kept the display's
                // duplication: the next guest's could not start ("DuplicateOutput failed").
                shared.stop.store(true, Ordering::Relaxed);
                let deadline = Instant::now() + Duration::from_secs(5);
                while !thread.is_finished() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(50));
                }
                if thread.is_finished() {
                    let _ = thread.join();
                } else {
                    let display_id = display.id;
                    tracing::warn!("video pipeline for display {display_id} still starting: it stops when it can");
                }
                return Err(e).context("video pipeline did not start");
            }
        };
        Ok(Self {
            display: display.clone(),
            codec,
            width,
            height,
            fps,
            shared,
            thread: Some(thread),
        })
    }

    /// Subscribes to encoded frames at `bitrate_bps` at most; delivery starts at the next
    /// keyframe.
    pub fn subscribe(&self, bitrate_bps: u32) -> (u64, mpsc::Receiver<Arc<VideoPacket>>) {
        let (tx, rx) = mpsc::channel(8);
        let id = self.shared.next_subscriber.fetch_add(1, Ordering::Relaxed);
        let mut subs = self.shared.subscribers.lock();
        subs.push(Subscriber { id, tx, waiting_keyframe: true, bitrate_bps });
        self.shared.apply_bitrate(&subs);
        drop(subs);
        self.request_keyframe();
        (id, rx)
    }

    pub fn unsubscribe(&self, id: u64) {
        let mut subs = self.shared.subscribers.lock();
        subs.retain(|s| s.id != id);
        self.shared.apply_bitrate(&subs);
    }

    /// The bitrate one guest's link carries now.
    pub fn set_subscriber_bitrate(&self, id: u64, bps: u32) {
        let mut subs = self.shared.subscribers.lock();
        if let Some(s) = subs.iter_mut().find(|s| s.id == id) {
            s.bitrate_bps = bps;
        }
        self.shared.apply_bitrate(&subs);
    }

    pub fn subscriber_count(&self) -> usize {
        self.shared.subscribers.lock().len()
    }

    pub fn request_keyframe(&self) {
        self.shared.keyframe_requested.store(true, Ordering::Relaxed);
    }

}

impl Drop for VideoPipeline {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Least time between two restarts of an encoder that cannot change bitrate in place.
const RESTART_INTERVAL: Duration = Duration::from_millis(900);

/// Least time between two forced keyframes.
const KEYFRAME_INTERVAL: Duration = Duration::from_millis(400);

/// Encoder output (runs on the encoder event thread): split, frame, fan out.
fn distribute(shared: &Arc<Shared>, frame: EncodedFrame) {
    let split = kessl_media::nal::split(shared.codec, &frame.data);
    let keyframe = split.keyframe || frame.keyframe;
    let config = match split.config {
        Some(c) => {
            let c = Bytes::from(c);
            *shared.last_config.lock() = Some(c.clone());
            Some(c)
        }
        None if keyframe => shared.last_config.lock().clone(),
        None => None,
    };
    let frame_number = shared.frame_number.fetch_add(1, Ordering::Relaxed);
    let mut payload = Vec::with_capacity(FrameHeader::SIZE + split.frame.len());
    FrameHeader {
        frame_number,
        encode_us: frame.encode_us.min(u16::MAX as u32) as u16,
        flags: 0,
    }
    .write(&mut payload);
    payload.extend_from_slice(&split.frame);
    let packet = Arc::new(VideoPacket { config, payload: payload.into(), keyframe, pts_us: frame.pts_us });

    let mut need_key = false;
    let mut subs = shared.subscribers.lock();
    subs.retain(|s| !s.tx.is_closed());
    for s in subs.iter_mut() {
        if s.waiting_keyframe && !keyframe {
            need_key = true;
            continue;
        }
        if s.tx.try_send(packet.clone()).is_ok() {
            s.waiting_keyframe = false;
        } else {
            // guest too slow: skip until a keyframe instead of queueing (latency)
            s.waiting_keyframe = true;
            need_key = true;
        }
    }
    if need_key {
        shared.keyframe_requested.store(true, Ordering::Relaxed);
    }
}

/// Moving test pattern (colour bars, sweeping block, frame counter), drawn in memory as
/// `0xAARRGGBB` pixels (BGRA bytes). `KESSL_TEST_NOISE=1` adds a band of noise, new every
/// frame: the encoder then reaches its bitrate (network tests).
struct PatternPixels {
    width: u32,
    height: u32,
    pixels: Vec<u32>,
    frame: u32,
    noise: Option<u64>,
}

impl PatternPixels {
    fn new(width: u32, height: u32) -> Result<Self> {
        if width < 400 || height < 64 {
            bail!("bad pattern size {width}x{height}");
        }
        let noise = std::env::var_os("KESSL_TEST_NOISE").is_some_and(|v| v == "1").then_some(0x9E37_79B9_7F4A_7C15);
        if noise.is_some() {
            tracing::warn!("KESSL_TEST_NOISE: the test pattern has a noise band (loads the encoder)");
        }
        Ok(Self { width, height, pixels: vec![0; (width * height) as usize], frame: 0, noise })
    }

    /// Draws the next image.
    fn render(&mut self) -> &[u32] {
        const BARS: [u32; 8] = [
            0xFFFFFF, 0xFFFF00, 0x00FFFF, 0x00FF00, 0xFF00FF, 0xFF0000, 0x0000FF, 0x101010,
        ];
        let (w, h) = (self.width as usize, self.height as usize);
        let bar_w = w / BARS.len();
        let offset = (self.frame as usize * 4) % w;
        for y in 0..h {
            let row = &mut self.pixels[y * w..(y + 1) * w];
            for (x, px) in row.iter_mut().enumerate() {
                let bx = ((x + offset) / bar_w.max(1)) % BARS.len();
                *px = 0xFF00_0000 | if y < h * 2 / 3 { BARS[bx] } else { ((x * 255 / w) as u32) * 0x010101 };
            }
        }
        // sweeping white block
        let bs = h / 8;
        let bx = (self.frame as usize * 8) % (w - bs);
        for y in h / 2..(h / 2 + bs).min(h) {
            self.pixels[y * w + bx..y * w + bx + bs].fill(0xFFFF_FFFF);
        }
        if let Some(state) = &mut self.noise {
            // xorshift over the bottom third
            for px in &mut self.pixels[w * h * 2 / 3..] {
                *state ^= *state << 13;
                *state ^= *state >> 7;
                *state ^= *state << 17;
                // faint (±16 around grey): the encoder's quantizer can still flatten it, so it
                // meets low bitrates too, while high ones spend everything on detail
                let n = *state as u32 & 0x001F_1F1F;
                *px = 0xFF70_7070 + n;
            }
        }
        // frame counter as 16 binary cells
        for bit in 0..16 {
            let on = self.frame >> (15 - bit) & 1 == 1;
            let cx = 16 + bit * 24;
            for y in 16..40 {
                self.pixels[y * w + cx..y * w + cx + 20].fill(if on { 0xFFFF_FFFF } else { 0xFF00_0000 });
            }
        }
        self.frame = self.frame.wrapping_add(1);
        &self.pixels
    }
}
