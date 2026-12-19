//! MediaCodec decoding straight onto the app's Surface: one thread per stream. Frames are
//! released to the Surface as soon as the decoder returns them, without waiting for their
//! presentation time (the lowest latency).

use crate::nal;
use anyhow::{Context, Result, bail};
use crossbeam_channel::{Receiver, RecvTimeoutError};
use ndk::media::media_codec::{
    DequeuedInputBufferResult, DequeuedOutputBufferInfoResult, MediaCodec, MediaCodecDirection,
};
use ndk::media::media_format::MediaFormat;
use ndk::native_window::NativeWindow;
use kessl_client_core::session::VideoAu;
use kessl_client_core::stats::Stats;
use kessl_net::control::ControlSender;
use kessl_proto::media::VideoCodec;
use kessl_proto::msg::{ClientMsg, VideoStreamInfo};
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Frames waiting for the decoder: more than this (half a second at 60 fps), it cannot keep up.
/// Drop them and restart from a keyframe rather than lag further and further behind.
const MAX_BACKLOG: usize = 30;

pub fn mime(codec: VideoCodec) -> &'static str {
    match codec {
        VideoCodec::H264 => "video/avc",
        VideoCodec::Hevc => "video/hevc",
    }
}

/// What the decoder thread reports to the app.
pub trait Report: Send + 'static {
    /// The decoder is configured: its name (such as `OMX.realtek.video.decoder`).
    fn started(&self, name: &str);
    /// It failed: the stream shows no more.
    fn failed(&self, error: &anyhow::Error);
}

pub struct Decoder {
    pub stream_id: u8,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Decoder {
    pub fn start(
        info: VideoStreamInfo,
        frames: Receiver<VideoAu>,
        stats: Arc<Stats>,
        window: NativeWindow,
        control: ControlSender<ClientMsg>,
        report: impl Report,
    ) -> Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let stream_id = info.stream_id;
        let thread = {
            let stop = stop.clone();
            std::thread::Builder::new().name(format!("kessl-decode-{stream_id}")).spawn(move || {
                if let Err(e) = run(&info, &frames, &stats, &window, &control, &report, &stop) {
                    tracing::error!("stream {stream_id}: decoder failed: {e:#}");
                    report.failed(&e);
                }
            })?
        };
        Ok(Self { stream_id, stop, thread: Some(thread) })
    }
}

impl Drop for Decoder {
    /// Stops and releases the decoder (it must let go of the Surface before the app destroys it).
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Waits for a keyframe with parameter sets (`None`: stopped).
fn first_keyframe(
    info: &VideoStreamInfo,
    frames: &Receiver<VideoAu>,
    stop: &AtomicBool,
) -> Option<(VideoAu, nal::Config)> {
    while !stop.load(Relaxed) {
        match frames.recv_timeout(Duration::from_millis(100)) {
            Ok(au) if au.keyframe => match nal::config(info.codec, &au.data) {
                Some(cfg) => return Some((au, cfg)),
                None => tracing::warn!("keyframe without parameter sets, waiting for another"),
            },
            Ok(_) => {}
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return None,
        }
    }
    None
}

fn run(
    info: &VideoStreamInfo,
    frames: &Receiver<VideoAu>,
    stats: &Stats,
    window: &NativeWindow,
    control: &ControlSender<ClientMsg>,
    report: &impl Report,
    stop: &AtomicBool,
) -> Result<()> {
    let Some((first, cfg)) = first_keyframe(info, frames, stop) else { return Ok(()) };
    // Android 11+ has a low-latency mode, but where the decoder has none, asking for it makes
    // configure fail (Realtek TV chips): then without it
    let codec = match open(info, &cfg, window, true) {
        Ok(codec) => codec,
        Err(e) => {
            tracing::info!("no low-latency mode ({e:#}), configuring the decoder without it");
            open(info, &cfg, window, false)?
        }
    };
    let name = codec.name().unwrap_or_else(|_| "?".into());
    tracing::info!("stream {}: {name} decodes {} {}x{}", info.stream_id, mime(info.codec), info.width, info.height);
    report.started(&name);

    let result = decode_loop(&codec, first, frames, stats, control, info.stream_id, stop);
    let _ = codec.stop();
    result
}

/// A started decoder for the stream, drawing on `window`.
fn open(info: &VideoStreamInfo, cfg: &nal::Config, window: &NativeWindow, low_latency: bool) -> Result<MediaCodec> {
    let mime = mime(info.codec);
    let codec = MediaCodec::from_decoder_type(mime).with_context(|| format!("no {mime} decoder"))?;
    let mut format = MediaFormat::new();
    format.set_str("mime", mime);
    format.set_i32("width", info.width as i32);
    format.set_i32("height", info.height as i32);
    format.set_buffer("csd-0", &cfg.csd0);
    if !cfg.csd1.is_empty() {
        format.set_buffer("csd-1", &cfg.csd1);
    }
    // keyframes can be large at high bitrates
    format.set_i32("max-input-size", (info.width * info.height * 3 / 2).max(1 << 20) as i32);
    if low_latency {
        format.set_i32("low-latency", 1);
    }
    // real time
    format.set_i32("priority", 0);
    codec.configure(&format, Some(window), MediaCodecDirection::Decoder).context("configure")?;
    codec.start().context("start")?;
    Ok(codec)
}

fn decode_loop(
    codec: &MediaCodec,
    first: VideoAu,
    frames: &Receiver<VideoAu>,
    stats: &Stats,
    control: &ControlSender<ClientMsg>,
    stream_id: u8,
    stop: &AtomicBool,
) -> Result<()> {
    // frames in the decoder: (pts, when it went in)
    let mut inside: VecDeque<(u64, Instant)> = VecDeque::new();
    let mut pending = Some(first);
    let mut skipping = false;
    while !stop.load(Relaxed) {
        let au = match pending.take() {
            Some(au) => Some(au),
            // frames inside: come back soon to collect them; otherwise just wait for the next
            None => match frames.recv_timeout(Duration::from_millis(if inside.is_empty() { 50 } else { 1 })) {
                Ok(au) => Some(au),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => return Ok(()),
            },
        };
        if let Some(au) = au {
            if frames.len() > MAX_BACKLOG && !skipping {
                tracing::warn!("stream {stream_id}: decoder {} frames behind, skipping to a keyframe", frames.len());
                skipping = true;
                let _ = control.send(ClientMsg::RequestKeyframe { stream_id });
                stats.keyframe_requests.fetch_add(1, Relaxed);
            }
            if skipping && au.keyframe {
                skipping = false;
            }
            if !skipping {
                queue(codec, &au, &mut inside, stats, stop)?;
            }
        }
        drain(codec, &mut inside, stats)?;
    }
    Ok(())
}

/// Feeds one access unit (waits for a free input buffer, collecting output meanwhile).
fn queue(codec: &MediaCodec, au: &VideoAu, inside: &mut VecDeque<(u64, Instant)>, stats: &Stats, stop: &AtomicBool) -> Result<()> {
    let waiting = Instant::now();
    loop {
        match codec.dequeue_input_buffer(Duration::from_millis(5)).context("dequeue input")? {
            DequeuedInputBufferResult::Buffer(mut buf) => {
                let dst = buf.buffer_mut();
                if dst.len() < au.data.len() {
                    bail!("frame of {} bytes, decoder input buffers hold {}", au.data.len(), dst.len());
                }
                for (d, s) in dst.iter_mut().zip(&au.data) {
                    d.write(*s);
                }
                codec.queue_input_buffer(buf, 0, au.data.len(), au.pts_us, 0).context("queue input")?;
                inside.push_back((au.pts_us, Instant::now()));
                if inside.len() > 64 {
                    inside.pop_front(); // the decoder dropped some: do not grow forever
                }
                return Ok(());
            }
            DequeuedInputBufferResult::TryAgainLater => {
                drain(codec, inside, stats)?;
                if stop.load(Relaxed) {
                    return Ok(());
                }
                if waiting.elapsed() > Duration::from_secs(2) {
                    bail!("the decoder takes no more input");
                }
            }
        }
    }
}

/// Shows every decoded frame now.
fn drain(codec: &MediaCodec, inside: &mut VecDeque<(u64, Instant)>, stats: &Stats) -> Result<()> {
    loop {
        match codec.dequeue_output_buffer(Duration::ZERO).context("dequeue output")? {
            DequeuedOutputBufferInfoResult::Buffer(buf) => {
                let pts = buf.info().presentation_time_us() as u64;
                // the frame and those before it (dropped by the decoder) left
                if let Some(i) = inside.iter().position(|(p, _)| *p == pts) {
                    let (_, t) = inside[i];
                    inside.drain(..=i);
                    stats.frames_decoded.fetch_add(1, Relaxed);
                    stats.decode_us_total.fetch_add(t.elapsed().as_micros() as u64, Relaxed);
                }
                codec.release_output_buffer(buf, true).context("release output")?;
                stats.frames_presented.fetch_add(1, Relaxed);
            }
            DequeuedOutputBufferInfoResult::TryAgainLater => return Ok(()),
            DequeuedOutputBufferInfoResult::OutputFormatChanged => {
                tracing::info!("decoder output format: {:?}", codec.output_format().to_string());
            }
            DequeuedOutputBufferInfoResult::OutputBuffersChanged => {}
        }
    }
}
