//! Render thread (one per stream window): decode (DXVA) → video processor (NV12→BGRA,
//! scaling, letterbox) → overlay (egui) → flip-model swapchain presented immediately
//! (tearing allowed: lowest latency).

use crate::controller::Action;
use crate::overlay::{Overlay, Status};
use kessl_client_core::session::VideoAu;
use kessl_client_core::stats::{History, Snapshot, Stats};
use crate::viewer::{ViewerShared, letterbox};
use anyhow::Result;
use crossbeam_channel::{Receiver, select};
use kessl_media::convert::{Conversion, VideoProcessor};
use kessl_media::d3d::D3D;
use kessl_media::decoder::{DecodedFrame, Decoder};
use kessl_net::control::ControlSender;
use kessl_proto::msg::{ClientMsg, VideoStreamInfo};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::HWND;
use windows::Win32::Graphics::Direct3D11::ID3D11Texture2D;
use windows::Win32::Graphics::Dxgi::Common::*;
use windows::Win32::Graphics::Dxgi::*;
use windows::core::Interface;

/// Controller / window → render thread.
pub enum RenderCmd {
    /// Show this stream.
    Attach { info: VideoStreamInfo, frames: Receiver<VideoAu>, stats: Arc<Stats> },
    /// The stream ended (the window waits for another one).
    Detach,
    /// The host cannot stream the wanted display.
    Error(String),
    Toast(String),
    /// Session state shown by the overlay changed (the host's displays).
    Refresh,
    ToggleMenu,
    /// Start recording what this window shows to this file, or stop (None).
    Record(Option<std::path::PathBuf>),
    /// Overlay input is waiting.
    Wake,
}

pub fn spawn(
    shared: Arc<ViewerShared>,
    cmds: Receiver<RenderCmd>,
    control: ControlSender<ClientMsg>,
) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name("kessl-render".into())
        .spawn(move || {
            kessl_media::mf::com_init_thread();
            kessl_media::boost_thread_priority("Playback");
            if let Err(e) = run(&shared, &cmds, &control) {
                tracing::error!("render thread failed: {e:#}");
                shared.ui.act(shared.id, Action::RenderFailed(format!("{e:#}")));
            }
        })
        .expect("spawn render thread")
}

/// The stream a window shows.
struct Active {
    info: VideoStreamInfo,
    frames: Receiver<VideoAu>,
    stats: Arc<Stats>,
    decoder: Decoder,
    prev: Snapshot,
    last_sample: Instant,
    last_kf_request: Instant,
}

/// A recording of what a window shows: it follows the window from stream to stream (a new
/// stream, another display or size, starts a new file).
struct Recording {
    path: std::path::PathBuf,
    /// The file of the current stream; the first one is `path`, then `path (2)`...
    file: Option<kessl_media::record::Recorder>,
    parts: u32,
}

impl Recording {
    /// The next file, for this stream.
    fn open(&mut self, info: &VideoStreamInfo, control: &ControlSender<ClientMsg>) -> Result<()> {
        self.parts += 1;
        let path = if self.parts == 1 {
            self.path.clone()
        } else {
            let stem = self.path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
            self.path.with_file_name(format!("{stem} ({}).mp4", self.parts))
        };
        self.file = Some(kessl_media::record::Recorder::create(&path, info.codec, info.width, info.height, info.fps)?);
        // the file starts at a keyframe: ask for one now rather than waiting
        let _ = control.send(ClientMsg::RequestKeyframe { stream_id: info.stream_id });
        Ok(())
    }

    /// Completes the current file; what to say about it.
    fn close(&mut self) -> Option<String> {
        let file = self.file.take()?;
        Some(match file.finish() {
            Ok(path) => format!("Recording saved: {}", path.display()),
            Err(e) => format!("Recording: {e:#}"),
        })
    }

    fn write(&mut self, au: &VideoAu) -> Option<String> {
        let file = self.file.as_mut()?;
        match file.write(&au.data, au.pts_us, au.keyframe) {
            Ok(_) => None,
            Err(e) => {
                tracing::warn!("recording failed: {e:#}");
                let path = file.path().display().to_string();
                self.file = None; // the sink writer gave up: what was written is lost
                Some(format!("Recording stopped ({path}): {e}"))
            }
        }
    }
}

/// The window closed or the session ended while recording: the file is still completed.
impl Drop for Recording {
    fn drop(&mut self) {
        if let Some(said) = self.close() {
            tracing::info!("{said}");
        }
    }
}

impl Active {
    fn decode(&mut self, au: VideoAu, control: &ControlSender<ClientMsg>) -> Option<DecodedFrame> {
        let t = Instant::now();
        match self.decoder.decode(&au.data, au.pts_us, au.keyframe) {
            Ok(Some(frame)) => {
                self.stats.frames_decoded.fetch_add(1, Relaxed);
                self.stats.decode_us_total.fetch_add(t.elapsed().as_micros() as u64, Relaxed);
                Some(frame)
            }
            Ok(None) => None,
            Err(e) => {
                tracing::warn!("decode error: {e:#}");
                if self.last_kf_request.elapsed() > Duration::from_millis(200) {
                    let _ = control.send(ClientMsg::RequestKeyframe { stream_id: self.info.stream_id });
                    self.last_kf_request = Instant::now();
                }
                None
            }
        }
    }
}

fn run(shared: &Arc<ViewerShared>, cmds: &Receiver<RenderCmd>, control: &ControlSender<ClientMsg>) -> Result<()> {
    let d3d = D3D::new(None)?;
    let mut presenter = Presenter::new(&d3d, shared.hwnd(), shared.stream_size(), shared.id)?;
    let mut overlay = Overlay::new(&d3d.device, shared.clone())?;
    let mut active: Option<Active> = None;
    let mut last: Option<DecodedFrame> = None;
    let mut history = History::default();
    let mut error: Option<String> = None;
    let mut recording: Option<Recording> = None;
    let never = crossbeam_channel::never();

    while !shared.closed.load(Relaxed) {
        let now = Instant::now();
        let wait = overlay
            .deadline()
            .map_or(Duration::from_millis(250), |d| d.saturating_duration_since(now))
            .min(Duration::from_millis(250));
        let frames = active.as_ref().map_or(&never, |a| &a.frames);
        let mut new_frame = false;
        let mut cmd = None;
        select! {
            recv(cmds) -> c => match c {
                Ok(c) => cmd = Some(c),
                Err(_) => break,
            },
            recv(frames) -> au => match au {
                Ok(au) => {
                    if let Some(t) = recording.as_mut().and_then(|r| r.write(&au)) {
                        overlay.toast(t);
                    }
                    if let Some(f) = active.as_mut().and_then(|a| a.decode(au, control)) {
                        last = Some(f);
                        new_frame = true;
                    }
                }
                Err(_) => active = None, // the stream's network task ended
            },
            default(wait) => {}
        }
        // more commands may be queued (they are cheap): handle them all
        for c in cmd.into_iter().chain(std::iter::from_fn(|| cmds.try_recv().ok())) {
            match c {
                RenderCmd::Attach { info, frames, stats } => {
                    if let Some(r) = recording.as_mut() {
                        if let Some(t) = r.close() {
                            overlay.toast(t);
                        }
                        if let Err(e) = r.open(&info, control) {
                            overlay.toast(format!("Recording stopped: {e:#}"));
                            recording = None;
                            shared.recording.store(false, Relaxed);
                        }
                    }
                    match Decoder::new(&d3d, info.codec, info.width, info.height, info.fps) {
                        Ok(decoder) => {
                            presenter.set_source((info.width, info.height));
                            history.clear();
                            error = None;
                            last = None;
                            let prev = stats.snapshot();
                            active = Some(Active {
                                info,
                                frames,
                                stats,
                                decoder,
                                prev,
                                last_sample: Instant::now(),
                                last_kf_request: Instant::now() - Duration::from_secs(1),
                            });
                        }
                        Err(e) => {
                            tracing::error!("cannot decode stream {}: {e:#}", info.stream_id);
                            error = Some(format!("Cannot decode this stream: {e}"));
                        }
                    }
                    overlay.invalidate();
                }
                RenderCmd::Detach => {
                    if let Some(t) = recording.as_mut().and_then(|r| r.close()) {
                        overlay.toast(t);
                    }
                    active = None;
                    last = None;
                    overlay.invalidate();
                }
                RenderCmd::Error(e) => {
                    error = Some(e);
                    overlay.invalidate();
                }
                RenderCmd::Toast(t) => overlay.toast(t),
                RenderCmd::Refresh => overlay.invalidate(),
                RenderCmd::ToggleMenu => overlay.toggle_menu(),
                RenderCmd::Record(Some(path)) if recording.is_none() => {
                    let mut r = Recording { path, file: None, parts: 0 };
                    let opened = match &active {
                        Some(a) => r.open(&a.info, control).map(|_| true),
                        None => Ok(false), // starts with the next stream
                    };
                    match opened {
                        Ok(_) => {
                            overlay.toast(format!("Recording to {}", r.path.display()));
                            recording = Some(r);
                            shared.recording.store(true, Relaxed);
                        }
                        Err(e) => overlay.toast(format!("Cannot record: {e:#}")),
                    }
                    overlay.invalidate();
                }
                RenderCmd::Record(Some(_)) => {}
                RenderCmd::Record(None) => {
                    if let Some(t) = recording.take().and_then(|mut r| r.close()) {
                        overlay.toast(t);
                    }
                    shared.recording.store(false, Relaxed);
                    overlay.invalidate();
                }
                RenderCmd::Wake => {}
            }
        }
        // decode everything queued; present only the newest frame (outdated ones are skipped)
        if let Some(a) = active.as_mut() {
            while let Ok(au) = a.frames.try_recv() {
                // every frame goes to the recording too (one missing breaks those after it)
                if let Some(t) = recording.as_mut().and_then(|r| r.write(&au)) {
                    overlay.toast(t);
                }
                if let Some(f) = a.decode(au, control) {
                    last = Some(f);
                    new_frame = true;
                }
            }
            if a.last_sample.elapsed() >= Duration::from_secs(1) {
                let now = a.stats.snapshot();
                let secs = a.last_sample.elapsed().as_secs_f64();
                let sample = Stats::sample(&a.prev, &now, secs, shared.ui.rtt_us.load(Relaxed));
                tracing::debug!("stream {}: {}", a.info.stream_id, sample.summary());
                history.push(sample);
                a.prev = now;
                a.last_sample = Instant::now();
                if overlay.shows_metrics() {
                    overlay.invalidate();
                }
            }
        }

        let size = shared.size();
        let message = match (&active, &last, &error) {
            (_, _, Some(e)) => Some(e.clone()),
            (Some(_), Some(_), None) => None,
            _ => Some(format!("Waiting for {}…", shared.ui.display_name(shared.wanted.load(Relaxed)))),
        };
        let status = Status { stream: active.as_ref().map(|a| &a.info), history: &history, message: message.as_deref() };
        let overlay_changed = overlay.update(size, &status);
        if new_frame || overlay_changed || presenter.size != size {
            presenter.present(last.as_ref(), size, &mut overlay)?;
            if new_frame && let Some(a) = &active {
                a.stats.frames_presented.fetch_add(1, Relaxed);
            }
        }
    }
    Ok(())
}

struct Presenter {
    d3d: D3D,
    swapchain: IDXGISwapChain1,
    tearing: bool,
    size: (u32, u32),
    source: (u32, u32),
    vp: Option<VideoProcessor>,
    presented: u64,
    /// Window id (names frame dumps).
    id: usize,
}

impl Presenter {
    fn new(d3d: &D3D, hwnd: HWND, source: (u32, u32), id: usize) -> Result<Self> {
        unsafe {
            let factory: IDXGIFactory2 = d3d.adapter.GetParent()?;
            let tearing = factory
                .cast::<IDXGIFactory5>()
                .map(|f5| {
                    let mut allow = windows::core::BOOL(0);
                    f5.CheckFeatureSupport(
                        DXGI_FEATURE_PRESENT_ALLOW_TEARING,
                        &mut allow as *mut _ as *mut _,
                        size_of_val(&allow) as u32,
                    )
                    .is_ok()
                        && allow.as_bool()
                })
                .unwrap_or(false);
            let desc = DXGI_SWAP_CHAIN_DESC1 {
                Width: 0,
                Height: 0,
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                Stereo: false.into(),
                SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
                BufferUsage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
                BufferCount: 2,
                Scaling: DXGI_SCALING_STRETCH,
                SwapEffect: DXGI_SWAP_EFFECT_FLIP_DISCARD,
                AlphaMode: DXGI_ALPHA_MODE_IGNORE,
                Flags: if tearing { DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING.0 as u32 } else { 0 },
            };
            let swapchain = factory.CreateSwapChainForHwnd(&d3d.device, hwnd, &desc, None, None)?;
            let _ = factory.MakeWindowAssociation(hwnd, DXGI_MWA_NO_ALT_ENTER);
            let sd = swapchain.GetDesc1()?;
            tracing::info!("presenter: flip-discard swapchain {}x{}, tearing {}", sd.Width, sd.Height, tearing);
            Ok(Self { d3d: d3d.clone(), swapchain, tearing, size: (sd.Width, sd.Height), source, vp: None, presented: 0, id })
        }
    }

    /// A new stream size: the video processor is rebuilt for it.
    fn set_source(&mut self, source: (u32, u32)) {
        if source != self.source {
            self.source = source;
            self.vp = None;
        }
    }

    /// Presents `frame` (black without one) with the overlay on top.
    fn present(&mut self, frame: Option<&DecodedFrame>, window: (u32, u32), overlay: &mut Overlay) -> Result<()> {
        if window != self.size && window.0 > 0 && window.1 > 0 {
            self.vp = None; // drop views on the old buffers before resizing
            unsafe {
                self.swapchain.ResizeBuffers(
                    0,
                    window.0,
                    window.1,
                    DXGI_FORMAT_UNKNOWN,
                    DXGI_SWAP_CHAIN_FLAG(if self.tearing { DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING.0 } else { 0 }),
                )?;
            }
            self.size = window;
        }
        let backbuffer: ID3D11Texture2D = unsafe { self.swapchain.GetBuffer(0)? };
        match frame {
            Some(frame) => {
                if self.vp.is_none() {
                    self.vp = Some(VideoProcessor::new(&self.d3d, self.source, self.size, 60, Conversion::YuvToRgb)?);
                }
                let dest = letterbox(self.source, self.size);
                self.vp.as_mut().unwrap().blt(&frame.texture, frame.subresource, &backbuffer, Some(dest))?;
            }
            None => unsafe {
                let mut rtv = None;
                self.d3d.device.CreateRenderTargetView(&backbuffer, None, Some(&mut rtv))?;
                self.d3d.context.ClearRenderTargetView(rtv.as_ref().unwrap(), &[0.0, 0.0, 0.0, 1.0]);
            },
        }
        overlay.paint(&backbuffer, self.size)?;
        self.presented += 1;
        if self.presented == 120
            && let Ok(mut path) = std::env::var("KESSL_DUMP_FRAME")
        {
            if self.id > 0 {
                path = format!("{path}.{}.bmp", self.id);
            }
            match kessl_ui::debug::dump_bmp(&self.d3d.device, &self.d3d.context, &backbuffer, &path) {
                Ok(()) => tracing::info!("dumped presented frame to {path}"),
                Err(e) => tracing::warn!("frame dump failed: {e:#}"),
            }
        }
        unsafe {
            let flags = if self.tearing { DXGI_PRESENT_ALLOW_TEARING } else { DXGI_PRESENT(0) };
            self.swapchain.Present(0, flags).ok()?;
        }
        Ok(())
    }
}
