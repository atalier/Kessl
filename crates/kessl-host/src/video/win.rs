//! The Windows capture loop: DXGI Desktop Duplication → D3D11 NV12 conversion → hardware
//! encoder (NVENC or Media Foundation), the image staying on the GPU.

use super::*;
use anyhow::{Context, Result};
use kessl_media::bridge::Bridge;
use kessl_media::capture::{Capture, PointerUpdate};
use kessl_media::convert::{Conversion, VideoProcessor};
use kessl_media::d3d::D3D;
use kessl_media::encoder::{Encoder, EncoderConfig};
use std::time::Instant;
use windows::Win32::Graphics::Direct3D11::*;
use windows::Win32::Graphics::Dxgi::Common::*;

enum Source {
    Desktop(Capture),
    Pattern(Box<Pattern>),
}

/// Tracks the pointer: reports changes of shape, visibility and position.
struct CursorTracker {
    display_id: u32,
    sink: Option<CursorSink>,
    shape: Option<Arc<PointerShape>>,
    shape_changed: bool,
    hidden: Option<bool>,
    /// Last position reported.
    position: Option<(i32, i32)>,
}

impl CursorTracker {
    fn update(&mut self, p: PointerUpdate) {
        let Some(sink) = &self.sink else { return };
        if let Some(shape) = p.shape {
            self.shape = Some(Arc::new(shape));
            self.shape_changed = true;
        }
        // Not drawn on this output but still showing: it is on another display, not hidden.
        let hidden = kessl_media::capture::system_cursor_hidden();
        let Some(shape) = &self.shape else { return };
        if self.hidden != Some(hidden) || self.shape_changed {
            sink(CursorEvent { display_id: self.display_id, hidden, x: p.x, y: p.y, shape: shape.clone(), moved_only: false });
            self.hidden = Some(hidden);
            self.shape_changed = false;
            self.position = Some((p.x, p.y));
        } else if p.visible && !hidden && self.position != Some((p.x, p.y)) {
            // moved on this display (at most once per captured frame)
            sink(CursorEvent { display_id: self.display_id, hidden, x: p.x, y: p.y, shape: shape.clone(), moved_only: true });
            self.position = Some((p.x, p.y));
        }
    }
}

pub(super) fn capture_loop(
    display: &Display,
    cfg: PipelineConfig,
    shared: &Arc<Shared>,
    init_tx: &std::sync::mpsc::Sender<Result<(u32, u32)>>,
) -> Result<()> {
    let (d3d, mut bridge) = encode_device(display, &cfg)?;
    let mut source = if cfg.test_pattern {
        Source::Pattern(Box::new(Pattern::new(&d3d, display.width, display.height)?))
    } else {
        let device = bridge.as_ref().map_or(&d3d.device, |b| &b.device);
        Source::Desktop(Capture::new(device, &display.output)?)
    };
    let (src_w, src_h) = match &source {
        Source::Desktop(c) => c.size(),
        Source::Pattern(p) => (p.width, p.height),
    };
    // Encoders want even dimensions; scale (crop by one pixel at most).
    let (w, h) = (src_w & !1, src_h & !1);
    let mut vp = VideoProcessor::new(&d3d, (src_w, src_h), (w, h), cfg.fps, Conversion::RgbToYuv)?;
    const RING: usize = 6;
    let ring: Vec<ID3D11Texture2D> = (0..RING)
        .map(|_| d3d.create_texture(w, h, DXGI_FORMAT_NV12, D3D11_BIND_RENDER_TARGET))
        .collect::<Result<_>>()?;

    let make_encoder = |bitrate_bps: u32| {
        let sink_shared = shared.clone();
        Encoder::new(
            &d3d,
            EncoderConfig { codec: cfg.codec, width: w, height: h, fps: cfg.fps, bitrate_bps },
            Box::new(move |frame| distribute(&sink_shared, frame)),
        )
    };
    let mut encoder = make_encoder(cfg.bitrate_bps)?;
    let _ = init_tx.send(Ok((w, h)));
    let display_id = display.id;
    tracing::info!(
        "display {} streaming {}x{} via {} ({})",
        display_id, w, h, encoder.name,
        if cfg.test_pattern { "test pattern" } else { "desktop duplication" }
    );

    let interval = Duration::from_secs_f64(1.0 / cfg.fps.max(1) as f64);
    // Re-send the current image when idle so a lost frame never stays on screen.
    let idle_refresh = Duration::from_millis(500);
    let mut idx = 0usize; // texture receiving the next capture
    let mut latest: Option<usize> = None; // texture holding the most recent image
    let mut dirty = false;
    let mut next_encode = Instant::now();
    let mut last_encode = Instant::now();
    let mut last_pts = 0u64;
    let mut capture_pts = 0u64;
    let mut bitrate = cfg.bitrate_bps;
    // encoders that ignore a new bitrate are made again with it (not too often: each new one
    // starts with a keyframe)
    let mut last_restart = Instant::now();
    // Forced keyframes (lost frames, a guest resuming) are big: on a link that loses packets,
    // each one asked for at once would bring more losses. One at most per interval.
    let mut last_forced_key = Instant::now() - KEYFRAME_INTERVAL;
    let mut last_error_log = Instant::now() - Duration::from_secs(10);
    let mut bridge_stats = (Duration::ZERO, 0u32);
    let mut cursor = CursorTracker {
        display_id,
        sink: cfg.cursor_sink.clone(),
        shape: None,
        shape_changed: false,
        hidden: None,
        position: None,
    };

    while !shared.stop.load(Ordering::Relaxed) {
        let now = Instant::now();
        let wait = if dirty {
            next_encode.saturating_duration_since(now)
        } else {
            idle_refresh.saturating_sub(now - last_encode).min(Duration::from_millis(100))
        };
        let wait_ms = wait.as_millis() as u32;

        // 1. capture
        match &mut source {
            Source::Desktop(capture) => match capture.acquire(wait_ms) {
                Ok(acquired) => {
                    if let Some(frame) = acquired.frame {
                        let texture = match &mut bridge {
                            Some(b) => {
                                let t = Instant::now();
                                let tex = b.transfer(&frame.texture, &d3d).context("copy frame to the encoding GPU")?;
                                bridge_stats.0 += t.elapsed();
                                bridge_stats.1 += 1;
                                if bridge_stats.1 == 120 {
                                    tracing::debug!("cross-GPU copy: {:.2} ms/frame", bridge_stats.0.as_secs_f64() * 1000.0 / 120.0);
                                    bridge_stats = (Duration::ZERO, 0);
                                }
                                tex
                            }
                            None => frame.texture.clone(),
                        };
                        vp.blt(&texture, 0, &ring[idx], None).context("convert desktop frame")?;
                        capture_pts = kessl_media_qpc_to_us(frame.present_qpc);
                        latest = Some(idx);
                        dirty = true;
                    }
                    capture.release();
                    if let Some(p) = acquired.pointer {
                        cursor.update(p);
                    }
                }
                Err(e) => {
                    if last_error_log.elapsed() > Duration::from_secs(5) {
                        tracing::warn!("capture: {e:#}");
                        last_error_log = Instant::now();
                    }
                    continue;
                }
            },
            Source::Pattern(pattern) => {
                // a synthetic source always has a new image: pace it at the target frame rate
                std::thread::sleep(next_encode.saturating_duration_since(Instant::now()));
                pattern.render(&d3d).context("render pattern")?;
                vp.blt(&pattern.texture, 0, &ring[idx], None).context("convert pattern")?;
                capture_pts = kessl_net::now_us();
                latest = Some(idx);
                dirty = true;
            }
        }

        // 2. encode when due
        let Some(content) = latest else { continue };
        let now = Instant::now();
        let force_key = now - last_forced_key >= KEYFRAME_INTERVAL && shared.keyframe_requested.swap(false, Ordering::Relaxed);
        let due = (dirty && now >= next_encode) || now - last_encode >= idle_refresh;
        if !(due || force_key) {
            continue;
        }
        let target = shared.bitrate_bps.load(Ordering::Relaxed);
        if target != bitrate {
            if encoder.dynamic_bitrate() {
                encoder.set_bitrate(target);
                bitrate = target;
            } else if last_restart.elapsed() >= RESTART_INTERVAL {
                last_restart = Instant::now();
                // the old one first: some GPUs run a single encoder session at a time
                drop(encoder);
                encoder = match make_encoder(target) {
                    Ok(e) => e,
                    Err(e) => {
                        tracing::warn!("cannot restart the encoder at {} kbit/s: {e:#}", target / 1000);
                        make_encoder(bitrate)?
                    }
                };
                tracing::debug!("encoder restarted at {} kbit/s", encoder.config().bitrate_bps / 1000);
                bitrate = encoder.config().bitrate_bps;
            }
        }
        let pts = if dirty { capture_pts } else { kessl_net::now_us() }.max(last_pts + 1);
        if encoder.encode(&ring[content], pts, force_key).context("encode")? {
            last_pts = pts;
            last_encode = now;
            if force_key {
                last_forced_key = now;
            }
            next_encode = (next_encode + interval).max(now);
            if dirty {
                dirty = false;
                idx = (idx + 1) % RING;
            }
        } else if force_key {
            shared.keyframe_requested.store(true, Ordering::Relaxed);
        }
    }
    Ok(())
}

/// Picks where to convert and encode: on the display's own GPU when it has a hardware encoder
/// (zero copy), otherwise on the best other GPU, frames being copied through system memory
/// (headless VMs: the desktop lives on an emulated adapter, the passthrough GPU has no screen).
fn encode_device(display: &Display, cfg: &PipelineConfig) -> Result<(D3D, Option<Bridge>)> {
    let own = D3D::new(Some(&display.adapter));
    let forced = std::env::var("KESSL_FORCE_BRIDGE").is_ok(); // test aid
    let reason = match &own {
        Ok(_) if forced => "KESSL_FORCE_BRIDGE".to_string(),
        Ok(d3d) if kessl_media::encoder::has_hardware_encoder(d3d, cfg.codec) => return Ok((own?, None)),
        Ok(d3d) => format!("'{}' has no hardware {:?} encoder", d3d.adapter_name, cfg.codec),
        Err(e) => format!("{e:#}"),
    };
    let d3d = kessl_media::d3d::video_adapters()
        .into_iter()
        .find(|d| d.luid != display_luid(display) && kessl_media::encoder::has_hardware_encoder(d, cfg.codec))
        .with_context(|| format!("{reason}, and no other GPU can encode {:?}", cfg.codec))?;
    let display_id = display.id;
    tracing::warn!(
        "display {display_id}: {reason}; encoding on '{}' instead (frames copied through system memory). \
         For best performance give that GPU a display (virtual display driver or dummy plug).",
        d3d.adapter_name
    );
    if cfg.test_pattern {
        return Ok((d3d, None));
    }
    let (device, context) = kessl_media::d3d::create_device(&display.adapter)?;
    Ok((d3d, Some(Bridge::new(device, context))))
}

fn display_luid(display: &Display) -> windows::Win32::Foundation::LUID {
    unsafe { display.adapter.GetDesc1().map(|d| d.AdapterLuid).unwrap_or_default() }
}


fn kessl_media_qpc_to_us(qpc: i64) -> u64 {
    use windows::Win32::System::Performance::QueryPerformanceFrequency;
    static FREQ: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    let f = *FREQ.get_or_init(|| {
        let mut f = 0;
        unsafe {
            let _ = QueryPerformanceFrequency(&mut f);
        }
        f.max(1)
    });
    if qpc <= 0 {
        return kessl_net::now_us();
    }
    (qpc as i128 * 1_000_000 / f as i128) as u64
}


/// The test pattern, on the GPU.
struct Pattern {
    texture: ID3D11Texture2D,
    width: u32,
    height: u32,
    pixels: PatternPixels,
}

impl Pattern {
    fn new(d3d: &D3D, width: u32, height: u32) -> Result<Self> {
        let pixels = PatternPixels::new(width, height)?;
        let texture = d3d.create_texture(width, height, DXGI_FORMAT_B8G8R8A8_UNORM, D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE)?;
        Ok(Self { texture, width, height, pixels })
    }

    fn render(&mut self, d3d: &D3D) -> Result<()> {
        let pixels = self.pixels.render();
        unsafe {
            d3d.context.UpdateSubresource(&self.texture, 0, None, pixels.as_ptr() as *const _, self.width * 4, 0);
        }
        Ok(())
    }
}
