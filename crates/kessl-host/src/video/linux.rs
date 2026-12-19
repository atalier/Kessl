//! The Linux capture loop: X11 shared-memory reads or the screen-cast portal's PipeWire
//! frames, encoded by FFmpeg (NVENC, VA-API or x264/x265) from system memory. The pointer is
//! sent by kynput (X11) or drawn into the image (portal).

use super::*;
use anyhow::{Context, Result};
use kessl_media::capture::{Capture, PixelFormat};
use kessl_media::encoder::{Encoder, EncoderConfig};
use std::time::Instant;

enum Source {
    Desktop(Capture),
    Pattern(PatternPixels),
}

pub(super) fn capture_loop(
    display: &Display,
    cfg: PipelineConfig,
    shared: &Arc<Shared>,
    init_tx: &std::sync::mpsc::Sender<Result<(u32, u32)>>,
) -> Result<()> {
    let mut source = if cfg.test_pattern {
        Source::Pattern(PatternPixels::new(display.width, display.height)?)
    } else {
        Source::Desktop(Capture::new(display)?)
    };
    let (src_w, src_h) = match &source {
        Source::Desktop(c) => c.size(),
        Source::Pattern(p) => (p.width, p.height),
    };
    // encoders want even dimensions: the last row or column goes
    let (w, h) = (src_w & !1, src_h & !1);
    let make_encoder = |bitrate_bps: u32| {
        let sink_shared = shared.clone();
        Encoder::new(
            EncoderConfig { codec: cfg.codec, width: w, height: h, fps: cfg.fps, bitrate_bps },
            Box::new(move |frame| distribute(&sink_shared, frame)),
        )
    };
    let mut encoder = make_encoder(cfg.bitrate_bps)?;
    let _ = init_tx.send(Ok((w, h)));
    let display_id = display.id;
    tracing::info!(
        "display {display_id} streaming {w}x{h} via {} ({})",
        encoder.name,
        match &source {
            Source::Pattern(_) => "test pattern",
            Source::Desktop(Capture::X11(_)) => "X11",
            Source::Desktop(Capture::Portal(_)) => "screen sharing portal",
        }
    );

    let interval = Duration::from_secs_f64(1.0 / cfg.fps.max(1) as f64);
    // the current image again when nothing changes, so a lost frame never stays on screen
    let idle_refresh = Duration::from_millis(500);
    let mut next_encode = Instant::now();
    let mut last_encode = Instant::now();
    let mut last_pts = 0u64;
    let mut bitrate = cfg.bitrate_bps;
    let mut last_restart = Instant::now();
    let mut last_forced_key = Instant::now() - KEYFRAME_INTERVAL;
    let mut last_error_log = Instant::now() - Duration::from_secs(10);
    // X11 reads are not told what changed: compare with the last image sent
    let mut previous: Vec<u8> = Vec::new();

    while !shared.stop.load(Ordering::Relaxed) {
        // a new image at most once per frame interval
        let wait = next_encode.saturating_duration_since(Instant::now());
        let (pixels, stride, size, format, changed): (&[u8], usize, (u32, u32), PixelFormat, bool) = match &mut source {
            Source::Pattern(pattern) => {
                std::thread::sleep(wait);
                let px = pattern.render();
                let bytes = unsafe { std::slice::from_raw_parts(px.as_ptr() as *const u8, px.len() * 4) };
                (bytes, pattern.width as usize * 4, (pattern.width, pattern.height), PixelFormat::Bgrx, true)
            }
            Source::Desktop(capture) => {
                let x11 = matches!(capture, Capture::X11(_));
                if x11 {
                    std::thread::sleep(wait);
                }
                match capture.grab(wait.max(Duration::from_millis(5))) {
                    Ok(Some(f)) => {
                        let changed = if x11 {
                            let same = previous.len() == f.data.len() && previous == f.data;
                            if !same {
                                previous.clear();
                                previous.extend_from_slice(f.data);
                            }
                            !same
                        } else {
                            f.changed
                        };
                        (f.data, f.stride, (f.width, f.height), f.format, changed)
                    }
                    Ok(None) => continue, // no image yet (portal stream starting)
                    Err(e) => {
                        if last_error_log.elapsed() > Duration::from_secs(5) {
                            tracing::warn!("capture: {e:#}");
                            last_error_log = Instant::now();
                        }
                        std::thread::sleep(Duration::from_millis(100));
                        continue;
                    }
                }
            }
        };

        let now = Instant::now();
        let force_key = now - last_forced_key >= KEYFRAME_INTERVAL && shared.keyframe_requested.swap(false, Ordering::Relaxed);
        if !(changed || force_key || now - last_encode >= idle_refresh) {
            next_encode = now + interval;
            continue;
        }
        let target = shared.bitrate_bps.load(Ordering::Relaxed);
        if target != bitrate {
            if encoder.dynamic_bitrate() {
                encoder.set_bitrate(target);
                bitrate = target;
            } else if last_restart.elapsed() >= RESTART_INTERVAL {
                last_restart = Instant::now();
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
        let pts = kessl_net::now_us().max(last_pts + 1);
        if encoder.encode(pixels, stride, size, format, pts, force_key).context("encode")? {
            last_pts = pts;
            last_encode = now;
            if force_key {
                last_forced_key = now;
            }
        } else if force_key {
            shared.keyframe_requested.store(true, Ordering::Relaxed);
        }
        next_encode = (next_encode + interval).max(now);
    }
    Ok(())
}
