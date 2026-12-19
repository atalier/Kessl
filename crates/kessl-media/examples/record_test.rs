//! Records the desktop to an MP4 through the real encoder and the recorder (no network).
//!
//! cargo run -p kessl-media --example record_test --release -- [display_id] [frames] [out.mp4]

#[cfg(not(windows))]
fn main() {
    eprintln!("this example tests the Windows pipeline");
}

#[cfg(windows)]
fn main() -> anyhow::Result<()> {
    windows_example::main()
}

#[cfg(windows)]
mod windows_example {

use anyhow::Result;
use kessl_media::convert::{Conversion, VideoProcessor};
use kessl_media::d3d::D3D;
use kessl_media::encoder::{EncodedFrame, Encoder, EncoderConfig};
use kessl_media::{capture::Capture, display, nal, record::Recorder};
use kessl_proto::media::VideoCodec;
use std::sync::mpsc;
use std::time::{Duration, Instant};
use windows::Win32::Graphics::Direct3D11::*;
use windows::Win32::Graphics::Dxgi::Common::*;

pub fn main() -> Result<()> {
    let _ = tracing_subscriber::fmt().with_env_filter("info").try_init();
    let args: Vec<String> = std::env::args().collect();
    let display_id: u32 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let frames: u32 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(120);
    let out = args.get(3).cloned().unwrap_or_else(|| "record.mp4".into());
    let codec = if std::env::var("KESSL_HEVC").is_ok() { VideoCodec::Hevc } else { VideoCodec::H264 };

    let displays = display::enumerate()?;
    let d = displays.iter().find(|d| d.id == display_id).expect("no such display");
    let host = D3D::new(Some(&d.adapter))?;
    let mut capture = Capture::new(&host.device, &d.output)?;
    let (w, h) = capture.size();
    let (ew, eh) = (w & !1, h & !1);
    let mut vp = VideoProcessor::new(&host, (w, h), (ew, eh), d.refresh_hz, Conversion::RgbToYuv)?;
    let ring: Vec<_> = (0..4)
        .map(|_| host.create_texture(ew, eh, DXGI_FORMAT_NV12, D3D11_BIND_RENDER_TARGET))
        .collect::<Result<_>>()?;
    let (tx, rx) = mpsc::channel::<EncodedFrame>();
    let enc = Encoder::new(
        &host,
        EncoderConfig { codec, width: ew, height: eh, fps: 60, bitrate_bps: 10_000_000 },
        Box::new(move |f| {
            let _ = tx.send(f);
        }),
    )?;
    println!("{}x{} {:?} with {}", ew, eh, codec, enc.name);
    let mut rec = Recorder::create(std::path::Path::new(&out), codec, ew, eh, 60)?;

    let start = Instant::now();
    let mut submitted = 0;
    let mut idx = 0;
    let mut written = 0;
    let mut write = |ef: EncodedFrame, rec: &mut Recorder| -> Result<()> {
        // what the client gets: parameter sets then the frame
        let split = nal::split(codec, &ef.data);
        let mut au = split.config.unwrap_or_default();
        au.extend_from_slice(&split.frame);
        if rec.write(&au, ef.pts_us, ef.keyframe)? {
            written += 1;
        }
        Ok(())
    };
    while submitted < frames {
        let frame = capture.acquire(16)?.frame;
        if let Some(f) = &frame {
            vp.blt(&f.texture, 0, &ring[idx], None)?;
        }
        capture.release();
        std::thread::sleep(Duration::from_millis(16));
        if enc.encode(&ring[idx], start.elapsed().as_micros() as u64, submitted == 0)? {
            submitted += 1;
            idx = (idx + 1) % ring.len();
        }
        while let Ok(ef) = rx.try_recv() {
            write(ef, &mut rec)?;
        }
    }
    while let Ok(ef) = rx.recv_timeout(Duration::from_millis(300)) {
        write(ef, &mut rec)?;
    }
    let path = rec.finish()?;
    println!("wrote {written} frames to {}", path.display());
    Ok(())
}
}
