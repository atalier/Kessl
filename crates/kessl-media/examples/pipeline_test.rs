//! Local end-to-end media test (no network):
//! capture → NV12 → HW encode → decode (DXVA) → BGRA → BMP file.
//!
//! cargo run -p kessl-media --example pipeline_test --release -- [display_id] [frames] [out.bmp]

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
use kessl_media::d3d::{D3D, texture_size};
use kessl_media::encoder::{EncodedFrame, Encoder, EncoderConfig};
use kessl_media::{capture::Capture, decoder::Decoder, display, nal};
use kessl_proto::media::VideoCodec;
use std::sync::mpsc;
use std::time::Instant;
use windows::Win32::Graphics::Direct3D11::*;
use windows::Win32::Graphics::Dxgi::Common::*;

pub fn main() -> Result<()> {
    tracing_subscriber_init();
    let args: Vec<String> = std::env::args().collect();
    let display_id: u32 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let frames: u32 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(120);
    let out = args.get(3).cloned().unwrap_or_else(|| "frame.bmp".into());
    let codec = if std::env::var("KESSL_HEVC").is_ok() { VideoCodec::Hevc } else { VideoCodec::H264 };

    let displays = display::enumerate()?;
    for d in &displays {
        println!("{d:?}");
    }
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
        EncoderConfig { codec, width: ew, height: eh, fps: 60, bitrate_bps: 20_000_000 },
        Box::new(move |f| {
            let _ = tx.send(f);
        }),
    )?;

    // "client" on the default adapter
    let client = D3D::new(None)?;
    let mut dec = Decoder::new(&client, codec, ew, eh, 60)?;
    println!("host GPU: {}, client GPU: {}, encoder: {}", host.adapter_name, client.adapter_name, enc.name);

    let mut submitted = 0;
    let mut decoded = 0;
    let mut last = None;
    let mut bytes = 0usize;
    let mut enc_us = Vec::new();
    let mut dec_us = Vec::new();
    let start = Instant::now();
    let mut idx = 0;
    while submitted < frames {
        // force a frame even if the desktop is idle
        let frame = capture.acquire(16)?.frame;
        if let Some(f) = &frame {
            vp.blt(&f.texture, 0, &ring[idx], None)?;
        } else if submitted > 0 {
            // nothing new: re-encode previous texture
        }
        capture.release();
        let key = submitted == 0;
        if std::env::var("KESSL_PACE").is_ok() {
            std::thread::sleep(std::time::Duration::from_micros(16_600));
        }
        if enc.encode(&ring[idx], kessl_media_now_us(), key)? {
            submitted += 1;
            idx = (idx + 1) % ring.len();
        }
        while let Ok(ef) = rx.try_recv() {
            handle(&mut dec, ef, codec, &mut decoded, &mut last, &mut bytes, &mut enc_us, &mut dec_us)?;
        }
    }
    let deadline = Instant::now() + std::time::Duration::from_millis(500);
    while Instant::now() < deadline {
        if let Ok(ef) = rx.recv_timeout(std::time::Duration::from_millis(50)) {
            handle(&mut dec, ef, codec, &mut decoded, &mut last, &mut bytes, &mut enc_us, &mut dec_us)?;
        }
    }
    let secs = start.elapsed().as_secs_f64();
    enc_us.sort();
    dec_us.sort();
    let pct = |v: &Vec<u32>, p: f64| v.get(((v.len() as f64 - 1.0) * p) as usize).copied().unwrap_or(0) as f64 / 1000.0;
    println!(
        "submitted {submitted}, decoded {decoded} in {secs:.2}s; avg {:.1} KB/frame; encode p50 {:.2} ms p95 {:.2} ms; decode p50 {:.2} ms p95 {:.2} ms",
        bytes as f64 / decoded.max(1) as f64 / 1024.0,
        pct(&enc_us, 0.5), pct(&enc_us, 0.95), pct(&dec_us, 0.5), pct(&dec_us, 0.95)
    );

    if let Some((tex, sub)) = last {
        save_bmp(&client, &tex, sub, (ew, eh), &out)?;
        println!("wrote {out}");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle(
    dec: &mut Decoder,
    ef: EncodedFrame,
    codec: VideoCodec,
    decoded: &mut u32,
    last: &mut Option<(ID3D11Texture2D, u32)>,
    bytes: &mut usize,
    enc_us: &mut Vec<u32>,
    dec_us: &mut Vec<u32>,
) -> Result<()> {
    let split = nal::split(codec, &ef.data);
    let mut au = split.config.unwrap_or_default();
    au.extend_from_slice(&split.frame);
    *bytes += au.len();
    enc_us.push(ef.encode_us);
    if split.keyframe != ef.keyframe {
        println!("note: MF keyframe flag {} vs NAL {}", ef.keyframe, split.keyframe);
    }
    let t = Instant::now();
    if let Some(f) = dec.decode(&au, ef.pts_us, split.keyframe)? {
        dec_us.push(t.elapsed().as_micros() as u32);
        *decoded += 1;
        *last = Some((f.texture.clone(), f.subresource));
    }
    Ok(())
}

fn save_bmp(d3d: &D3D, tex: &ID3D11Texture2D, sub: u32, size: (u32, u32), path: &str) -> Result<()> {
    let (tw, th) = texture_size(tex);
    println!("decoded surface {tw}x{th} (array slice {sub})");
    let mut vp = VideoProcessor::new(d3d, size, size, 60, Conversion::YuvToRgb)?;
    let rgb = d3d.create_texture(size.0, size.1, DXGI_FORMAT_B8G8R8A8_UNORM, D3D11_BIND_RENDER_TARGET)?;
    vp.blt(tex, sub, &rgb, None)?;
    unsafe {
        let desc = D3D11_TEXTURE2D_DESC {
            Width: size.0,
            Height: size.1,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
            Usage: D3D11_USAGE_STAGING,
            BindFlags: 0,
            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
            MiscFlags: 0,
        };
        let mut staging = None;
        d3d.device.CreateTexture2D(&desc, None, Some(&mut staging))?;
        let staging = staging.unwrap();
        d3d.context.CopyResource(&staging, &rgb);
        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        d3d.context.Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))?;
        let (w, h) = (size.0 as usize, size.1 as usize);
        let mut file = Vec::with_capacity(54 + w * h * 4);
        let img = (w * h * 4) as u32;
        file.extend_from_slice(b"BM");
        file.extend_from_slice(&(54 + img).to_le_bytes());
        file.extend_from_slice(&[0; 4]);
        file.extend_from_slice(&54u32.to_le_bytes());
        file.extend_from_slice(&40u32.to_le_bytes());
        file.extend_from_slice(&(w as i32).to_le_bytes());
        file.extend_from_slice(&(-(h as i32)).to_le_bytes()); // top-down
        file.extend_from_slice(&1u16.to_le_bytes());
        file.extend_from_slice(&32u16.to_le_bytes());
        file.extend_from_slice(&[0; 4]);
        file.extend_from_slice(&img.to_le_bytes());
        file.extend_from_slice(&[0; 16]);
        for y in 0..h {
            let row = std::slice::from_raw_parts((mapped.pData as *const u8).add(y * mapped.RowPitch as usize), w * 4);
            file.extend_from_slice(row);
        }
        d3d.context.Unmap(&staging, 0);
        std::fs::write(path, file)?;
    }
    Ok(())
}

fn kessl_media_now_us() -> u64 {
    use windows::Win32::System::Performance::*;
    let (mut f, mut c) = (0i64, 0i64);
    unsafe {
        let _ = QueryPerformanceFrequency(&mut f);
        let _ = QueryPerformanceCounter(&mut c);
    }
    (c as i128 * 1_000_000 / f as i128) as u64
}

fn tracing_subscriber_init() {
    let _ = tracing_subscriber::fmt().with_env_filter("info").try_init();
}
}
