//! Video encoder for Linux hosts, through FFmpeg (libavcodec): NVENC on NVIDIA GPUs, VA-API on
//! Intel and AMD ones, else x264/x265 on the processor. `KESSL_ENCODER=nvenc|vaapi|software`
//! forces one; `KESSL_VAAPI_DEVICE` picks the VA-API device (default `/dev/dri/renderD128`).
//!
//! Low latency, like the Windows encoders: no B-frames, constant bitrate with a small buffer,
//! a very long GOP with keyframes on demand, every frame out as soon as it is encoded. Frames
//! come in as BGRX/RGBX from the capture and are converted (BT.709, limited range) by swscale.

use crate::capture::PixelFormat;
use anyhow::{Result, bail};
use ffmpeg_sys_next as ff;
use kessl_proto::media::VideoCodec;
use std::ffi::{CStr, CString};
use std::ptr;
use std::time::Instant;

#[derive(Debug, Clone, Copy)]
pub struct EncoderConfig {
    pub codec: VideoCodec,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub bitrate_bps: u32,
}

#[derive(Debug)]
pub struct EncodedFrame {
    /// Annex B access unit.
    pub data: Vec<u8>,
    pub keyframe: bool,
    pub pts_us: u64,
    /// Time from submission to output.
    pub encode_us: u32,
}

pub type EncodedSink = Box<dyn FnMut(EncodedFrame) + Send>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Nvenc,
    Vaapi,
    Software,
}

pub struct Encoder {
    ctx: *mut ff::AVCodecContext,
    /// The converted image (NV12 or YUV420P), in system memory.
    frame: *mut ff::AVFrame,
    /// VA-API: the frame on the GPU the image is uploaded to.
    hw_frame: *mut ff::AVFrame,
    hw_device: *mut ff::AVBufferRef,
    packet: *mut ff::AVPacket,
    sws: *mut ff::SwsContext,
    sws_input: Option<(PixelFormat, u32, u32)>,
    kind: Kind,
    cfg: EncoderConfig,
    sink: EncodedSink,
    pub name: String,
}

// used by the capture thread only
unsafe impl Send for Encoder {}

fn averror(code: i32) -> String {
    let mut buf = [0 as std::ffi::c_char; 256];
    unsafe {
        ff::av_strerror(code, buf.as_mut_ptr(), buf.len());
        CStr::from_ptr(buf.as_ptr()).to_string_lossy().into_owned()
    }
}

fn check(code: i32, what: &str) -> Result<i32> {
    if code < 0 {
        bail!("{what}: {}", averror(code));
    }
    Ok(code)
}

/// Sets an encoder option; options a build does not know are skipped.
unsafe fn set(ctx: *mut ff::AVCodecContext, key: &str, value: &str) {
    let (k, v) = (CString::new(key).unwrap(), CString::new(value).unwrap());
    unsafe {
        let r = ff::av_opt_set((*ctx).priv_data, k.as_ptr(), v.as_ptr(), 0);
        if r < 0 {
            tracing::debug!("encoder option {key}={value}: {}", averror(r));
        }
    }
}

impl Encoder {
    pub fn new(cfg: EncoderConfig, sink: EncodedSink) -> Result<Self> {
        // FFmpeg's statistics and notices are not ours to print
        unsafe { ff::av_log_set_level(ff::AV_LOG_WARNING) };
        let forced = std::env::var("KESSL_ENCODER").unwrap_or_default().to_ascii_lowercase();
        let order: &[Kind] = match forced.as_str() {
            "nvenc" => &[Kind::Nvenc],
            "vaapi" => &[Kind::Vaapi],
            "software" | "x264" | "x265" => &[Kind::Software],
            _ => &[Kind::Nvenc, Kind::Vaapi, Kind::Software],
        };
        let mut sink = Some(sink);
        let mut errors = Vec::new();
        for &kind in order {
            match Self::open(kind, cfg) {
                Ok(mut e) => {
                    e.sink = sink.take().unwrap();
                    return Ok(e);
                }
                Err(e) => {
                    tracing::debug!("{kind:?} encoder: {e:#}");
                    errors.push(format!("{kind:?}: {e:#}"));
                }
            }
        }
        bail!("no {:?} encoder works here ({})", cfg.codec, errors.join("; "))
    }

    fn open(kind: Kind, cfg: EncoderConfig) -> Result<Self> {
        let codec_name = match (kind, cfg.codec) {
            (Kind::Nvenc, VideoCodec::H264) => "h264_nvenc",
            (Kind::Nvenc, VideoCodec::Hevc) => "hevc_nvenc",
            (Kind::Vaapi, VideoCodec::H264) => "h264_vaapi",
            (Kind::Vaapi, VideoCodec::Hevc) => "hevc_vaapi",
            (Kind::Software, VideoCodec::H264) => "libx264",
            (Kind::Software, VideoCodec::Hevc) => "libx265",
        };
        unsafe {
            let name = CString::new(codec_name).unwrap();
            let codec = ff::avcodec_find_encoder_by_name(name.as_ptr());
            if codec.is_null() {
                bail!("this FFmpeg has no {codec_name}");
            }
            let mut enc = Self {
                ctx: ff::avcodec_alloc_context3(codec),
                frame: ff::av_frame_alloc(),
                hw_frame: ptr::null_mut(),
                hw_device: ptr::null_mut(),
                packet: ff::av_packet_alloc(),
                sws: ptr::null_mut(),
                sws_input: None,
                kind,
                cfg,
                sink: Box::new(|_| {}),
                name: codec_name.to_string(),
            };
            if enc.ctx.is_null() || enc.frame.is_null() || enc.packet.is_null() {
                bail!("out of memory");
            }
            let ctx = enc.ctx;
            (*ctx).width = cfg.width as i32;
            (*ctx).height = cfg.height as i32;
            // microseconds: the capture's timestamps as they are
            (*ctx).time_base = ff::AVRational { num: 1, den: 1_000_000 };
            (*ctx).framerate = ff::AVRational { num: cfg.fps.max(1) as i32, den: 1 };
            (*ctx).max_b_frames = 0;
            (*ctx).gop_size = i32::MAX; // keyframes on demand only
            (*ctx).colorspace = ff::AVColorSpace::AVCOL_SPC_BT709;
            (*ctx).color_primaries = ff::AVColorPrimaries::AVCOL_PRI_BT709;
            (*ctx).color_trc = ff::AVColorTransferCharacteristic::AVCOL_TRC_BT709;
            (*ctx).color_range = ff::AVColorRange::AVCOL_RANGE_MPEG;
            enc.apply_bitrate(cfg.bitrate_bps);
            let sw_format = match kind {
                Kind::Software => ff::AVPixelFormat::AV_PIX_FMT_YUV420P,
                _ => ff::AVPixelFormat::AV_PIX_FMT_NV12,
            };
            match kind {
                Kind::Nvenc => {
                    (*ctx).pix_fmt = sw_format;
                    set(ctx, "preset", "p1");
                    set(ctx, "tune", "ull");
                    set(ctx, "zerolatency", "1");
                    // capped VBR: CBR through FFmpeg pads every frame to the full bitrate
                    set(ctx, "rc", "vbr");
                    set(ctx, "cbr_padding", "0");
                    set(ctx, "delay", "0");
                    set(ctx, "forced-idr", "1");
                }
                Kind::Vaapi => {
                    let device = std::env::var("KESSL_VAAPI_DEVICE").unwrap_or_else(|_| "/dev/dri/renderD128".into());
                    let device_c = CString::new(device.clone()).unwrap();
                    check(
                        ff::av_hwdevice_ctx_create(
                            &mut enc.hw_device,
                            ff::AVHWDeviceType::AV_HWDEVICE_TYPE_VAAPI,
                            device_c.as_ptr(),
                            ptr::null_mut(),
                            0,
                        ),
                        &format!("VA-API device {device}"),
                    )?;
                    let frames_ref = ff::av_hwframe_ctx_alloc(enc.hw_device);
                    if frames_ref.is_null() {
                        bail!("VA-API frames");
                    }
                    let frames = (*frames_ref).data as *mut ff::AVHWFramesContext;
                    (*frames).format = ff::AVPixelFormat::AV_PIX_FMT_VAAPI;
                    (*frames).sw_format = sw_format;
                    (*frames).width = cfg.width as i32;
                    (*frames).height = cfg.height as i32;
                    (*frames).initial_pool_size = 4;
                    let mut frames_ref = frames_ref;
                    if let Err(e) = check(ff::av_hwframe_ctx_init(frames_ref), "VA-API frames") {
                        ff::av_buffer_unref(&mut frames_ref);
                        return Err(e);
                    }
                    (*ctx).hw_frames_ctx = frames_ref; // the context owns it now
                    (*ctx).pix_fmt = ff::AVPixelFormat::AV_PIX_FMT_VAAPI;
                    set(ctx, "rc_mode", "CBR");
                    set(ctx, "async_depth", "1");
                    set(ctx, "idr_interval", "0");
                    enc.hw_frame = ff::av_frame_alloc();
                    check(ff::av_hwframe_get_buffer((*ctx).hw_frames_ctx, enc.hw_frame, 0), "VA-API frame")?;
                }
                Kind::Software => {
                    (*ctx).pix_fmt = sw_format;
                    (*ctx).thread_count = 0; // as many as the processor has
                    set(ctx, "preset", "veryfast");
                    set(ctx, "tune", "zerolatency");
                    set(ctx, "forced-idr", "1");
                    if cfg.codec == VideoCodec::H264 {
                        // headers before every keyframe: guests join at any keyframe
                        set(ctx, "x264-params", "repeat-headers=1:keyint=infinite:scenecut=0");
                    } else {
                        set(ctx, "x265-params", "repeat-headers=1:keyint=-1:scenecut=0:log-level=warning");
                    }
                }
            }
            check(ff::avcodec_open2(ctx, codec, ptr::null_mut()), &format!("cannot open {codec_name}"))?;

            (*enc.frame).format = sw_format as i32;
            (*enc.frame).width = cfg.width as i32;
            (*enc.frame).height = cfg.height as i32;
            check(ff::av_frame_get_buffer(enc.frame, 0), "frame buffer")?;
            enc.name = match kind {
                Kind::Nvenc => format!("NVENC ({codec_name})"),
                Kind::Vaapi => format!("VA-API ({codec_name})"),
                Kind::Software => format!("{codec_name} on the processor"),
            };
            Ok(enc)
        }
    }

    unsafe fn apply_bitrate(&mut self, bps: u32) {
        let ctx = self.ctx;
        unsafe {
            (*ctx).bit_rate = bps as i64;
            (*ctx).rc_max_rate = bps as i64;
            // about two frames of buffer: little queueing in the network
            (*ctx).rc_buffer_size = (bps as u64 * 2 / self.cfg.fps.max(1) as u64).min(i32::MAX as u64) as i32;
        }
        self.cfg.bitrate_bps = bps;
    }

    pub fn config(&self) -> EncoderConfig {
        self.cfg
    }

    /// x264/x265 take a new bitrate between frames; the GPU encoders are made again.
    pub fn dynamic_bitrate(&self) -> bool {
        self.kind == Kind::Software
    }

    pub fn set_bitrate(&mut self, bps: u32) {
        unsafe { self.apply_bitrate(bps) };
    }

    /// Encodes `pixels` (4 bytes a pixel, `stride` bytes a row, at least the encoder's size)
    /// and hands what comes out to the sink. True once the frame went in.
    pub fn encode(
        &mut self,
        pixels: &[u8],
        stride: usize,
        size: (u32, u32),
        format: PixelFormat,
        pts_us: u64,
        force_keyframe: bool,
    ) -> Result<bool> {
        let (w, h) = (self.cfg.width, self.cfg.height);
        if size.0 < w || size.1 < h || pixels.len() < stride * (h as usize - 1) + w as usize * 4 {
            bail!("the image ({}x{}) is smaller than the encoder's ({w}x{h})", size.0, size.1);
        }
        let submitted = Instant::now();
        unsafe {
            if self.sws.is_null() || self.sws_input != Some((format, w, h)) {
                ff::sws_freeContext(self.sws);
                let src = match format {
                    PixelFormat::Bgrx => ff::AVPixelFormat::AV_PIX_FMT_BGR0,
                    PixelFormat::Rgbx => ff::AVPixelFormat::AV_PIX_FMT_RGB0,
                };
                let dst: ff::AVPixelFormat = std::mem::transmute((*self.frame).format);
                self.sws = ff::sws_getContext(
                    w as i32,
                    h as i32,
                    src,
                    w as i32,
                    h as i32,
                    dst,
                    ff::SWS_POINT, // same size: no scaling, only the conversion
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null(),
                );
                if self.sws.is_null() {
                    bail!("no colour conversion to the encoder's format");
                }
                // RGB (full range) → BT.709 limited range YUV
                let coefficients = ff::sws_getCoefficients(ff::SWS_CS_ITU709);
                ff::sws_setColorspaceDetails(self.sws, coefficients, 1, coefficients, 0, 0, 1 << 16, 1 << 16);
                self.sws_input = Some((format, w, h));
            }
            check(ff::av_frame_make_writable(self.frame), "frame")?;
            let src = [pixels.as_ptr(), ptr::null(), ptr::null(), ptr::null()];
            let src_stride = [stride as i32, 0, 0, 0];
            ff::sws_scale(
                self.sws,
                src.as_ptr(),
                src_stride.as_ptr(),
                0,
                h as i32,
                (*self.frame).data.as_ptr(),
                (*self.frame).linesize.as_ptr(),
            );
            let input = if self.hw_frame.is_null() {
                self.frame
            } else {
                check(ff::av_hwframe_transfer_data(self.hw_frame, self.frame, 0), "upload to the GPU")?;
                self.hw_frame
            };
            (*input).pts = pts_us as i64;
            (*input).pict_type = if force_keyframe {
                ff::AVPictureType::AV_PICTURE_TYPE_I
            } else {
                ff::AVPictureType::AV_PICTURE_TYPE_NONE
            };
            if force_keyframe {
                (*input).flags |= ff::AV_FRAME_FLAG_KEY;
            } else {
                (*input).flags &= !ff::AV_FRAME_FLAG_KEY;
            }
            let sent = ff::avcodec_send_frame(self.ctx, input);
            if sent == ff::AVERROR(ff::EAGAIN) {
                self.drain(submitted)?;
                return Ok(false);
            }
            check(sent, "encode")?;
            self.drain(submitted)?;
        }
        Ok(true)
    }

    unsafe fn drain(&mut self, submitted: Instant) -> Result<()> {
        unsafe {
            loop {
                let r = ff::avcodec_receive_packet(self.ctx, self.packet);
                if r == ff::AVERROR(ff::EAGAIN) || r == ff::AVERROR_EOF {
                    return Ok(());
                }
                check(r, "encoder output")?;
                let p = &*self.packet;
                let data = std::slice::from_raw_parts(p.data, p.size as usize).to_vec();
                let frame = EncodedFrame {
                    data,
                    keyframe: p.flags & ff::AV_PKT_FLAG_KEY != 0,
                    pts_us: p.pts.max(0) as u64,
                    encode_us: submitted.elapsed().as_micros().min(u32::MAX as u128) as u32,
                };
                ff::av_packet_unref(self.packet);
                (self.sink)(frame);
            }
        }
    }
}

impl Drop for Encoder {
    fn drop(&mut self) {
        unsafe {
            ff::sws_freeContext(self.sws);
            ff::av_packet_free(&mut self.packet);
            ff::av_frame_free(&mut self.frame);
            if !self.hw_frame.is_null() {
                ff::av_frame_free(&mut self.hw_frame);
            }
            ff::avcodec_free_context(&mut self.ctx);
            if !self.hw_device.is_null() {
                ff::av_buffer_unref(&mut self.hw_device);
            }
        }
    }
}

/// Whether this computer can encode `codec` at all (a hardware encoder, or x264/x265).
pub fn can_encode(codec: VideoCodec) -> bool {
    let names: &[&str] = match codec {
        VideoCodec::H264 => &["h264_nvenc", "h264_vaapi", "libx264"],
        VideoCodec::Hevc => &["hevc_nvenc", "hevc_vaapi", "libx265"],
    };
    names.iter().any(|n| {
        let n = CString::new(*n).unwrap();
        unsafe { !ff::avcodec_find_encoder_by_name(n.as_ptr()).is_null() }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// x264 on a synthetic image: Annex B out, a keyframe first and when asked, the bitrate
    /// changes in place.
    #[test]
    fn software_h264() {
        // SAFETY: tests of this module run alone in their process with respect to this variable
        unsafe { std::env::set_var("KESSL_ENCODER", "software") };
        let out: Arc<Mutex<Vec<EncodedFrame>>> = Arc::default();
        let sink = out.clone();
        let cfg = EncoderConfig { codec: VideoCodec::H264, width: 320, height: 240, fps: 60, bitrate_bps: 2_000_000 };
        let mut enc = Encoder::new(cfg, Box::new(move |f| sink.lock().unwrap().push(f))).unwrap();
        assert!(enc.dynamic_bitrate());
        let mut img = vec![0u8; 320 * 240 * 4];
        for i in 0..10u64 {
            img.iter_mut().enumerate().for_each(|(j, p)| *p = ((j as u64 + i * 7) % 251) as u8);
            assert!(enc.encode(&img, 320 * 4, (320, 240), PixelFormat::Bgrx, 1000 + i * 16_666, i == 5).unwrap());
            if i == 3 {
                enc.set_bitrate(1_000_000);
            }
        }
        let frames = out.lock().unwrap();
        assert_eq!(frames.len(), 10, "zerolatency: one packet per frame");
        assert!(frames[0].keyframe && frames[5].keyframe && !frames[1].keyframe);
        assert_eq!(&frames[0].data[..4], &[0, 0, 0, 1]);
        let split = crate::nal::split(VideoCodec::H264, &frames[5].data);
        assert!(split.config.is_some(), "headers repeated before the forced keyframe");
        assert_eq!(frames[9].pts_us, 1000 + 9 * 16_666);
    }
}
