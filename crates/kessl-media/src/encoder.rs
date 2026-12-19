//! Hardware video encoder fed with D3D11 NV12 textures (zero copy): NVENC directly on NVIDIA
//! GPUs ([`crate::nvenc`]), otherwise a Media Foundation async MFT (QuickSync / AMF / NVIDIA).
//!
//! Low-latency configuration: low-latency mode, CBR, no B-frames, very long GOP with
//! keyframes on demand (requested by guests when they lose a frame).
//!
//! Async MFTs signal `METransformNeedInput` / `METransformHaveOutput` events. A dedicated
//! event thread pulls each output the moment it is ready and hands it to the sink; the capture
//! thread only submits input when the encoder asked for it (credits), so nothing queues.

use crate::d3d::D3D;
use crate::mf;
use crate::nvenc::NvEncoder;
use anyhow::{Context, Result, bail};
use parking_lot::{Condvar, Mutex};
use kessl_proto::media::VideoCodec;
use std::collections::VecDeque;
use std::mem::ManuallyDrop;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows::Win32::Graphics::Direct3D11::ID3D11Texture2D;
use windows::Win32::Media::MediaFoundation::*;
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::Variant::VARIANT;
use windows::core::{GUID, Interface};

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

struct Inner {
    transform: IMFTransform,
    codec_api: Option<ICodecAPI>,
    input_id: u32,
    output_id: u32,
    is_async: bool,
    provides_samples: bool,
    output_size: u32,
    cfg: EncoderConfig,
    credits: Mutex<u32>,
    credit_cv: Condvar,
    inflight: Mutex<VecDeque<(i64, Instant)>>,
    sink: Mutex<EncodedSink>,
    stopping: AtomicBool,
    bitrate: AtomicU32,
    _manager: IMFDXGIDeviceManager,
}

unsafe impl Send for Inner {}
unsafe impl Sync for Inner {}

/// A hardware encoder on one GPU.
pub struct Encoder {
    backend: Backend,
    pub name: String,
}

enum Backend {
    Nvenc(NvEncoder),
    Mf(MfEncoder),
}

impl Encoder {
    /// Creates a hardware encoder on the adapter of `d3d`: NVENC on NVIDIA GPUs, else Media
    /// Foundation. `KESSL_ENCODER=mf|nvenc` forces one (testing).
    pub fn new(d3d: &D3D, cfg: EncoderConfig, sink: EncodedSink) -> Result<Self> {
        let forced = std::env::var("KESSL_ENCODER").unwrap_or_default().to_ascii_lowercase();
        if forced == "nvenc" || (forced != "mf" && crate::nvenc::is_nvidia(d3d)) {
            match NvEncoder::open(d3d, cfg) {
                Ok(session) => {
                    let name = format!("NVENC on {}", d3d.adapter_name);
                    tracing::info!(
                        "encoder: {name} ({:?} {}x{}@{} {} kbps, ultra low latency)",
                        cfg.codec, cfg.width, cfg.height, cfg.fps, cfg.bitrate_bps / 1000
                    );
                    return Ok(Self { backend: Backend::Nvenc(NvEncoder::new(session, sink)), name });
                }
                Err(e) if forced == "nvenc" => return Err(e),
                Err(e) => tracing::warn!("{e:#}; trying Media Foundation"),
            }
        }
        let mf = MfEncoder::new(d3d, cfg, sink)?;
        Ok(Self { name: mf.name.clone(), backend: Backend::Mf(mf) })
    }

    pub fn config(&self) -> EncoderConfig {
        match &self.backend {
            Backend::Nvenc(e) => e.config(),
            Backend::Mf(e) => e.inner.cfg,
        }
    }

    /// Submits an NV12 texture. The texture must not be modified until the encoder is done
    /// with it (use a ring of textures). Returns `false` if the encoder was too busy and the
    /// frame was dropped.
    pub fn encode(&self, texture: &ID3D11Texture2D, pts_us: u64, force_keyframe: bool) -> Result<bool> {
        match &self.backend {
            Backend::Nvenc(e) => e.encode(texture, pts_us, force_keyframe),
            Backend::Mf(e) => e.encode(texture, pts_us, force_keyframe),
        }
    }

    /// Whether [`Self::set_bitrate`] takes effect while encoding. NVENC reconfigures in place;
    /// Media Foundation encoders accept the new value but some ignore it (Intel Quick Sync keeps
    /// its first bitrate): for them, make a new encoder.
    pub fn dynamic_bitrate(&self) -> bool {
        match &self.backend {
            Backend::Nvenc(_) => true,
            Backend::Mf(_) => std::env::var_os("KESSL_MF_DYNAMIC_BITRATE").is_some_and(|v| v == "1"),
        }
    }

    /// Changes the target bitrate on the fly.
    pub fn set_bitrate(&self, bps: u32) {
        match &self.backend {
            Backend::Nvenc(e) => e.set_bitrate(bps),
            Backend::Mf(e) => e.set_bitrate(bps),
        }
    }
}

/// Rate control buffer (bits): a frame is never much bigger than this. A keyframe as big as
/// many frames goes out as one burst, which a slow link's queue drops (and the lost keyframe
/// is asked for again): two frames' worth keeps them small (NVENC uses one).
fn vbv_bits(bitrate_bps: u32, fps: u32) -> u32 {
    (bitrate_bps / fps.max(1)).saturating_mul(2)
}

/// Media Foundation hardware MFT.
struct MfEncoder {
    inner: Arc<Inner>,
    event_thread: Option<JoinHandle<()>>,
    name: String,
}

impl MfEncoder {
    fn new(d3d: &D3D, cfg: EncoderConfig, sink: EncodedSink) -> Result<Self> {
        mf::startup()?;
        let manager = mf::device_manager(d3d)?;
        let candidates = enum_hardware_encoders(d3d, cfg.codec)?;
        if candidates.is_empty() {
            bail!("no hardware {:?} encoder on {}", cfg.codec, d3d.adapter_name);
        }
        let mut sink = Some(sink);
        let mut last_err = None;
        for activate in candidates {
            let name = mf::attr_string(&activate, &MFT_FRIENDLY_NAME_Attribute)
                .unwrap_or_else(|| "hardware encoder".into());
            match unsafe { Self::create(&activate, &manager, cfg) } {
                Ok(inner) => {
                    let inner = Arc::new(Inner { sink: Mutex::new(sink.take().unwrap()), ..inner });
                    let mut enc = Self { inner, event_thread: None, name };
                    enc.start()?;
                    tracing::info!(
                        "encoder: {} ({:?} {}x{}@{} {} kbps, async={})",
                        enc.name, cfg.codec, cfg.width, cfg.height, cfg.fps,
                        cfg.bitrate_bps / 1000, enc.inner.is_async
                    );
                    return Ok(enc);
                }
                Err(e) => {
                    tracing::warn!("encoder {name} unusable: {e:#}");
                    unsafe {
                        let _ = activate.ShutdownObject();
                    }
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap())
    }

    unsafe fn create(activate: &IMFActivate, manager: &IMFDXGIDeviceManager, cfg: EncoderConfig) -> Result<Inner> {
        unsafe {
            let transform: IMFTransform = activate.ActivateObject().context("create the encoder (ActivateObject)")?;
            let attrs = transform.GetAttributes()?;
            let is_async = attrs.GetUINT32(&MF_TRANSFORM_ASYNC).unwrap_or(0) != 0;
            if is_async {
                attrs.SetUINT32(&MF_TRANSFORM_ASYNC_UNLOCK, 1).context("unlock async encoder")?;
            }
            transform
                .ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, manager.as_raw() as usize)
                .context("encoder does not accept the D3D11 device")?;

            let mut ins = [0u32];
            let mut outs = [0u32];
            let (input_id, output_id) = match transform.GetStreamIDs(&mut ins, &mut outs) {
                Ok(()) => (ins[0], outs[0]),
                Err(_) => (0, 0),
            };

            let codec_api: Option<ICodecAPI> = transform.cast().ok();
            if let Some(api) = &codec_api {
                let set = |key: &GUID, v: VARIANT, what: &str| {
                    if let Err(e) = api.SetValue(key, &v) {
                        tracing::debug!("encoder: {what} not supported: {e}");
                    }
                };
                set(&CODECAPI_AVLowLatencyMode, VARIANT::from(true), "low latency mode");
                set(
                    &CODECAPI_AVEncCommonRateControlMode,
                    VARIANT::from(eAVEncCommonRateControlMode_CBR.0 as u32),
                    "CBR",
                );
                set(&CODECAPI_AVEncCommonMeanBitRate, VARIANT::from(cfg.bitrate_bps), "bitrate");
                set(&CODECAPI_AVEncCommonBufferSize, VARIANT::from(vbv_bits(cfg.bitrate_bps, cfg.fps)), "rate control buffer");
                // Keyframes are produced on demand; a periodic one is only a safety net.
                set(&CODECAPI_AVEncMPVGOPSize, VARIANT::from(cfg.fps.max(1) * 60), "GOP size");
                set(&CODECAPI_AVEncMPVDefaultBPictureCount, VARIANT::from(0u32), "no B-frames");
                set(&CODECAPI_AVEncCommonQualityVsSpeed, VARIANT::from(33u32), "quality/speed");
                if cfg.codec == VideoCodec::H264 {
                    set(&CODECAPI_AVEncH264CABACEnable, VARIANT::from(true), "CABAC");
                }
            }

            let (subtype, profile) = match cfg.codec {
                VideoCodec::H264 => (MFVideoFormat_H264, eAVEncH264VProfile_High.0 as u32),
                VideoCodec::Hevc => (MFVideoFormat_HEVC, eAVEncH265VProfile_Main_420_8.0 as u32),
            };
            let out_type = mf::video_type(&subtype, cfg.width, cfg.height, cfg.fps)?;
            out_type.SetUINT32(&MF_MT_AVG_BITRATE, cfg.bitrate_bps)?;
            out_type.SetUINT32(&MF_MT_MPEG2_PROFILE, profile)?;
            transform.SetOutputType(output_id, &out_type, 0).context("SetOutputType")?;

            let in_type = mf::video_type(&MFVideoFormat_NV12, cfg.width, cfg.height, cfg.fps)?;
            transform.SetInputType(input_id, &in_type, 0).context("SetInputType (NV12)")?;

            let info = transform.GetOutputStreamInfo(output_id).context("GetOutputStreamInfo")?;
            let provides_samples = info.dwFlags
                & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0 | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES.0) as u32
                != 0;

            transform.ProcessMessage(MFT_MESSAGE_COMMAND_FLUSH, 0).context("flush")?;
            transform.ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0).context("begin streaming")?;
            transform.ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0).context("start of stream")?;

            Ok(Inner {
                transform,
                codec_api,
                input_id,
                output_id,
                is_async,
                provides_samples,
                output_size: info.cbSize.max(cfg.width * cfg.height * 3 / 2),
                cfg,
                credits: Mutex::new(0),
                credit_cv: Condvar::new(),
                inflight: Mutex::new(VecDeque::new()),
                sink: Mutex::new(Box::new(|_| {})),
                stopping: AtomicBool::new(false),
                bitrate: AtomicU32::new(cfg.bitrate_bps),
                _manager: manager.clone(),
            })
        }
    }

    fn start(&mut self) -> Result<()> {
        if !self.inner.is_async {
            return Ok(());
        }
        let inner = self.inner.clone();
        let generator: IMFMediaEventGenerator = self.inner.transform.cast()?;
        let generator = crate::SendCom(generator);
        self.event_thread = Some(
            std::thread::Builder::new()
                .name("kessl-encoder-events".into())
                .spawn(move || {
                    mf::com_init_thread();
                    crate::boost_thread_priority("Capture");
                    inner.event_loop(&generator);
                })?,
        );
        Ok(())
    }

    fn encode(&self, texture: &ID3D11Texture2D, pts_us: u64, force_keyframe: bool) -> Result<bool> {
        let inner = &self.inner;
        if inner.is_async {
            let mut credits = inner.credits.lock();
            if *credits == 0 {
                inner.credit_cv.wait_for(&mut credits, Duration::from_millis(100));
                if *credits == 0 {
                    return Ok(false);
                }
            }
            *credits -= 1;
        }
        unsafe {
            let buffer = MFCreateDXGISurfaceBuffer(&ID3D11Texture2D::IID, texture, 0, false)?;
            if let Ok(b2) = buffer.cast::<IMF2DBuffer>()
                && let Ok(len) = b2.GetContiguousLength() {
                    let _ = buffer.SetCurrentLength(len);
                }
            let sample = MFCreateSample()?;
            sample.AddBuffer(&buffer)?;
            let time = (pts_us * 10) as i64;
            sample.SetSampleTime(time)?;
            sample.SetSampleDuration(10_000_000 / inner.cfg.fps.max(1) as i64)?;
            if force_keyframe
                && let Some(api) = &inner.codec_api {
                    let _ = api.SetValue(&CODECAPI_AVEncVideoForceKeyFrame, &VARIANT::from(1u32));
                }
            {
                let mut inflight = inner.inflight.lock();
                inflight.push_back((time, Instant::now()));
                while inflight.len() > 16 {
                    inflight.pop_front();
                }
            }
            inner.transform.ProcessInput(inner.input_id, &sample, 0)?;
        }
        if !inner.is_async {
            while inner.pull_output()? {}
        }
        Ok(true)
    }

    fn set_bitrate(&self, bps: u32) {
        if self.inner.bitrate.swap(bps, Ordering::Relaxed) == bps {
            return;
        }
        if let Some(api) = &self.inner.codec_api {
            match unsafe { api.SetValue(&CODECAPI_AVEncCommonMeanBitRate, &VARIANT::from(bps)) } {
                Ok(()) => tracing::debug!("encoder bitrate -> {} kbps", bps / 1000),
                Err(e) => tracing::warn!("cannot change encoder bitrate: {e}"),
            }
            let vbv = vbv_bits(bps, self.inner.cfg.fps);
            if let Err(e) = unsafe { api.SetValue(&CODECAPI_AVEncCommonBufferSize, &VARIANT::from(vbv)) } {
                tracing::debug!("cannot change the encoder's rate control buffer: {e}");
            }
        }
    }
}

impl Inner {
    fn event_loop(&self, generator: &IMFMediaEventGenerator) {
        loop {
            let event = match unsafe { generator.GetEvent(MEDIA_EVENT_GENERATOR_GET_EVENT_FLAGS(0)) } {
                Ok(e) => e,
                Err(e) => {
                    if !self.stopping.load(Ordering::Relaxed) && e.code() != MF_E_SHUTDOWN {
                        tracing::error!("encoder event error: {e}");
                    }
                    break;
                }
            };
            let kind = unsafe { event.GetType() }.unwrap_or(0) as i32;
            if kind == METransformNeedInput.0 {
                *self.credits.lock() += 1;
                self.credit_cv.notify_one();
            } else if kind == METransformHaveOutput.0 {
                if let Err(e) = self.pull_output() {
                    tracing::error!("encoder output error: {e:#}");
                }
            } else if kind == METransformDrainComplete.0 {
                break;
            } else if kind == MEError.0 {
                let status = unsafe { event.GetStatus() }.unwrap_or_default();
                tracing::error!("encoder reported an error: {status:?}");
            }
            if self.stopping.load(Ordering::Relaxed) {
                break;
            }
        }
        // unblock a waiting encode()
        *self.credits.lock() += 1;
        self.credit_cv.notify_all();
    }

    /// Pulls one output sample. Returns `true` if a frame was produced.
    fn pull_output(&self) -> Result<bool> {
        unsafe {
            let sample = if self.provides_samples {
                None
            } else {
                let s = MFCreateSample()?;
                s.AddBuffer(&MFCreateMemoryBuffer(self.output_size)?)?;
                Some(s)
            };
            let mut buffers = [MFT_OUTPUT_DATA_BUFFER {
                dwStreamID: self.output_id,
                pSample: ManuallyDrop::new(sample),
                dwStatus: 0,
                pEvents: ManuallyDrop::new(None),
            }];
            let mut status = 0u32;
            let result = self.transform.ProcessOutput(0, &mut buffers, &mut status);
            let sample = ManuallyDrop::take(&mut buffers[0].pSample);
            drop(ManuallyDrop::take(&mut buffers[0].pEvents));
            match result {
                Ok(()) => {
                    let Some(sample) = sample else { return Ok(false) };
                    self.emit(&sample)?;
                    Ok(true)
                }
                Err(e) if e.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => Ok(false),
                Err(e) if e.code() == MF_E_TRANSFORM_STREAM_CHANGE => {
                    let t = self.transform.GetOutputAvailableType(self.output_id, 0)?;
                    self.transform.SetOutputType(self.output_id, &t, 0)?;
                    Ok(false)
                }
                Err(e) => Err(e.into()),
            }
        }
    }

    fn emit(&self, sample: &IMFSample) -> Result<()> {
        let data = mf::sample_bytes(sample)?;
        let keyframe = unsafe { sample.GetUINT32(&MFSampleExtension_CleanPoint) }.unwrap_or(0) != 0;
        let time = unsafe { sample.GetSampleTime() }.unwrap_or(0);
        let encode_us = {
            let mut inflight = self.inflight.lock();
            let mut elapsed = 0;
            while let Some(&(t, at)) = inflight.front() {
                if t > time {
                    break;
                }
                inflight.pop_front();
                if t == time {
                    elapsed = at.elapsed().as_micros() as u32;
                    break;
                }
            }
            elapsed
        };
        (self.sink.lock())(EncodedFrame { data, keyframe, pts_us: (time / 10) as u64, encode_us });
        Ok(())
    }
}

impl Drop for MfEncoder {
    fn drop(&mut self) {
        self.inner.stopping.store(true, Ordering::Relaxed);
        unsafe {
            let _ = self.inner.transform.ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
            if let Ok(shutdown) = self.inner.transform.cast::<IMFShutdown>() {
                let _ = shutdown.Shutdown();
            } else {
                let _ = self.inner.transform.ProcessMessage(MFT_MESSAGE_COMMAND_DRAIN, 0);
            }
        }
        if let Some(t) = self.event_thread.take() {
            let _ = t.join();
        }
    }
}

/// Whether `d3d`'s adapter has a hardware encoder for `codec`.
pub fn has_hardware_encoder(d3d: &D3D, codec: VideoCodec) -> bool {
    (crate::nvenc::is_nvidia(d3d) && crate::nvenc::available().is_ok())
        || (mf::startup().is_ok() && enum_hardware_encoders(d3d, codec).map(|l| !l.is_empty()).unwrap_or(false))
}

fn enum_hardware_encoders(d3d: &D3D, codec: VideoCodec) -> Result<Vec<IMFActivate>> {
    unsafe {
        let input = MFT_REGISTER_TYPE_INFO { guidMajorType: MFMediaType_Video, guidSubtype: MFVideoFormat_NV12 };
        let output = MFT_REGISTER_TYPE_INFO {
            guidMajorType: MFMediaType_Video,
            guidSubtype: match codec {
                VideoCodec::H264 => MFVideoFormat_H264,
                VideoCodec::Hevc => MFVideoFormat_HEVC,
            },
        };
        let mut attrs = None;
        MFCreateAttributes(&mut attrs, 1)?;
        let attrs = attrs.unwrap();
        let luid = d3d.luid;
        let luid_bytes = std::slice::from_raw_parts(&luid as *const _ as *const u8, size_of_val(&luid));
        attrs.SetBlob(&MFT_ENUM_ADAPTER_LUID, luid_bytes)?;

        let mut ptr: *mut Option<IMFActivate> = std::ptr::null_mut();
        let mut count = 0u32;
        MFTEnum2(
            MFT_CATEGORY_VIDEO_ENCODER,
            MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER,
            Some(&input),
            Some(&output),
            &attrs,
            &mut ptr,
            &mut count,
        )?;
        let mut list = Vec::new();
        if !ptr.is_null() {
            for item in std::slice::from_raw_parts_mut(ptr, count as usize) {
                if let Some(a) = item.take() {
                    list.push(a);
                }
            }
            CoTaskMemFree(Some(ptr as *const _));
        }
        Ok(list)
    }
}
