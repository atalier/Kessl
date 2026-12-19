//! Direct NVENC encoder: NVIDIA's encoding API through the driver's `nvEncodeAPI64.dll`
//! (struct handling in `csrc/kessl_nvenc.c`).
//!
//! Preferred on NVIDIA GPUs: synchronous, ultra-low-latency tuning, and it works on GPUs that
//! drive no display (headless servers, VMs with GPU passthrough), where NVIDIA's Media
//! Foundation encoder refuses to start (`ActivateObject` fails with E_UNEXPECTED).

use crate::d3d::D3D;
use crate::encoder::{EncodedFrame, EncodedSink, EncoderConfig};
use anyhow::{Result, bail};
use parking_lot::Mutex;
use kessl_proto::media::VideoCodec;
use std::ffi::{CStr, c_char, c_int, c_void};
use std::time::Instant;
use windows::Win32::Graphics::Direct3D11::ID3D11Texture2D;
use windows::core::Interface;

type Sink = extern "C" fn(user: *mut c_void, data: *const u8, len: u32, keyframe: c_int);

unsafe extern "C" {
    fn kessl_nvenc_available(err: *mut c_char, errlen: c_int) -> c_int;
    fn kessl_nvenc_open(
        device: *mut c_void,
        hevc: c_int,
        width: u32,
        height: u32,
        fps: u32,
        bitrate: u32,
        out: *mut *mut c_void,
        err: *mut c_char,
        errlen: c_int,
    ) -> c_int;
    fn kessl_nvenc_register(e: *mut c_void, texture: *mut c_void, err: *mut c_char, errlen: c_int) -> *mut c_void;
    fn kessl_nvenc_unregister(e: *mut c_void, registered: *mut c_void);
    fn kessl_nvenc_encode(
        e: *mut c_void,
        registered: *mut c_void,
        pts: u64,
        force_idr: c_int,
        sink: Sink,
        user: *mut c_void,
        err: *mut c_char,
        errlen: c_int,
    ) -> c_int;
    fn kessl_nvenc_set_bitrate(e: *mut c_void, bitrate: u32, err: *mut c_char, errlen: c_int) -> c_int;
    fn kessl_nvenc_close(e: *mut c_void);
}

const ERR_LEN: usize = 512;

fn call(f: impl FnOnce(*mut c_char, c_int) -> bool) -> Result<()> {
    let mut buf = [0 as c_char; ERR_LEN];
    if f(buf.as_mut_ptr(), ERR_LEN as c_int) {
        return Ok(());
    }
    let msg = unsafe { CStr::from_ptr(buf.as_ptr()) }.to_string_lossy().into_owned();
    bail!("NVENC: {msg}")
}

/// Whether `d3d`'s adapter is an NVIDIA GPU.
pub fn is_nvidia(d3d: &D3D) -> bool {
    unsafe { d3d.adapter.GetDesc1() }.map(|d| d.VendorId == 0x10DE).unwrap_or(false)
}

/// Whether the NVIDIA driver's encoding library is installed and recent enough.
pub fn available() -> Result<()> {
    call(|err, len| unsafe { kessl_nvenc_available(err, len) } != 0)
}

/// An open encoding session and the textures registered with it.
struct Session {
    handle: *mut c_void,
    /// Holding the texture keeps its address from being reused by another texture.
    registered: Vec<(ID3D11Texture2D, *mut c_void)>,
    _d3d: D3D,
}

// NVENC sessions may be used from any thread as long as calls are serialized (Mutex).
unsafe impl Send for Session {}

impl Drop for Session {
    fn drop(&mut self) {
        unsafe {
            for (_, r) in self.registered.drain(..) {
                kessl_nvenc_unregister(self.handle, r);
            }
            kessl_nvenc_close(self.handle);
        }
    }
}

pub struct NvEncoder {
    session: Mutex<Session>,
    sink: Mutex<EncodedSink>,
    cfg: Mutex<EncoderConfig>,
}

struct Output {
    data: Vec<u8>,
    keyframe: bool,
}

extern "C" fn collect(user: *mut c_void, data: *const u8, len: u32, keyframe: c_int) {
    let out = unsafe { &mut *(user as *mut Output) };
    if !data.is_null() && len > 0 {
        out.data.extend_from_slice(unsafe { std::slice::from_raw_parts(data, len as usize) });
    }
    out.keyframe = keyframe != 0;
}

impl NvEncoder {
    /// Opens a session on `d3d`'s GPU. Fails cleanly (and fast) when NVENC is unusable.
    pub fn open(d3d: &D3D, cfg: EncoderConfig) -> Result<OpenSession> {
        let mut handle = std::ptr::null_mut();
        call(|err, len| unsafe {
            kessl_nvenc_open(
                d3d.device.as_raw(),
                (cfg.codec == VideoCodec::Hevc) as c_int,
                cfg.width,
                cfg.height,
                cfg.fps.max(1),
                cfg.bitrate_bps,
                &mut handle,
                err,
                len,
            ) != 0
        })?;
        Ok(OpenSession(Session { handle, registered: Vec::new(), _d3d: d3d.clone() }, cfg))
    }

    pub fn new(open: OpenSession, sink: EncodedSink) -> Self {
        Self { session: Mutex::new(open.0), sink: Mutex::new(sink), cfg: Mutex::new(open.1) }
    }

    pub fn config(&self) -> EncoderConfig {
        *self.cfg.lock()
    }

    /// Encodes an NV12 texture of the session's size; the output reaches the sink before
    /// this returns.
    pub fn encode(&self, texture: &ID3D11Texture2D, pts_us: u64, force_keyframe: bool) -> Result<bool> {
        let start = Instant::now();
        let mut out = Output { data: Vec::new(), keyframe: false };
        {
            let mut s = self.session.lock();
            let handle = s.handle;
            let registered = match s.registered.iter().find(|(t, _)| t == texture) {
                Some(&(_, r)) => r,
                None => {
                    let mut r = std::ptr::null_mut();
                    call(|err, len| {
                        r = unsafe { kessl_nvenc_register(handle, texture.as_raw(), err, len) };
                        !r.is_null()
                    })?;
                    if s.registered.len() >= 16 {
                        let (_, old) = s.registered.remove(0);
                        unsafe { kessl_nvenc_unregister(handle, old) };
                    }
                    s.registered.push((texture.clone(), r));
                    r
                }
            };
            call(|err, len| unsafe {
                kessl_nvenc_encode(
                    handle,
                    registered,
                    pts_us,
                    force_keyframe as c_int,
                    collect,
                    &mut out as *mut Output as *mut c_void,
                    err,
                    len,
                ) != 0
            })?;
        }
        if !out.data.is_empty() {
            let encode_us = start.elapsed().as_micros() as u32;
            (self.sink.lock())(EncodedFrame { data: out.data, keyframe: out.keyframe, pts_us, encode_us });
        }
        Ok(true)
    }

    /// Changes the target bitrate on the fly (no keyframe).
    pub fn set_bitrate(&self, bps: u32) {
        let mut cfg = self.cfg.lock();
        if cfg.bitrate_bps == bps {
            return;
        }
        // Serialized with encode() by the session lock.
        let session = self.session.lock();
        let handle = session.handle;
        match call(|err, len| unsafe { kessl_nvenc_set_bitrate(handle, bps, err, len) } != 0) {
            Ok(()) => {
                cfg.bitrate_bps = bps;
                tracing::debug!("encoder bitrate -> {} kbps", bps / 1000);
            }
            Err(e) => tracing::warn!("cannot change encoder bitrate: {e:#}"),
        }
    }
}

/// A session opened before the output sink is attached, so a failure leaves the sink to the
/// fallback encoder.
pub struct OpenSession(Session, EncoderConfig);
