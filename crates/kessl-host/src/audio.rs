//! Host audio: what the computer plays (loopback of the default output device: WASAPI on
//! Windows, the PulseAudio/PipeWire monitor source on Linux), encoded once with Opus for every
//! guest that asked for sound.
//!
//! The capture runs while at least one guest listens. Nothing is sent while nothing plays
//! (Windows delivers nothing then; silent frames are skipped on Linux): the guests' players
//! wait for more.
//! `KESSL_AUDIO_TEST_TONE=1` replaces the loopback with a quiet 440 Hz tone (tests).

use anyhow::{Result, bail};
use bytes::Bytes;
use parking_lot::Mutex;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
#[cfg(windows)]
use windows::Win32::Media::Audio::*;
#[cfg(windows)]
use windows::Win32::System::Com::{CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize};

pub const SAMPLE_RATE: u32 = 48_000;
pub const CHANNELS: u16 = 2;
/// Samples per channel in one Opus frame (10 ms).
pub const FRAME: usize = 480;
const BITRATE: i32 = 128_000;

/// One encoded frame.
pub struct AudioPacket {
    pub pts_us: u64,
    pub data: Bytes,
}

/// The guests listening, fed by one capture thread.
#[derive(Default)]
pub struct AudioHub {
    subscribers: Mutex<Vec<mpsc::Sender<Arc<AudioPacket>>>>,
    running: AtomicBool,
}

impl AudioHub {
    /// Frames from now on (the capture starts with the first listener).
    pub fn subscribe(self: &Arc<Self>) -> mpsc::Receiver<Arc<AudioPacket>> {
        // a guest late by 200 ms loses frames rather than delaying the others
        let (tx, rx) = mpsc::channel(20);
        self.subscribers.lock().push(tx);
        if !self.running.swap(true, Ordering::AcqRel) {
            let hub = self.clone();
            let spawned = std::thread::Builder::new().name("kessl-audio".into()).spawn(move || {
                if let Err(e) = hub.capture() {
                    tracing::warn!("audio: {e:#}");
                }
                hub.running.store(false, Ordering::Release);
            });
            if let Err(e) = spawned {
                tracing::warn!("audio: cannot start the capture: {e}");
                self.running.store(false, Ordering::Release);
            }
        }
        rx
    }

    /// Sends a frame to every guest; false once nobody listens.
    fn publish(&self, packet: AudioPacket) -> bool {
        let packet = Arc::new(packet);
        let mut subs = self.subscribers.lock();
        subs.retain(|tx| match tx.try_send(packet.clone()) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => true,
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        });
        !subs.is_empty()
    }

    fn listeners(&self) -> bool {
        let mut subs = self.subscribers.lock();
        subs.retain(|tx| !tx.is_closed());
        !subs.is_empty()
    }

    fn capture(&self) -> Result<()> {
        let mut encoder = Encoder::new()?;
        let start = Instant::now();
        let mut pcm: Vec<f32> = Vec::with_capacity(FRAME * CHANNELS as usize * 4);
        let mut frames_sent: u64 = 0;
        let mut emit = |pcm: &mut Vec<f32>| -> Result<bool> {
            let frame = FRAME * CHANNELS as usize;
            while pcm.len() >= frame {
                let data = encoder.encode(&pcm[..frame])?;
                pcm.drain(..frame);
                frames_sent += 1;
                let pts_us = start.elapsed().as_micros() as u64;
                if !self.publish(AudioPacket { pts_us, data }) {
                    return Ok(false);
                }
            }
            Ok(true)
        };
        if std::env::var_os("KESSL_AUDIO_TEST_TONE").is_some() {
            tracing::warn!("KESSL_AUDIO_TEST_TONE: guests hear a 440 Hz tone instead of this computer");
            let mut phase = 0f32;
            let mut next = Instant::now();
            while self.listeners() {
                for _ in 0..FRAME {
                    let v = 0.05 * phase.sin();
                    phase = (phase + 2.0 * std::f32::consts::PI * 440.0 / SAMPLE_RATE as f32) % (2.0 * std::f32::consts::PI);
                    pcm.extend_from_slice(&[v, v]);
                }
                if !emit(&mut pcm)? {
                    break;
                }
                next += Duration::from_millis(10);
                std::thread::sleep(next.saturating_duration_since(Instant::now()));
            }
            return Ok(());
        }

        capture_output(self, &mut pcm, &mut emit);
        tracing::info!("audio: capture stopped ({frames_sent} frames sent)");
        Ok(())
    }
}

/// Captures what the default output device plays until nobody listens, following device
/// changes.
#[cfg(windows)]
fn capture_output(hub: &AudioHub, pcm: &mut Vec<f32>, emit: &mut dyn FnMut(&mut Vec<f32>) -> Result<bool>) {
    if let Err(e) = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }.ok() {
        tracing::warn!("audio: COM: {e}");
        return;
    }
    struct Com;
    impl Drop for Com {
        fn drop(&mut self) {
            unsafe { CoUninitialize() };
        }
    }
    let _com = Com;
    tracing::info!("audio: capturing what this computer plays (48 kHz stereo, Opus {} kbit/s)", BITRATE / 1000);
    while hub.listeners() {
        match Loopback::open() {
            Ok(loopback) => match loopback.run(hub, pcm, emit) {
                Ok(()) => break, // nobody listens
                // headphones plugged, another default device...: the new default
                Err(e) if e.downcast_ref::<windows::core::Error>().is_some_and(|e| e.code() == AUDCLNT_E_DEVICE_INVALIDATED) => {
                    tracing::info!("audio: the output device changed");
                }
                Err(e) => tracing::warn!("audio capture: {e:#}"),
            },
            Err(e) => tracing::warn!("audio: no output device to capture: {e:#}"),
        }
        pcm.clear();
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Captures what the default output plays (its PulseAudio monitor source; PipeWire serves the
/// same API) until nobody listens.
#[cfg(target_os = "linux")]
fn capture_output(hub: &AudioHub, pcm: &mut Vec<f32>, emit: &mut dyn FnMut(&mut Vec<f32>) -> Result<bool>) {
    use libpulse_binding::sample::{Format, Spec};
    use libpulse_binding::stream::Direction;
    use libpulse_simple_binding::Simple;

    let spec = Spec { format: Format::F32le, channels: CHANNELS as u8, rate: SAMPLE_RATE };
    let fragment = (FRAME * CHANNELS as usize * 4) as u32;
    let attr = libpulse_binding::def::BufferAttr {
        maxlength: u32::MAX,
        tlength: u32::MAX,
        prebuf: u32::MAX,
        minreq: u32::MAX,
        fragsize: fragment, // 10 ms: low latency
    };
    tracing::info!("audio: capturing what this computer plays (48 kHz stereo, Opus {} kbit/s)", BITRATE / 1000);
    let mut buf = vec![0u8; fragment as usize];
    while hub.listeners() {
        let source = match Simple::new(None, "Kessl", Direction::Record, Some("@DEFAULT_MONITOR@"), "sharing", &spec, None, Some(&attr)) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("audio: no output to capture: {e}");
                std::thread::sleep(Duration::from_secs(2));
                continue;
            }
        };
        let mut idle_check = Instant::now();
        loop {
            if let Err(e) = source.read(&mut buf) {
                tracing::warn!("audio capture: {e}");
                break;
            }
            let (samples, _) = buf.as_chunks::<4>();
            // the monitor never stops: silence is not sent
            if samples.iter().all(|b| *b == [0, 0, 0, 0]) {
                if idle_check.elapsed() > Duration::from_secs(1) {
                    idle_check = Instant::now();
                    if !hub.listeners() {
                        return;
                    }
                }
                continue;
            }
            pcm.extend(samples.iter().map(|b| f32::from_le_bytes(*b)));
            match emit(pcm) {
                Ok(true) => {}
                Ok(false) => return,
                Err(e) => {
                    tracing::warn!("audio: {e:#}");
                    return;
                }
            }
        }
        pcm.clear();
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Loopback capture of the default output device, converted by Windows to 48 kHz stereo float.
#[cfg(windows)]
struct Loopback {
    client: IAudioClient,
    capture: IAudioCaptureClient,
}

#[cfg(windows)]
impl Loopback {
    fn open() -> Result<Self> {
        unsafe {
            let devices: IMMDeviceEnumerator = CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL)?;
            let device = devices.GetDefaultAudioEndpoint(eRender, eConsole)?;
            let client: IAudioClient = device.Activate(CLSCTX_ALL, None)?;
            let format = WAVEFORMATEX {
                wFormatTag: 3, // WAVE_FORMAT_IEEE_FLOAT
                nChannels: CHANNELS,
                nSamplesPerSec: SAMPLE_RATE,
                nAvgBytesPerSec: SAMPLE_RATE * CHANNELS as u32 * 4,
                nBlockAlign: CHANNELS * 4,
                wBitsPerSample: 32,
                cbSize: 0,
            };
            client.Initialize(
                AUDCLNT_SHAREMODE_SHARED,
                AUDCLNT_STREAMFLAGS_LOOPBACK | AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM | AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY,
                1_000_000, // 100 ms of buffer (100 ns units)
                0,
                &format,
                None,
            )?;
            let capture: IAudioCaptureClient = client.GetService()?;
            client.Start()?;
            Ok(Self { client, capture })
        }
    }

    /// Captures until nobody listens (Ok) or the device fails.
    fn run(&self, hub: &AudioHub, pcm: &mut Vec<f32>, emit: &mut dyn FnMut(&mut Vec<f32>) -> Result<bool>) -> Result<()> {
        let mut idle_check = Instant::now();
        loop {
            std::thread::sleep(Duration::from_millis(5));
            unsafe {
                while self.capture.GetNextPacketSize()? > 0 {
                    let mut data = std::ptr::null_mut();
                    let mut frames = 0u32;
                    let mut flags = 0u32;
                    self.capture.GetBuffer(&mut data, &mut frames, &mut flags, None, None)?;
                    let samples = frames as usize * CHANNELS as usize;
                    if flags & AUDCLNT_BUFFERFLAGS_SILENT.0 as u32 != 0 || data.is_null() {
                        pcm.resize(pcm.len() + samples, 0.0);
                    } else {
                        pcm.extend_from_slice(std::slice::from_raw_parts(data as *const f32, samples));
                    }
                    self.capture.ReleaseBuffer(frames)?;
                }
            }
            if !emit(pcm)? {
                return Ok(());
            }
            // nothing plays: no frames, so check for listeners from time to time
            if idle_check.elapsed() > Duration::from_secs(1) {
                idle_check = Instant::now();
                if !hub.listeners() {
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(windows)]
impl Drop for Loopback {
    fn drop(&mut self) {
        unsafe {
            let _ = self.client.Stop();
        }
    }
}

/// Opus, low delay (CELT only, 10 ms frames): music and voice from the host's applications.
pub(crate) struct Encoder {
    st: *mut unsafe_libopus::OpusEncoder,
    out: Vec<u8>,
}

// the encoder is only used by the capture thread
unsafe impl Send for Encoder {}

impl Encoder {
    pub(crate) fn new() -> Result<Self> {
        let mut err = 0;
        let st = unsafe {
            unsafe_libopus::opus_encoder_create(SAMPLE_RATE as i32, CHANNELS as i32, unsafe_libopus::OPUS_APPLICATION_RESTRICTED_LOWDELAY, &mut err)
        };
        if st.is_null() || err != unsafe_libopus::OPUS_OK {
            bail!("cannot create the Opus encoder ({err})");
        }
        unsafe {
            unsafe_libopus::opus_encoder_ctl!(st, unsafe_libopus::OPUS_SET_BITRATE_REQUEST, BITRATE);
            unsafe_libopus::opus_encoder_ctl!(st, unsafe_libopus::OPUS_SET_COMPLEXITY_REQUEST, 8);
        }
        Ok(Self { st, out: vec![0; 1500] })
    }

    /// One frame of interleaved stereo samples.
    pub(crate) fn encode(&mut self, pcm: &[f32]) -> Result<Bytes> {
        let n = unsafe { unsafe_libopus::opus_encode_float(self.st, pcm.as_ptr(), FRAME as i32, self.out.as_mut_ptr(), self.out.len() as i32) };
        if n < 0 {
            bail!("Opus encoding failed ({n})");
        }
        Ok(Bytes::copy_from_slice(&self.out[..n as usize]))
    }
}

impl Drop for Encoder {
    fn drop(&mut self) {
        unsafe { unsafe_libopus::opus_encoder_destroy(self.st) };
    }
}
