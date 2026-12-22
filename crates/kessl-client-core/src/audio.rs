//! The host's sound: Opus frames from a Kyber audio endpoint, decoded into an [`AudioRing`]
//! that the platform's player ([`AudioOutput`]) empties.
//!
//! Latency: the ring starts playing once [`START_MS`] are buffered and drops the oldest
//! samples beyond [`MAX_MS`] (the network delivered a burst, or the player is slower than the
//! host); when it runs dry it plays silence and waits for [`START_MS`] again.

use anyhow::{Result, bail};
use kessl_net::kymux_types::{AVPacket, AudioClientEndpoint};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};

pub const SAMPLE_RATE: u32 = 48_000;
pub const CHANNELS: usize = 2;
/// Most samples per channel in one Opus packet (120 ms).
const MAX_FRAME: usize = 5760;
/// Lost frames are concealed up to this much (longer gaps are silence).
const MAX_CONCEALED_MS: u32 = 60;

/// Buffered before playing (after the start or a gap).
pub const START_MS: usize = 50;
/// Buffered at most: older samples are dropped beyond.
pub const MAX_MS: usize = 150;

const fn samples(ms: usize) -> usize {
    ms * SAMPLE_RATE as usize / 1000 * CHANNELS
}

/// Interleaved stereo float samples between the decoder and the player.
#[derive(Default)]
pub struct AudioRing {
    state: Mutex<RingState>,
}

#[derive(Default)]
struct RingState {
    samples: VecDeque<f32>,
    playing: bool,
    /// Samples dropped (late) and missing (silence played), for statistics.
    dropped: u64,
    underruns: u64,
    /// Samples received, and the loudest: a silent host and a broken stream sound the same.
    received: u64,
    peak: f32,
}

impl AudioRing {
    fn lock(&self) -> std::sync::MutexGuard<'_, RingState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn push(&self, pcm: &[f32]) {
        let mut s = self.lock();
        s.received += pcm.len() as u64;
        s.peak = pcm.iter().fold(s.peak, |m, v| m.max(v.abs()));
        s.samples.extend(pcm);
        if s.samples.len() > samples(MAX_MS) {
            // back to the start level: a steady overflow would otherwise drop a bit every time
            let extra = s.samples.len() - samples(START_MS);
            s.samples.drain(..extra);
            s.dropped += extra as u64;
        }
    }

    /// Fills `out` (interleaved stereo): the samples due, or silence.
    pub fn pull(&self, out: &mut [f32]) {
        let mut s = self.lock();
        if !s.playing && s.samples.len() >= samples(START_MS) {
            s.playing = true;
        }
        let n = if s.playing { out.len().min(s.samples.len()) } else { 0 };
        for (o, v) in out.iter_mut().zip(s.samples.drain(..n)) {
            *o = v;
        }
        out[n..].fill(0.0);
        if s.playing && n < out.len() {
            s.playing = false;
            s.underruns += 1;
        }
    }

    /// Milliseconds buffered.
    pub fn buffered_ms(&self) -> f32 {
        self.lock().samples.len() as f32 * 1000.0 / (SAMPLE_RATE as f32 * CHANNELS as f32)
    }
}

/// The platform's player: plays what the ring holds until the returned guard is dropped.
pub trait AudioOutput: Send + Sync + 'static {
    fn start(&self, ring: Arc<AudioRing>) -> Result<Box<dyn Send>>;

    /// The user muted the host's sound: silence is played in its place, and the stream goes on
    /// (unmuting is immediate).
    fn muted(&self) -> bool {
        false
    }
}

struct Decoder(*mut unsafe_libopus::OpusDecoder);

// used by one task at a time
unsafe impl Send for Decoder {}

impl Decoder {
    fn new() -> Result<Self> {
        let mut err = 0;
        let st = unsafe { unsafe_libopus::opus_decoder_create(SAMPLE_RATE as i32, CHANNELS as i32, &mut err) };
        if st.is_null() || err != unsafe_libopus::OPUS_OK {
            bail!("cannot create the Opus decoder ({err})");
        }
        Ok(Self(st))
    }

    /// Decodes a packet (None: conceals one lost frame of `frame` samples); returns samples per channel.
    fn decode(&mut self, packet: Option<&[u8]>, frame: usize, pcm: &mut [f32]) -> i32 {
        let (data, len) = packet.map_or((std::ptr::null(), 0), |p| (p.as_ptr(), p.len() as i32));
        let max = if packet.is_some() { MAX_FRAME } else { frame.min(MAX_FRAME) };
        unsafe { unsafe_libopus::opus_decode_float(self.0, data, len, pcm.as_mut_ptr(), max as i32, 0) }
    }
}

impl Drop for Decoder {
    fn drop(&mut self) {
        unsafe { unsafe_libopus::opus_decoder_destroy(self.0) };
    }
}

/// Receives, decodes and plays the host's sound until the stream ends.
pub async fn recv_audio(endpoint: AudioClientEndpoint, output: Arc<dyn AudioOutput>) -> Result<()> {
    let mut recv = endpoint.ready().await?;
    let ring = Arc::new(AudioRing::default());
    let _player = output.start(ring.clone())?;
    /// How the sound went, said when it stops (also when the session task is aborted).
    struct Summary(Arc<AudioRing>, std::time::Instant);
    impl Drop for Summary {
        fn drop(&mut self) {
            let s = self.0.lock();
            tracing::info!(
                "audio: stopped after {:.0} s: {:.1} s received (peak {:.3}), {} underruns, {:.0} ms dropped",
                self.1.elapsed().as_secs_f32(),
                s.received as f32 / (SAMPLE_RATE as f32 * CHANNELS as f32),
                s.peak,
                s.underruns,
                s.dropped as f32 * 1000.0 / (SAMPLE_RATE as f32 * CHANNELS as f32)
            );
        }
    }
    let _summary = Summary(ring.clone(), std::time::Instant::now());
    let mut decoder = Decoder::new()?;
    let mut pcm = vec![0f32; MAX_FRAME * CHANNELS];
    let mut frame = 480usize;
    let mut packets = 0u64;
    let mut undecodable = false;
    while let Some(packet) = recv.recv().await? {
        match packet {
            AVPacket::Codec(c) => {
                if c.header.frame_size > 0 {
                    frame = c.header.frame_size as usize;
                }
                tracing::info!("audio: Opus, {} ms frames, {START_MS} ms buffered", frame * 1000 / SAMPLE_RATE as usize);
            }
            // OpusHead: tells nothing the codec packet does not
            AVPacket::Media(m) if m.header.is_config => {}
            AVPacket::Media(m) => {
                let n = decoder.decode(Some(&m.payload), frame, &mut pcm);
                if n > 0 {
                    let pcm = &mut pcm[..n as usize * CHANNELS];
                    if output.muted() {
                        pcm.fill(0.0);
                    }
                    ring.push(pcm);
                } else if !std::mem::replace(&mut undecodable, true) {
                    tracing::warn!("audio: a packet cannot be decoded ({n})");
                }
                packets += 1;
                if packets.is_multiple_of(3000) {
                    let buffered = ring.buffered_ms();
                    let s = ring.lock();
                    tracing::debug!("audio: {buffered:.0} ms buffered, {} underruns, {} samples dropped", s.underruns, s.dropped);
                }
            }
            AVPacket::Hole(h) => {
                // lost frames: Opus makes up something plausible, better than a click
                let mut missing = h.header.missing_audio_samples.min(MAX_CONCEALED_MS * SAMPLE_RATE / 1000) as usize;
                while missing > 0 {
                    let n = decoder.decode(None, frame.min(missing), &mut pcm);
                    if n <= 0 {
                        break;
                    }
                    if output.muted() {
                        pcm.fill(0.0);
                    }
                    ring.push(&pcm[..n as usize * CHANNELS]);
                    missing = missing.saturating_sub(n as usize);
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn older_guests_ignore_the_config_packet() {
        // they decode it like a frame: it must fail, not play a noise
        let mut pcm = vec![0f32; MAX_FRAME * CHANNELS];
        assert!(Decoder::new().unwrap().decode(Some(b"OpusHead\x01\x02\0\0\x80\xbb\0\0\0\0\0"), 480, &mut pcm) <= 0);
    }

    #[test]
    fn ring_waits_then_plays_then_trims() {
        let ring = AudioRing::default();
        let mut out = vec![1f32; 960];
        ring.push(&vec![0.5; samples(START_MS) - 2]);
        ring.pull(&mut out);
        assert!(out.iter().all(|&v| v == 0.0), "not enough buffered yet: silence");
        ring.push(&[0.5, 0.5]);
        ring.pull(&mut out);
        assert!(out.iter().all(|&v| v == 0.5));
        ring.push(&vec![0.25; samples(MAX_MS) + 100]);
        assert!(ring.buffered_ms() <= START_MS as f32 + 0.01);
    }

    #[test]
    fn opus_round_trip() {
        let mut err = 0;
        let enc = unsafe { unsafe_libopus::opus_encoder_create(48_000, 2, unsafe_libopus::OPUS_APPLICATION_RESTRICTED_LOWDELAY, &mut err) };
        assert_eq!(err, unsafe_libopus::OPUS_OK);
        let mut dec = Decoder::new().unwrap();
        let mut pcm = vec![0f32; MAX_FRAME * CHANNELS];
        let mut energy = 0f32;
        for f in 0..20 {
            let input: Vec<f32> = (0..480)
                .flat_map(|i| {
                    let v = 0.3 * ((f * 480 + i) as f32 * 2.0 * std::f32::consts::PI * 440.0 / 48_000.0).sin();
                    [v, v]
                })
                .collect();
            let mut packet = [0u8; 1500];
            let n = unsafe { unsafe_libopus::opus_encode_float(enc, input.as_ptr(), 480, packet.as_mut_ptr(), 1500) };
            assert!(n > 0);
            assert_eq!(dec.decode(Some(&packet[..n as usize]), 480, &mut pcm), 480);
            energy += pcm[..960].iter().map(|v| v * v).sum::<f32>();
        }
        assert!(energy > 100.0, "the tone comes back");
        assert_eq!(dec.decode(None, 480, &mut pcm), 480, "a lost frame is concealed");
        unsafe { unsafe_libopus::opus_encoder_destroy(enc) };
    }
}
