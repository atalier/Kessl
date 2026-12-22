//! Plays the host's sound with AAudio (low latency, 48 kHz stereo float; Android converts to
//! the output's format). The stream pulls from the ring on its own thread.

use anyhow::Result;
use ndk::audio::{
    AudioCallbackResult, AudioDirection, AudioFormat, AudioPerformanceMode, AudioSharingMode, AudioStream,
    AudioStreamBuilder, AudioUsage,
};
use kessl_client_core::audio::{AudioOutput, AudioRing, CHANNELS, SAMPLE_RATE};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

pub struct AAudio {
    /// Set by the app's menu.
    pub muted: Arc<AtomicBool>,
}

struct Player(AudioStream);

// AAudio streams may be stopped and closed from any thread
unsafe impl Send for Player {}

impl Drop for Player {
    fn drop(&mut self) {
        let _ = self.0.request_stop();
    }
}

impl AudioOutput for AAudio {
    fn muted(&self) -> bool {
        self.muted.load(Ordering::Relaxed)
    }

    fn start(&self, ring: Arc<AudioRing>) -> Result<Box<dyn Send>> {
        let stream = AudioStreamBuilder::new()?
            .direction(AudioDirection::Output)
            .format(AudioFormat::PCM_Float)
            .channel_count(CHANNELS as i32)
            .sample_rate(SAMPLE_RATE as i32)
            .performance_mode(AudioPerformanceMode::LowLatency)
            .sharing_mode(AudioSharingMode::Shared)
            .usage(AudioUsage::Game)
            .data_callback(Box::new(move |_stream, data, frames| {
                // SAFETY: AAudio hands `frames` frames of the stream's format (float, stereo)
                let out = unsafe { std::slice::from_raw_parts_mut(data as *mut f32, frames.max(0) as usize * CHANNELS) };
                ring.pull(out);
                AudioCallbackResult::Continue
            }))
            .error_callback(Box::new(|_stream, e| tracing::warn!("audio output: {e:?} (sound stops)")))
            .open_stream()?;
        stream.request_start()?;
        tracing::info!(
            "audio: playing the host's sound ({} Hz, {} frames per burst, {} buffered)",
            stream.sample_rate(),
            stream.frames_per_burst(),
            stream.buffer_size_in_frames()
        );
        Ok(Box::new(Player(stream)))
    }
}
