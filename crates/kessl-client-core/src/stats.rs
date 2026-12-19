//! Streaming statistics: counters shared by a stream's network task and its render thread,
//! and per-second samples for the metrics overlay.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// Counters of one video stream.
#[derive(Default)]
pub struct Stats {
    pub frames_received: AtomicU64,
    pub bytes_received: AtomicU64,
    pub frames_lost: AtomicU64,
    pub keyframe_requests: AtomicU64,
    pub frames_decoded: AtomicU64,
    pub decode_us_total: AtomicU64,
    pub frames_presented: AtomicU64,
    pub encode_us_total: AtomicU64,
}

#[derive(Default, Clone, Copy)]
pub struct Snapshot {
    pub frames_received: u64,
    pub bytes_received: u64,
    pub frames_lost: u64,
    pub frames_decoded: u64,
    pub decode_us_total: u64,
    pub frames_presented: u64,
    pub encode_us_total: u64,
}

/// One second of a stream.
#[derive(Default, Clone, Copy)]
pub struct Sample {
    pub fps: f32,
    pub mbps: f32,
    pub encode_ms: f32,
    pub decode_ms: f32,
    pub rtt_ms: f32,
    pub lost: u64,
}

impl Sample {
    /// Host encode + network one way + client decode.
    pub fn latency_ms(&self) -> f32 {
        self.encode_ms + self.rtt_ms / 2.0 + self.decode_ms
    }

    pub fn summary(&self) -> String {
        format!(
            "{:.0} fps · {:.1} Mbit/s · encode {:.1} ms · decode {:.1} ms · RTT {:.1} ms · lost {}",
            self.fps, self.mbps, self.encode_ms, self.decode_ms, self.rtt_ms, self.lost
        )
    }
}

impl Stats {
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            frames_received: self.frames_received.load(Relaxed),
            bytes_received: self.bytes_received.load(Relaxed),
            frames_lost: self.frames_lost.load(Relaxed),
            frames_decoded: self.frames_decoded.load(Relaxed),
            decode_us_total: self.decode_us_total.load(Relaxed),
            frames_presented: self.frames_presented.load(Relaxed),
            encode_us_total: self.encode_us_total.load(Relaxed),
        }
    }

    /// The activity between two snapshots taken `secs` apart.
    pub fn sample(prev: &Snapshot, now: &Snapshot, secs: f64, rtt_us: u64) -> Sample {
        let frames = (now.frames_received - prev.frames_received).max(1);
        let decoded = (now.frames_decoded - prev.frames_decoded).max(1);
        Sample {
            fps: ((now.frames_presented - prev.frames_presented) as f64 / secs) as f32,
            mbps: ((now.bytes_received - prev.bytes_received) as f64 * 8.0 / secs / 1e6) as f32,
            encode_ms: ((now.encode_us_total - prev.encode_us_total) as f64 / frames as f64 / 1000.0) as f32,
            decode_ms: ((now.decode_us_total - prev.decode_us_total) as f64 / decoded as f64 / 1000.0) as f32,
            rtt_ms: rtt_us as f32 / 1000.0,
            lost: now.frames_lost,
        }
    }
}

/// The last minute of samples.
#[derive(Default)]
pub struct History {
    pub samples: VecDeque<Sample>,
}

impl History {
    pub const LEN: usize = 60;

    pub fn push(&mut self, s: Sample) {
        if self.samples.len() == Self::LEN {
            self.samples.pop_front();
        }
        self.samples.push_back(s);
    }

    pub fn last(&self) -> Option<&Sample> {
        self.samples.back()
    }

    pub fn clear(&mut self) {
        self.samples.clear();
    }
}
