//! The session's quality report ([`SessionReport`]): sampled once a second from the counters
//! the streams keep anyway (nothing is added per frame), summed up when the session ends.

use crate::stats::{Snapshot, Stats};
use kessl_proto::msg::VideoStreamInfo;
use kessl_proto::server::{QualityPoint, SessionReport, StreamQuality, Summary};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Seconds per timeline point at first.
const STEP: u32 = 10;
/// Timeline points at most (even): reaching it, pairs merge and the step doubles.
const MAX_POINTS: usize = 360;

/// Filled once the host accepted the session, read when it ends.
pub type Slot = Arc<Mutex<Option<Collector>>>;

/// Runs `f` on the collector, if the session has one.
pub fn update(slot: &Option<Slot>, f: impl FnOnce(&mut Collector)) {
    if let Some(slot) = slot
        && let Ok(mut collector) = slot.lock()
        && let Some(c) = collector.as_mut()
    {
        f(c);
    }
}

/// What the report says about the session itself.
pub struct Meta {
    pub host_name: String,
    pub session: Option<u64>,
    pub host_computer_id: Option<i64>,
    pub relayed: bool,
    pub bitrate_kbps: u32,
    pub max_fps: u32,
}

/// One second of a stream.
#[derive(Clone, Copy, Default)]
struct Second {
    mbps: f32,
    shown_fps: f32,
    /// Frames received and decoded: without any, the times below mean nothing.
    frames: u64,
    decoded: u64,
    encode_ms: f32,
    decode_ms: f32,
    /// Encode + half the round trip + decode (when all are known).
    latency_ms: Option<f32>,
    lost: u64,
}

struct Stream {
    info: VideoStreamInfo,
    stats: Arc<Stats>,
    prev: Snapshot,
    last: Instant,
    began: Instant,
    seconds: Vec<Second>,
}

impl Stream {
    fn sample(&mut self, rtt_ms: Option<f32>) -> Second {
        let now = self.stats.snapshot();
        let secs = self.last.elapsed().as_secs_f64().max(1e-3);
        let (p, n) = (&self.prev, &now);
        let frames = n.frames_received - p.frames_received;
        let decoded = n.frames_decoded - p.frames_decoded;
        let per = |total: u64, count: u64| if count > 0 { total as f32 / count as f32 / 1000.0 } else { 0.0 };
        let encode_ms = per(n.encode_us_total - p.encode_us_total, frames);
        let decode_ms = per(n.decode_us_total - p.decode_us_total, decoded);
        let second = Second {
            mbps: ((n.bytes_received - p.bytes_received) as f64 * 8.0 / secs / 1e6) as f32,
            shown_fps: ((n.frames_presented - p.frames_presented) as f64 / secs) as f32,
            frames,
            decoded,
            encode_ms,
            decode_ms,
            latency_ms: rtt_ms.filter(|_| frames > 0 && decoded > 0).map(|rtt| encode_ms + rtt / 2.0 + decode_ms),
            lost: n.frames_lost - p.frames_lost,
        };
        self.prev = now;
        self.last = Instant::now();
        self.seconds.push(second);
        second
    }

    fn report(&self) -> StreamQuality {
        let all = |f: fn(&Second) -> f32| self.seconds.iter().map(f).collect::<Vec<_>>();
        let with_frames = |f: fn(&Second) -> f32| self.seconds.iter().filter(|s| s.frames > 0).map(f).collect::<Vec<_>>();
        StreamQuality {
            display_id: self.info.display_id,
            codec: self.info.codec,
            width: self.info.width,
            height: self.info.height,
            fps: self.info.fps,
            seconds: self.last.duration_since(self.began).as_secs_f64(),
            mbps: summary(all(|s| s.mbps)),
            shown_fps: summary(all(|s| s.shown_fps)),
            encode_ms: summary(with_frames(|s| s.encode_ms)),
            decode_ms: summary(self.seconds.iter().filter(|s| s.decoded > 0).map(|s| s.decode_ms).collect()),
            latency_ms: summary(self.seconds.iter().filter_map(|s| s.latency_ms).collect()),
            frames: self.seconds.iter().map(|s| s.frames).sum(),
            frames_lost: self.seconds.iter().map(|s| s.lost).sum(),
            keyframe_requests: self.stats.keyframe_requests.load(Relaxed),
        }
    }
}

/// The timeline point being filled.
#[derive(Default)]
struct Bucket {
    t: u32,
    seconds: u32,
    mbps: f32,
    fps: f32,
    rtt: (f32, u32),
    latency: (f32, u32),
    frames_lost: u32,
    packets_lost: u32,
}

impl Bucket {
    fn point(&self) -> QualityPoint {
        let n = self.seconds.max(1) as f32;
        let mean = |(sum, count): (f32, u32)| if count > 0 { sum / count as f32 } else { 0.0 };
        QualityPoint {
            t: self.t,
            mbps: self.mbps / n,
            fps: self.fps / n,
            rtt_ms: mean(self.rtt),
            latency_ms: mean(self.latency),
            frames_lost: self.frames_lost,
            packets_lost: self.packets_lost,
        }
    }
}

pub struct Collector {
    meta: Meta,
    started: Instant,
    started_at: i64,
    /// Seconds sampled (the timeline's clock).
    ticks: u32,
    rtt: Vec<f32>,
    /// The connection's count of missing packets, when last read.
    dropped: Option<u64>,
    packets_lost: u64,
    live: BTreeMap<u8, Stream>,
    ended: Vec<Stream>,
    timeline: Vec<QualityPoint>,
    step: u32,
    bucket: Bucket,
}

impl Collector {
    pub fn new(meta: Meta) -> Self {
        Self {
            meta,
            started: Instant::now(),
            started_at: SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64),
            ticks: 0,
            rtt: Vec::new(),
            dropped: None,
            packets_lost: 0,
            live: BTreeMap::new(),
            ended: Vec::new(),
            timeline: Vec::new(),
            step: STEP,
            bucket: Bucket::default(),
        }
    }

    pub fn stream_started(&mut self, info: VideoStreamInfo, stats: Arc<Stats>) {
        let now = Instant::now();
        let prev = stats.snapshot();
        let stream = Stream { info, stats, prev, last: now, began: now, seconds: Vec::new() };
        if let Some(old) = self.live.insert(stream.info.stream_id, stream) {
            self.ended.push(old);
        }
    }

    pub fn stream_ended(&mut self, stream_id: u8) {
        if let Some(s) = self.live.remove(&stream_id) {
            self.ended.push(s);
        }
    }

    /// Once a second: `rtt_us` the last round trip (0: none yet), `dropped` the connection's
    /// count of missing packets.
    pub fn tick(&mut self, rtt_us: u64, dropped: u64) {
        let rtt_ms = Some(rtt_us as f32 / 1000.0).filter(|r| *r > 0.0);
        if let Some(rtt) = rtt_ms {
            self.rtt.push(rtt);
        }
        let packets_lost = dropped.saturating_sub(self.dropped.unwrap_or(dropped));
        self.dropped = Some(dropped);
        self.packets_lost += packets_lost;
        if self.bucket.seconds == 0 {
            self.bucket.t = self.ticks;
        }
        self.ticks += 1;
        let b = &mut self.bucket;
        let (mut fps, mut latency) = (0.0f32, None::<f32>);
        for s in self.live.values_mut() {
            let second = s.sample(rtt_ms);
            b.mbps += second.mbps;
            b.frames_lost += second.lost as u32;
            fps = fps.max(second.shown_fps);
            if let Some(l) = second.latency_ms {
                latency = Some(latency.map_or(l, |m| m.max(l)));
            }
        }
        b.fps += fps;
        if let Some(rtt) = rtt_ms {
            b.rtt = (b.rtt.0 + rtt, b.rtt.1 + 1);
        }
        if let Some(l) = latency {
            b.latency = (b.latency.0 + l, b.latency.1 + 1);
        }
        b.packets_lost += packets_lost as u32;
        b.seconds += 1;
        if b.seconds >= self.step {
            self.push_point();
        }
    }

    fn push_point(&mut self) {
        let bucket = std::mem::take(&mut self.bucket);
        self.timeline.push(bucket.point());
        if self.timeline.len() >= MAX_POINTS {
            self.timeline = self.timeline.chunks(2).map(merge).collect();
            self.step *= 2;
        }
    }

    pub fn finish(mut self, error: Option<String>) -> SessionReport {
        if self.bucket.seconds > 0 {
            self.push_point();
        }
        let mut streams: Vec<&Stream> = self.ended.iter().chain(self.live.values()).collect();
        streams.sort_by_key(|s| s.began);
        SessionReport {
            app: env!("CARGO_PKG_VERSION").to_string(),
            session: self.meta.session,
            host_computer_id: self.meta.host_computer_id,
            host_name: self.meta.host_name,
            started_at: self.started_at,
            seconds: self.started.elapsed().as_secs_f64(),
            relayed: self.meta.relayed,
            bitrate_kbps: self.meta.bitrate_kbps,
            max_fps: self.meta.max_fps,
            error,
            rtt_ms: summary(self.rtt),
            packets_lost: self.packets_lost,
            streams: streams.into_iter().map(Stream::report).collect(),
            timeline: self.timeline,
            step: self.step,
        }
    }
}

/// Two points in one: averages, losses summed.
fn merge(pair: &[QualityPoint]) -> QualityPoint {
    let [a, b] = pair else { return pair[0] };
    QualityPoint {
        t: a.t,
        mbps: (a.mbps + b.mbps) / 2.0,
        fps: (a.fps + b.fps) / 2.0,
        rtt_ms: (a.rtt_ms + b.rtt_ms) / 2.0,
        latency_ms: (a.latency_ms + b.latency_ms) / 2.0,
        frames_lost: a.frames_lost + b.frames_lost,
        packets_lost: a.packets_lost + b.packets_lost,
    }
}

fn summary(mut values: Vec<f32>) -> Summary {
    values.retain(|v| v.is_finite());
    if values.is_empty() {
        return Summary::default();
    }
    values.sort_by(f32::total_cmp);
    let at = |q: f32| values[((values.len() - 1) as f32 * q).round() as usize];
    Summary { mean: values.iter().sum::<f32>() / values.len() as f32, p50: at(0.5), p95: at(0.95), max: at(1.0) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kessl_proto::media::VideoCodec;

    fn meta() -> Meta {
        Meta { host_name: "HOST".into(), session: Some(7), host_computer_id: None, relayed: false, bitrate_kbps: 20_000, max_fps: 60 }
    }

    fn info(stream_id: u8) -> VideoStreamInfo {
        VideoStreamInfo { stream_id, endpoint_id: 2, display_id: 0, codec: VideoCodec::H264, width: 1920, height: 1080, fps: 60 }
    }

    #[test]
    fn summaries() {
        assert_eq!(summary(Vec::new()), Summary::default());
        let s = summary((1..=100).map(|v| v as f32).collect());
        assert_eq!((s.p50, s.p95, s.max), (51.0, 95.0, 100.0));
        assert!((s.mean - 50.5).abs() < 1e-3);
    }

    #[test]
    fn seconds_become_a_report() {
        let stats = Arc::new(Stats::default());
        let mut c = Collector::new(meta());
        c.stream_started(info(0), stats.clone());
        for second in 0..25u64 {
            stats.frames_received.fetch_add(60, Relaxed);
            stats.frames_decoded.fetch_add(60, Relaxed);
            stats.frames_presented.fetch_add(60, Relaxed);
            stats.bytes_received.fetch_add(2_500_000, Relaxed);
            stats.encode_us_total.fetch_add(60 * 4_000, Relaxed);
            stats.decode_us_total.fetch_add(60 * 2_000, Relaxed);
            if second == 12 {
                stats.frames_lost.fetch_add(3, Relaxed);
            }
            c.tick(10_000, second * 2);
        }
        let r = c.finish(Some("connection lost".into()));
        assert_eq!(r.session, Some(7));
        assert_eq!(r.packets_lost, 48, "the first reading is the base");
        assert_eq!(r.step, STEP);
        assert_eq!(r.timeline.len(), 3, "two full points and the rest");
        assert_eq!(r.timeline.iter().map(|p| p.frames_lost).sum::<u32>(), 3);
        let s = &r.streams[0];
        assert_eq!((s.frames, s.frames_lost), (1500, 3));
        assert!((s.encode_ms.p50 - 4.0).abs() < 0.01);
        assert!((s.decode_ms.p50 - 2.0).abs() < 0.01);
        assert!((s.latency_ms.p50 - 11.0).abs() < 0.01, "4 + 10 / 2 + 2");
        assert_eq!(r.rtt_ms.p50, 10.0);
    }

    #[test]
    fn long_sessions_keep_a_bounded_timeline() {
        let mut c = Collector::new(meta());
        for _ in 0..(STEP as usize * MAX_POINTS * 3) {
            c.tick(5_000, 0);
        }
        let r = c.finish(None);
        assert!(r.timeline.len() < MAX_POINTS);
        assert!(r.step > STEP);
        assert!(r.timeline.windows(2).all(|w| w[0].t < w[1].t));
    }
}
