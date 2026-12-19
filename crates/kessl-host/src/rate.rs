//! Adaptive bitrate, per guest: the guest's chosen bitrate is a ceiling; below it, the host
//! follows what the network to that guest carries. Every [`TICK`] it reads the QUIC
//! connection's counters:
//! * lost packets (the path drops what we send),
//! * the round trip rising above its recent minimum (a queue builds up somewhere on the path),
//! * datagrams waiting in quinn's send buffer (the congestion controller holds video back:
//!   past a few frames' worth, they will be dropped or arrive late),
//! * keyframe requests from the guest (frames FEC could not recover).
//!
//! Any of them cuts the bitrate at once (multiplicative decrease, at most once per second so
//! the cut can show its effect); a clean link raises it slowly back toward the ceiling
//! (additive increase, after a few calm seconds). A shared display is encoded once for every
//! guest watching it: its encoder runs at the lowest of their bitrates.

use std::time::Duration;

/// How often the link is sampled.
pub const TICK: Duration = Duration::from_millis(500);
/// Lowest bitrate the controller goes down to (kbit/s): below it, video is not worth it.
const FLOOR_KBPS: u32 = 1_000;
/// Decrease factor on congestion.
const DECREASE: f64 = 0.7;
/// Minimum time between two decreases.
const DECREASE_HOLD: Duration = Duration::from_secs(1);
/// Calm time before each increase.
const INCREASE_HOLD: Duration = Duration::from_secs(3);
/// Window of the minimum round trip (the path's base latency).
const MIN_RTT_WINDOW: Duration = Duration::from_secs(10);

/// One tick of the link to a guest.
#[derive(Debug, Clone, Copy, Default)]
pub struct LinkSample {
    pub rtt: Duration,
    /// Packets sent and lost during the tick.
    pub sent_packets: u64,
    pub lost_packets: u64,
    /// Bytes of datagrams waiting to be sent.
    pub queued_bytes: u64,
    /// Keyframe requests of the guest during the tick.
    pub keyframe_requests: u32,
}

/// Why the bitrate went down (logs, metrics).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Congestion {
    Loss,
    Delay,
    Backlog,
    Recovery,
}

#[derive(Debug)]
pub struct RateController {
    ceiling_kbps: u32,
    current_kbps: u32,
    /// Since the last change (decrease or increase).
    since_change: Duration,
    since_decrease: Duration,
    min_rtt: Option<Duration>,
    /// The window's minimum so far, and its age: becomes `min_rtt` when the window ends.
    window_min: Option<Duration>,
    window_age: Duration,
    /// Ticks in a row with the round trip inflated (one alone may be noise).
    delayed_ticks: u32,
}

impl RateController {
    pub fn new(ceiling_kbps: u32) -> Self {
        Self {
            ceiling_kbps,
            current_kbps: ceiling_kbps,
            since_change: Duration::ZERO,
            since_decrease: DECREASE_HOLD,
            min_rtt: None,
            window_min: None,
            window_age: Duration::ZERO,
            delayed_ticks: 0,
        }
    }

    pub fn current_kbps(&self) -> u32 {
        self.current_kbps
    }

    pub fn ceiling_kbps(&self) -> u32 {
        self.ceiling_kbps
    }

    /// The guest chose another bitrate: the new ceiling. Lowered, it applies at once; raised,
    /// the controller climbs toward it (the link said what it carries so far).
    pub fn set_ceiling(&mut self, kbps: u32) {
        self.ceiling_kbps = kbps;
        if self.current_kbps > kbps {
            self.current_kbps = kbps;
        }
        self.since_change = INCREASE_HOLD; // may climb at the next calm tick
    }

    fn floor(&self) -> u32 {
        FLOOR_KBPS.min(self.ceiling_kbps)
    }

    fn track_rtt(&mut self, rtt: Duration) {
        if rtt.is_zero() {
            return;
        }
        self.window_min = Some(self.window_min.map_or(rtt, |m| m.min(rtt)));
        self.min_rtt = Some(self.min_rtt.map_or(rtt, |m| m.min(rtt)));
        self.window_age += TICK;
        if self.window_age >= MIN_RTT_WINDOW {
            // the base latency may have grown (another route): forget older minimums
            self.min_rtt = self.window_min;
            self.window_min = None;
            self.window_age = Duration::ZERO;
        }
    }

    fn congestion(&mut self, s: &LinkSample) -> Option<Congestion> {
        // 3 % of the packets, and a few at least (a single loss on a quiet link is noise)
        if s.lost_packets >= 3 && s.lost_packets * 100 >= s.sent_packets.max(1) * 3 {
            return Some(Congestion::Loss);
        }
        // more than ~60 ms of video waiting at the current rate (backlog in the send buffer)
        let backlog_limit = (self.current_kbps as u64 * 1000 / 8) * 60 / 1000;
        if s.queued_bytes > backlog_limit.max(64 * 1024) {
            return Some(Congestion::Backlog);
        }
        if s.keyframe_requests > 0 {
            return Some(Congestion::Recovery);
        }
        let inflated = self
            .min_rtt
            .is_some_and(|min| !s.rtt.is_zero() && s.rtt > min + (min / 2).max(Duration::from_millis(15)));
        self.delayed_ticks = if inflated { self.delayed_ticks + 1 } else { 0 };
        (self.delayed_ticks >= 2).then_some(Congestion::Delay)
    }

    /// One tick: the new bitrate if it changed, and why it went down.
    pub fn update(&mut self, s: LinkSample) -> Option<(u32, Option<Congestion>)> {
        self.since_change += TICK;
        self.since_decrease += TICK;
        let congestion = self.congestion(&s);
        // after the queue check: an inflated round trip must not become the new base
        if congestion.is_none() {
            self.track_rtt(s.rtt);
        }
        match congestion {
            Some(why) => {
                if self.since_decrease < DECREASE_HOLD || self.current_kbps <= self.floor() {
                    return None;
                }
                let next = ((self.current_kbps as f64 * DECREASE) as u32).max(self.floor());
                self.current_kbps = next;
                self.since_change = Duration::ZERO;
                self.since_decrease = Duration::ZERO;
                self.delayed_ticks = 0;
                Some((next, Some(why)))
            }
            None => {
                if self.since_change < INCREASE_HOLD || self.current_kbps >= self.ceiling_kbps {
                    return None;
                }
                // +8 % and 250 kbit/s: a few seconds from the floor to tens of Mbit/s
                let next = ((self.current_kbps as f64 * 1.08) as u32 + 250).min(self.ceiling_kbps);
                self.current_kbps = next;
                self.since_change = Duration::from_secs(2); // the next step a second later
                Some((next, None))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn calm(rtt_ms: u64) -> LinkSample {
        LinkSample { rtt: Duration::from_millis(rtt_ms), sent_packets: 1000, ..Default::default() }
    }

    #[test]
    fn steady_link_keeps_the_ceiling() {
        let mut c = RateController::new(20_000);
        for _ in 0..100 {
            assert_eq!(c.update(calm(20)), None);
        }
        assert_eq!(c.current_kbps(), 20_000);
    }

    #[test]
    fn loss_cuts_then_recovers() {
        let mut c = RateController::new(20_000);
        c.update(calm(20));
        let lossy = LinkSample { lost_packets: 80, ..calm(20) };
        assert_eq!(c.update(lossy), Some((14_000, Some(Congestion::Loss))));
        // held: no second cut within a second
        assert_eq!(c.update(lossy), None);
        assert_eq!(c.update(lossy), Some((9_800, Some(Congestion::Loss))));
        // calm again: climbs back to the ceiling, never above
        let mut last = c.current_kbps();
        for _ in 0..200 {
            if let Some((kbps, why)) = c.update(calm(20)) {
                assert!(why.is_none() && kbps > last && kbps <= 20_000);
                last = kbps;
            }
        }
        assert_eq!(c.current_kbps(), 20_000);
    }

    #[test]
    fn a_few_lost_packets_are_noise() {
        let mut c = RateController::new(20_000);
        assert_eq!(c.update(LinkSample { lost_packets: 2, ..calm(20) }), None);
        assert_eq!(c.update(LinkSample { lost_packets: 5, sent_packets: 1000, ..calm(20) }), None);
    }

    #[test]
    fn rising_round_trip_means_a_queue() {
        let mut c = RateController::new(20_000);
        for _ in 0..4 {
            c.update(calm(20));
        }
        assert_eq!(c.update(calm(60)), None, "one slow tick is noise");
        assert_eq!(c.update(calm(60)), Some((14_000, Some(Congestion::Delay))));
    }

    #[test]
    fn backlog_and_keyframes() {
        let mut c = RateController::new(20_000);
        let backlog = LinkSample { queued_bytes: 1 << 20, ..calm(20) };
        assert_eq!(c.update(backlog), Some((14_000, Some(Congestion::Backlog))));
        let mut c = RateController::new(20_000);
        let lost_frame = LinkSample { keyframe_requests: 1, ..calm(20) };
        assert_eq!(c.update(lost_frame), Some((14_000, Some(Congestion::Recovery))));
    }

    #[test]
    fn never_below_the_floor_and_ceiling_changes() {
        let mut c = RateController::new(3_000);
        let lossy = LinkSample { lost_packets: 500, ..calm(20) };
        for _ in 0..40 {
            c.update(lossy);
        }
        assert_eq!(c.current_kbps(), 1_000);
        c.set_ceiling(500);
        assert_eq!(c.current_kbps(), 500, "a lower ceiling applies at once");
        c.set_ceiling(10_000);
        assert_eq!(c.current_kbps(), 500, "a higher one is climbed to");
        assert!(matches!(c.update(calm(20)), Some((kbps, None)) if kbps > 500));
    }
}
