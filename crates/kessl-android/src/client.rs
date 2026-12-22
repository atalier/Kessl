//! One session with a host, driven by the app: the core session on a tokio runtime, a thread
//! that follows its events (starts the decoder for the stream to show), and a queue of
//! events the app polls (`pollEvents`), as JSON.

use crate::decoder::{self, Decoder};
use crate::input::AndroidInput;
use anyhow::Result;
use ndk::native_window::NativeWindow;
use kessl_client_core::session::{self, EventSink, InputBridge, UiEvent};
use kessl_client_core::stats::{Snapshot, Stats};
use kessl_client_core::ClientConfig;
use kessl_net::control::ControlSender;
use kessl_proto::msg::ClientMsg;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Events for the app, oldest first.
#[derive(Clone, Default)]
pub struct Events(Arc<Mutex<VecDeque<Value>>>);

impl Events {
    pub fn push(&self, event: Value) {
        let mut q = lock(&self.0);
        if q.len() < 1000 {
            q.push_back(event);
        }
    }

    /// Every pending event, as a JSON array (`None`: none).
    pub fn take(&self) -> Option<String> {
        let mut q = lock(&self.0);
        if q.is_empty() {
            return None;
        }
        let all: Vec<Value> = q.drain(..).collect();
        Some(Value::Array(all).to_string())
    }
}

struct DecoderReport {
    events: Events,
    stream_id: u8,
}

impl decoder::Report for DecoderReport {
    fn started(&self, name: &str) {
        self.events.push(json!({ "type": "decoder", "stream": self.stream_id, "name": name }));
    }
    fn failed(&self, error: &anyhow::Error) {
        self.events.push(json!({ "type": "decoderFailed", "stream": self.stream_id, "error": format!("{error:#}") }));
    }
}

/// The stream on screen and the counters it had at the last stats sample.
struct Shown {
    stats: Arc<Stats>,
    last: Snapshot,
    at: Instant,
}

struct Shared {
    events: Events,
    window: NativeWindow,
    decoder: Mutex<Option<Decoder>>,
    control: Mutex<Option<ControlSender<ClientMsg>>>,
    shown: Mutex<Option<Shown>>,
    rtt_us: Arc<AtomicU64>,
}

pub struct Client {
    pub input: Arc<AndroidInput>,
    muted: Arc<AtomicBool>,
    shared: Arc<Shared>,
    shutdown: tokio::sync::watch::Sender<bool>,
    runtime: Option<tokio::runtime::Runtime>,
    session: Option<tokio::task::JoinHandle<()>>,
    follower: Option<JoinHandle<()>>,
}

impl Client {
    /// `muted`: the session starts without sound; [`Client::set_muted`] changes it.
    /// Connects (in the background) and shows the host's primary display on `window`.
    pub fn start(cfg: ClientConfig, muted: bool, window: NativeWindow) -> Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("kessl-net")
            .enable_all()
            .build()?;
        let events = Events::default();
        let muted = Arc::new(AtomicBool::new(muted));
        let input = Arc::new(AndroidInput::new(events.clone()));
        let rtt_us = Arc::new(AtomicU64::new(0));
        let shared = Arc::new(Shared {
            events: events.clone(),
            window,
            decoder: Mutex::new(None),
            control: Mutex::new(None),
            shown: Mutex::new(None),
            rtt_us: rtt_us.clone(),
        });
        let (sink, ui_events) = EventSink::new();
        let (shutdown, shutdown_rx) = tokio::sync::watch::channel(false);
        let session = {
            let sink = sink.clone();
            let bridge = cfg.input.then(|| input.clone() as Arc<dyn InputBridge>);
            let audio = cfg.audio.then(|| Arc::new(crate::audio::AAudio { muted: muted.clone() }) as Arc<dyn kessl_client_core::audio::AudioOutput>);
            runtime.spawn(async move {
                let res = session::run(cfg, sink.clone(), shutdown_rx, rtt_us, bridge, audio, None).await;
                sink.send(UiEvent::Ended(res));
            })
        };
        let follower = {
            let shared = shared.clone();
            std::thread::Builder::new().name("kessl-events".into()).spawn(move || follow(&shared, &ui_events))?
        };
        Ok(Self { input, muted, shared, shutdown, runtime: Some(runtime), session: Some(session), follower: Some(follower) })
    }

    pub fn poll_events(&self) -> Option<String> {
        self.shared.events.take()
    }

    /// The stream since the last call, as JSON (`None`: nothing on screen yet).
    pub fn stats(&self) -> Option<String> {
        let mut shown = lock(&self.shared.shown);
        let s = shown.as_mut()?;
        let now = s.stats.snapshot();
        let secs = s.at.elapsed().as_secs_f64().max(0.001);
        let sample = Stats::sample(&s.last, &now, secs, self.shared.rtt_us.load(Relaxed));
        s.last = now;
        s.at = Instant::now();
        Some(
            json!({
                "fps": sample.fps, "mbps": sample.mbps, "encodeMs": sample.encode_ms, "decodeMs": sample.decode_ms,
                "rttMs": sample.rtt_ms, "lost": sample.lost, "latencyMs": sample.latency_ms(),
            })
            .to_string(),
        )
    }

    /// Mutes the host's sound here, or plays it again.
    pub fn set_muted(&self, muted: bool) {
        self.muted.store(muted, Relaxed);
    }

    /// Asks the host for another bitrate (kbit/s).
    pub fn set_bitrate(&self, kbps: u32) {
        if let Some(c) = lock(&self.shared.control).as_ref() {
            let _ = c.send(ClientMsg::SetBitrate { kbps });
        }
    }
}

impl Drop for Client {
    /// Disconnects; returns once the decoder has let go of the Surface.
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        if let Some(runtime) = self.runtime.take() {
            if let Some(session) = self.session.take() {
                let _ = runtime.block_on(async { tokio::time::timeout(Duration::from_secs(2), session).await });
            }
            runtime.shutdown_timeout(Duration::from_millis(200));
        }
        // the session is over: the follower sees Ended (or its channel close) and returns
        if let Some(f) = self.follower.take() {
            let _ = f.join();
        }
        lock(&self.shared.decoder).take();
    }
}

/// Follows the session's events until it ends.
fn follow(shared: &Shared, events: &std::sync::mpsc::Receiver<UiEvent>) {
    while let Ok(event) = events.recv() {
        match event {
            UiEvent::Welcome { welcome, control, relayed } => {
                *lock(&shared.control) = Some(control);
                shared.events.push(json!({
                    "type": "connected", "host": welcome.host_name, "relayed": relayed, "displays": welcome.displays,
                }));
            }
            UiEvent::StreamReady { info, frames, stats } => {
                // one stream at a time on a TV or a phone: the newest replaces the one shown
                lock(&shared.decoder).take();
                let Some(control) = lock(&shared.control).clone() else { continue };
                let window = shared.window.clone();
                let report = DecoderReport { events: shared.events.clone(), stream_id: info.stream_id };
                shared.events.push(json!({ "type": "stream", "info": info }));
                *lock(&shared.shown) = Some(Shown { stats: stats.clone(), last: stats.snapshot(), at: Instant::now() });
                match Decoder::start(info, frames, stats, window, control, report) {
                    Ok(d) => *lock(&shared.decoder) = Some(d),
                    Err(e) => shared.events.push(json!({ "type": "decoderFailed", "error": format!("{e:#}") })),
                }
            }
            UiEvent::StreamEnded { stream_id } => {
                let mut decoder = lock(&shared.decoder);
                if decoder.as_ref().is_some_and(|d| d.stream_id == stream_id) {
                    decoder.take();
                    lock(&shared.shown).take();
                }
                shared.events.push(json!({ "type": "streamEnded", "stream": stream_id }));
            }
            UiEvent::DisplayError { display_id, reason } => {
                shared.events.push(json!({ "type": "displayError", "display": display_id, "reason": reason }));
            }
            UiEvent::Displays(displays) => shared.events.push(json!({ "type": "displays", "displays": displays })),
            UiEvent::GamepadRefused { .. } => {} // told by the input bridge
            UiEvent::Bitrate { .. } | UiEvent::Files(_) | UiEvent::File(_) | UiEvent::Control { .. } => {}
            UiEvent::Ended(res) => {
                lock(&shared.decoder).take();
                let error = res.err().map(|e| format!("{e:#}"));
                shared.events.push(json!({ "type": "ended", "error": error }));
                return;
            }
        }
    }
}
