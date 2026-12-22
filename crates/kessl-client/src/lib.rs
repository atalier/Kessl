//! kessl client for Windows: connects to a host through a share link and displays it. The
//! network session is [`kessl_client_core`]'s; this crate decodes, renders and captures input.
//!
//! Threads: main (UI: [`controller`] and the stream windows), one render thread per window
//! (decode + overlay + present), tokio workers (Kyber network session).

mod audio;
mod controller;
mod gamepad;
mod input;
mod overlay;
mod render;
mod viewer;

pub use kessl_client_core::{ClientConfig, DisplaySelection, Target};

use anyhow::{Result, bail};
use kessl_client_core::quality;
use kessl_client_core::session::{self, EventSink, InputBridge, UiEvent};
use kessl_proto::server::SessionReport;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::time::Duration;

/// Runs the client until its windows are closed or the session ends.
pub fn run(cfg: ClientConfig) -> Result<()> {
    run_with(cfg, |_| (), |_| ())
}

/// Like [`run`]; `on_connected` gets the host's name once it accepted the connection, and
/// `on_report` (with [`ClientConfig::reports`]) the session's quality when it ends.
pub fn run_with(mut cfg: ClientConfig, on_connected: impl FnOnce(&str), on_report: impl FnOnce(SessionReport)) -> Result<()> {
    kessl_media::capture::set_dpi_awareness();
    cfg.codecs.retain(|c| {
        let ok = kessl_media::decoder::is_supported(*c);
        if !ok {
            tracing::warn!("no {c:?} decoder on this machine, not offered to the host");
        }
        ok
    });
    kessl_net::init();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("kessl-net")
        .enable_all()
        .build()?;

    let rtt_us = Arc::new(AtomicU64::new(0));
    let quality: Option<quality::Slot> = cfg.reports.then(Default::default);
    let (sink, events) = EventSink::new();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let input = if cfg.input {
        // the self test must not touch the local clipboard
        let clipboard = std::env::var("KESSL_INPUT_SELFTEST").is_err();
        match input::ClientInput::new(clipboard, sink.clone()) {
            Ok(i) => Some(i),
            Err(e) => {
                tracing::warn!("input disabled: {e:#}");
                None
            }
        }
    } else {
        None
    };

    let muted = Arc::new(AtomicBool::new(false));
    let session = {
        let sink = sink.clone();
        let cfg = cfg.clone();
        let rtt_us = rtt_us.clone();
        let input = input.clone().map(|i| i as Arc<dyn InputBridge>);
        let quality = quality.clone();
        let audio = cfg.audio.then(|| Arc::new(audio::Wasapi { muted: muted.clone() }) as Arc<dyn kessl_client_core::audio::AudioOutput>);
        runtime.spawn(async move {
            let res = session::run(cfg, sink.clone(), shutdown_rx, rtt_us, input, audio, quality).await;
            sink.send(UiEvent::Ended(res));
        })
    };
    let stop = |runtime: tokio::runtime::Runtime| {
        let _ = shutdown_tx.send(true);
        let _ = runtime.block_on(async { tokio::time::timeout(Duration::from_secs(2), session).await });
        runtime.shutdown_timeout(Duration::from_millis(200));
    };

    // through a server: route, direct attempts, then maybe the relay. Another account's
    // computer answers the server only once the person there accepts (the server gives up
    // after 45 s): the server says when it fails, this is for a host that never answers.
    let wait = match cfg.target {
        Target::Computer { .. } => Duration::from_secs(90),
        _ => Duration::from_secs(30),
    };
    let (welcome, control, relayed) = match events.recv_timeout(wait) {
        Ok(UiEvent::Welcome { welcome, control, relayed }) => (welcome, control, relayed),
        Ok(UiEvent::Ended(res)) => {
            stop(runtime);
            return res.and_then(|()| bail!("the host closed the connection"));
        }
        Ok(_) => {
            stop(runtime);
            bail!("unexpected session event before Welcome");
        }
        Err(_) => {
            stop(runtime);
            bail!("timed out waiting for the host");
        }
    };

    on_connected(&welcome.host_name);
    let primary = welcome.displays.iter().find(|d| d.primary).or(welcome.displays.first()).map_or(0, |d| d.id);
    let displays = match &cfg.displays {
        DisplaySelection::Primary => vec![primary],
        DisplaySelection::All if !welcome.displays.is_empty() => welcome.displays.iter().map(|d| d.id).collect(),
        DisplaySelection::All => vec![primary],
        DisplaySelection::These(ids) => ids.clone(),
    };
    let muted = cfg.audio.then_some(muted);
    let (ui, actions) =
        controller::SessionUi::new(welcome.host_name, welcome.displays, input, cfg.bitrate_kbps, rtt_us, relayed, muted);
    let result = (|| {
        let mut controller = controller::Controller::new(ui, control, events, &sink, actions)?;
        controller.follow_all = cfg.displays == DisplaySelection::All;
        for id in &displays {
            controller.open_viewer(*id)?;
        }
        if cfg.displays == DisplaySelection::All {
            controller.sync_displays();
        }
        if cfg.fullscreen {
            controller.fullscreen_all();
        }
        if cfg.record {
            controller.record_all();
        }
        controller.send_on_open = cfg.send_files.clone();
        let mut controller = controller.run();
        controller.result.take().unwrap_or(Ok(()))
    })();
    stop(runtime);
    let collector = quality.and_then(|slot| slot.lock().ok()?.take());
    if let Some(collector) = collector {
        on_report(collector.finish(result.as_ref().err().map(|e| format!("{e:#}"))));
    }
    result
}
