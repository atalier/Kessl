//! Wayland screen sharing: the screen-cast portal (xdg-desktop-portal), then the PipeWire
//! streams it opens, one per shared monitor.
//!
//! The portal asks the user which screens to share, once: its restore token (kept in
//! `~/.config/kessl/portal-token`) lets later sessions start without asking, until the user
//! revokes it. The session lives as long as the host (a thread keeps it open). The pointer is
//! drawn into the image (`CursorMode::EMBEDDED`): kynput cannot read it on Wayland.

use crate::capture::{Frame, PixelFormat};
use crate::display::{Display, Source};
use anyhow::{Context, Result, anyhow, bail};
use ashpd::desktop::PersistMode;
use ashpd::desktop::screencast::{CursorMode, Screencast, SelectSourcesOptions, SourceType};
use parking_lot::{Condvar, Mutex};
use pipewire as pw;
use std::os::fd::{AsFd, OwnedFd};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

/// A screen of the portal session.
#[derive(Clone, Debug)]
struct StreamInfo {
    node_id: u32,
    name: String,
    position: (i32, i32),
    size: (u32, u32),
}

struct Session {
    remote: OwnedFd,
    streams: Vec<StreamInfo>,
}

/// The session of this process, started by the first [`displays`].
static SESSION: OnceLock<Result<Session, String>> = OnceLock::new();

fn token_file() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(base.join("kessl").join("portal-token"))
}

/// Starts the session (the user picks the screens, the first time) on a thread of its own,
/// which keeps it open while the process runs.
fn start() -> Result<Session, String> {
    let (tx, rx) = std::sync::mpsc::channel();
    let spawned = std::thread::Builder::new().name("kessl-portal".into()).spawn(move || {
        let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
            Ok(r) => r,
            Err(e) => {
                let _ = tx.send(Err(format!("{e}")));
                return;
            }
        };
        runtime.block_on(async move {
            match open().await {
                Ok((session, proxy, ashpd_session)) => {
                    let _ = tx.send(Ok(session));
                    // the portal closes the session when its D-Bus connection goes
                    let _keep = (proxy, ashpd_session);
                    std::future::pending::<()>().await;
                }
                Err(e) => {
                    let _ = tx.send(Err(format!("{e:#}")));
                }
            }
        });
    });
    if let Err(e) = spawned {
        return Err(e.to_string());
    }
    // the user may take a while to pick the screens
    rx.recv_timeout(Duration::from_secs(300)).map_err(|_| "the screen sharing portal did not answer".to_string())?
}

type Opened = (Session, Screencast, ashpd::desktop::Session<Screencast>);

async fn open() -> Result<Opened> {
    let proxy = Screencast::new().await.context("no screen sharing portal (xdg-desktop-portal) on this desktop")?;
    let session = proxy.create_session(Default::default()).await.context("the portal refuses a screen cast session")?;
    let token = token_file().and_then(|f| std::fs::read_to_string(f).ok()).map(|t| t.trim().to_string());
    proxy
        .select_sources(
            &session,
            SelectSourcesOptions::default()
                .set_cursor_mode(CursorMode::EMBEDDED)
                .set_sources(SourceType::MONITOR)
                .set_multiple(true)
                .set_persist_mode(PersistMode::ExplicitlyRevoked)
                .set_restore_token(token.as_deref().filter(|t| !t.is_empty())),
        )
        .await
        .context("the portal refuses the screens")?;
    tracing::info!("screen sharing: waiting for the portal (it asks which screens to share, the first time)");
    let response = proxy
        .start(&session, None, Default::default())
        .await
        .context("the portal did not start")?
        .response()
        .context("screen sharing was not allowed")?;
    if let (Some(token), Some(file)) = (response.restore_token(), token_file()) {
        if let Some(dir) = file.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if let Err(e) = std::fs::write(&file, token) {
            tracing::warn!("cannot keep the portal's permission ({}): {e}", file.display());
        }
    }
    let streams: Vec<StreamInfo> = response
        .streams()
        .iter()
        .enumerate()
        .map(|(i, s)| StreamInfo {
            node_id: s.pipe_wire_node_id(),
            name: s.id().map_or_else(|| format!("screen-{i}"), |id| format!("screen-{id}")),
            position: s.position().unwrap_or((0, 0)),
            size: s.size().map_or((0, 0), |(w, h)| (w.max(0) as u32, h.max(0) as u32)),
        })
        .collect();
    if streams.is_empty() {
        bail!("no screen was shared");
    }
    let remote = proxy.open_pipe_wire_remote(&session, Default::default()).await.context("no PipeWire remote")?;
    tracing::info!("screen sharing: {} screen(s) through the portal", streams.len());
    Ok((Session { remote, streams }, proxy, session))
}

fn session() -> Result<&'static Session> {
    SESSION.get_or_init(start).as_ref().map_err(|e| anyhow!("{e}"))
}

/// The portal's screens, as displays.
pub fn displays() -> Result<Vec<Display>> {
    let session = session()?;
    Ok(session
        .streams
        .iter()
        .enumerate()
        .map(|(i, s)| Display {
            id: i as u32,
            device_name: s.name.clone(),
            x: s.position.0,
            y: s.position.1,
            width: s.size.0,
            height: s.size.1,
            refresh_hz: 60,
            primary: i == 0,
            adapter_name: "screen sharing portal".into(),
            source: Source::Portal { node_id: s.node_id },
        })
        .collect())
}

/// The latest frame of a stream, written by its PipeWire thread.
#[derive(Default)]
struct Latest {
    data: Vec<u8>,
    stride: usize,
    width: u32,
    height: u32,
    format: Option<PixelFormat>,
    seq: u64,
    error: Option<String>,
}

pub struct PortalCapture {
    latest: Arc<(Mutex<Latest>, Condvar)>,
    /// Ours: the frame handed out by `grab`.
    frame: Latest,
    seen: u64,
    quit: Option<pw::channel::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
    size: (u32, u32),
}

impl PortalCapture {
    pub fn new(node_id: u32, display: &Display) -> Result<Self> {
        let session = session()?;
        let remote = session.remote.as_fd().try_clone_to_owned().context("cannot share the PipeWire remote")?;
        let latest: Arc<(Mutex<Latest>, Condvar)> = Arc::default();
        let (quit_tx, quit_rx) = pw::channel::channel::<()>();
        let shared = latest.clone();
        let thread = std::thread::Builder::new().name(format!("kessl-pipewire-{node_id}")).spawn(move || {
            if let Err(e) = run_stream(remote, node_id, shared.clone(), quit_rx) {
                shared.0.lock().error = Some(format!("{e:#}"));
                shared.1.notify_all();
            }
        })?;
        Ok(Self {
            latest,
            frame: Latest::default(),
            seen: 0,
            quit: Some(quit_tx),
            thread: Some(thread),
            size: (display.width, display.height),
        })
    }

    pub fn size(&self) -> (u32, u32) {
        self.size
    }

    pub fn grab(&mut self, timeout: Duration) -> Result<Option<Frame<'_>>> {
        let deadline = Instant::now() + timeout;
        let (lock, cv) = &*self.latest;
        let mut latest = lock.lock();
        while latest.seq == self.seen && latest.error.is_none() {
            if cv.wait_until(&mut latest, deadline).timed_out() {
                break;
            }
        }
        if let Some(e) = latest.error.take() {
            bail!("screen sharing stopped: {e}");
        }
        let changed = latest.seq != self.seen;
        if changed {
            self.seen = latest.seq;
            std::mem::swap(&mut self.frame.data, &mut latest.data);
            self.frame.stride = latest.stride;
            self.frame.width = latest.width;
            self.frame.height = latest.height;
            self.frame.format = latest.format;
        }
        drop(latest);
        let Some(format) = self.frame.format else { return Ok(None) };
        if self.frame.data.is_empty() {
            return Ok(None);
        }
        Ok(Some(Frame {
            data: &self.frame.data,
            stride: self.frame.stride,
            width: self.frame.width,
            height: self.frame.height,
            format,
            changed,
        }))
    }
}

impl Drop for PortalCapture {
    fn drop(&mut self) {
        if let Some(quit) = self.quit.take() {
            let _ = quit.send(());
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// The PipeWire loop of one stream, until `quit`.
fn run_stream(remote: OwnedFd, node_id: u32, latest: Arc<(Mutex<Latest>, Condvar)>, quit: pw::channel::Receiver<()>) -> Result<()> {
    use pw::spa;
    pw::init();
    let mainloop = pw::main_loop::MainLoopRc::new(None).context("PipeWire main loop")?;
    let context = pw::context::ContextRc::new(&mainloop, None).context("PipeWire context")?;
    let core = context.connect_fd_rc(remote, None).context("cannot connect to the portal's PipeWire remote")?;
    let stream = pw::stream::StreamBox::new(
        &core,
        "Kessl",
        pw::properties::properties! {
            *pw::keys::MEDIA_TYPE => "Video",
            *pw::keys::MEDIA_CATEGORY => "Capture",
            *pw::keys::MEDIA_ROLE => "Screen",
        },
    )
    .context("PipeWire stream")?;

    struct State {
        format: spa::param::video::VideoInfoRaw,
    }
    let frames = latest.clone();
    let _listener = stream
        .add_local_listener_with_user_data(State { format: Default::default() })
        .param_changed(|_, state, id, param| {
            let Some(param) = param else { return };
            if id != spa::param::ParamType::Format.as_raw() {
                return;
            }
            if let Ok((spa::param::format::MediaType::Video, spa::param::format::MediaSubtype::Raw)) =
                spa::param::format_utils::parse_format(param)
                && state.format.parse(param).is_ok()
            {
                let size = state.format.size();
                tracing::info!("screen sharing stream: {}x{} {:?}", size.width, size.height, state.format.format());
            }
        })
        .process(move |stream, state| {
            let Some(mut buffer) = stream.dequeue_buffer() else { return };
            let datas = buffer.datas_mut();
            let Some(data) = datas.first_mut() else { return };
            let (offset, size, stride) = {
                let chunk = data.chunk();
                (chunk.offset() as usize, chunk.size() as usize, chunk.stride().max(0) as usize)
            };
            let format = match state.format.format() {
                spa::param::video::VideoFormat::BGRx | spa::param::video::VideoFormat::BGRA => PixelFormat::Bgrx,
                spa::param::video::VideoFormat::RGBx | spa::param::video::VideoFormat::RGBA => PixelFormat::Rgbx,
                _ => return,
            };
            let (width, height) = (state.format.size().width, state.format.size().height);
            let Some(bytes) = data.data() else { return };
            if size == 0 || offset + size > bytes.len() || stride < width as usize * 4 {
                return; // no new image (the pointer moved only), or not mapped
            }
            let (lock, cv) = &*frames;
            let mut latest = lock.lock();
            latest.data.clear();
            latest.data.extend_from_slice(&bytes[offset..offset + size]);
            latest.stride = stride;
            latest.width = width;
            latest.height = height;
            latest.format = Some(format);
            latest.seq += 1;
            cv.notify_all();
        })
        .register()
        .context("PipeWire listener")?;

    let format = spa::pod::object!(
        spa::utils::SpaTypes::ObjectParamFormat,
        spa::param::ParamType::EnumFormat,
        spa::pod::property!(spa::param::format::FormatProperties::MediaType, Id, spa::param::format::MediaType::Video),
        spa::pod::property!(spa::param::format::FormatProperties::MediaSubtype, Id, spa::param::format::MediaSubtype::Raw),
        spa::pod::property!(
            spa::param::format::FormatProperties::VideoFormat,
            Choice,
            Enum,
            Id,
            spa::param::video::VideoFormat::BGRx,
            spa::param::video::VideoFormat::BGRx,
            spa::param::video::VideoFormat::BGRA,
            spa::param::video::VideoFormat::RGBx,
            spa::param::video::VideoFormat::RGBA
        ),
        spa::pod::property!(
            spa::param::format::FormatProperties::VideoSize,
            Choice,
            Range,
            Rectangle,
            spa::utils::Rectangle { width: 1920, height: 1080 },
            spa::utils::Rectangle { width: 1, height: 1 },
            spa::utils::Rectangle { width: 8192, height: 8192 }
        ),
        spa::pod::property!(
            spa::param::format::FormatProperties::VideoFramerate,
            Choice,
            Range,
            Fraction,
            spa::utils::Fraction { num: 60, denom: 1 },
            spa::utils::Fraction { num: 0, denom: 1 },
            spa::utils::Fraction { num: 1000, denom: 1 }
        ),
    );
    let bytes: Vec<u8> = spa::pod::serialize::PodSerializer::serialize(
        std::io::Cursor::new(Vec::new()),
        &spa::pod::Value::Object(format),
    )
    .map_err(|e| anyhow!("{e:?}"))?
    .0
    .into_inner();
    let mut params = [spa::pod::Pod::from_bytes(&bytes).context("format pod")?];
    stream
        .connect(
            spa::utils::Direction::Input,
            Some(node_id),
            pw::stream::StreamFlags::AUTOCONNECT | pw::stream::StreamFlags::MAP_BUFFERS,
            &mut params,
        )
        .context("cannot connect to the screen's stream")?;

    let ml = mainloop.clone();
    let _quit = quit.attach(mainloop.loop_(), move |()| ml.quit());
    mainloop.run();
    Ok(())
}
