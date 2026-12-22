//! Session controller (UI thread): owns the stream windows (one per watched host display),
//! applies session events (streams starting and ending) and user actions (overlay menu,
//! hotkeys, window close), and tells the host which displays to stream.
//!
//! Other threads reach it through a message-only window: they queue an event or an action and
//! post a message; window messages are dispatched even inside modal loops (window dragging).

use crate::input::{ClientInput, Hotkey};
use crate::render::{self, RenderCmd};
use kessl_client_core::session::{EventSink, UiEvent};
use crate::viewer::{self, ViewerShared};
use anyhow::Result;
use crossbeam_channel::{Receiver, Sender};
use parking_lot::{Mutex, RwLock};
use kessl_net::control::ControlSender;
use kessl_proto::msg::{ClientMsg, DisplayInfo};
use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, AtomicU64, Ordering};
use std::thread::JoinHandle;
use windows::Win32::Foundation::*;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::w;

/// Session events are queued.
pub const WM_APP_SESSION: u32 = WM_APP + 10;
/// User actions are queued.
pub const WM_APP_ACTION: u32 = WM_APP + 11;

/// Something the user asked for, from a stream window or its overlay.
#[derive(Debug, Clone)]
pub enum Action {
    Hotkey(Hotkey),
    ToggleMenu,
    ToggleFullscreen,
    ToggleImmersive,
    /// The host's sound, on this computer.
    ToggleMute,
    CtrlAltDel,
    ReleaseInput,
    Disconnect,
    SetBitrate(u32),
    /// Send these files to the host (none: pick them).
    SendFiles(Vec<std::path::PathBuf>),
    /// Ask the host for files (a picker opens on its screen).
    GetFiles,
    /// Start or stop recording the window to `Videos\kessl`.
    ToggleRecording,
    /// Show this host display in the window the action came from.
    ShowDisplay(u32),
    /// Show this host display in a new window.
    OpenDisplay(u32),
    CloseViewer,
    /// The window's render thread stopped.
    RenderFailed(String),
}

/// Session state the windows and their overlays read.
pub struct SessionUi {
    pub host_name: String,
    /// Through the server's relay (no direct path).
    pub relayed: bool,
    /// The host's displays (they change when monitors are connected, disconnected...).
    displays: RwLock<Vec<DisplayInfo>>,
    pub input: Option<Arc<ClientInput>>,
    /// The chosen bitrate (the most the host sends).
    pub bitrate_kbps: AtomicU32,
    /// What the host sends now (adaptive bitrate); 0 until it says.
    pub current_kbps: AtomicU32,
    /// Shared control (several guests may control the host): who has it now.
    pub control: Mutex<ControlState>,
    /// File transfer, once the host opened it (to guests in control).
    pub files: Mutex<Option<tokio::sync::mpsc::UnboundedSender<kessl_net::files::FileCmd>>>,
    pub rtt_us: Arc<AtomicU64>,
    /// The host's sound is muted (None: this session has no sound).
    pub muted: Option<Arc<AtomicBool>>,
    /// Displays that have a window, in window order.
    pub shown: Mutex<Vec<u32>>,
    actions: Sender<(usize, Action)>,
    hwnd: AtomicIsize,
}

impl SessionUi {
    pub fn new(
        host_name: String,
        displays: Vec<DisplayInfo>,
        input: Option<Arc<ClientInput>>,
        bitrate_kbps: u32,
        rtt_us: Arc<AtomicU64>,
        relayed: bool,
        muted: Option<Arc<AtomicBool>>,
    ) -> (Arc<Self>, Receiver<(usize, Action)>) {
        let (actions, rx) = crossbeam_channel::unbounded();
        let ui = Arc::new(Self {
            host_name,
            relayed,
            displays: RwLock::new(displays),
            input,
            bitrate_kbps: AtomicU32::new(bitrate_kbps),
            current_kbps: AtomicU32::new(0),
            files: Mutex::new(None),
            control: Mutex::new(ControlState::default()),
            rtt_us,
            muted,
            shown: Mutex::new(Vec::new()),
            actions,
            hwnd: AtomicIsize::new(0),
        });
        (ui, rx)
    }

    /// Queues an action for the controller (any thread).
    pub fn act(&self, viewer: usize, action: Action) {
        let _ = self.actions.send((viewer, action));
        let hwnd = self.hwnd.load(Ordering::Relaxed);
        if hwnd != 0 {
            unsafe {
                let _ = PostMessageW(Some(HWND(hwnd as *mut _)), WM_APP_ACTION, WPARAM(0), LPARAM(0));
            }
        }
    }

    pub fn displays(&self) -> Vec<DisplayInfo> {
        self.displays.read().clone()
    }

    pub fn display(&self, id: u32) -> Option<DisplayInfo> {
        self.displays.read().iter().find(|d| d.id == id).cloned()
    }

    /// "Display 2", numbered like Windows does (1-based, in host order).
    pub fn display_name(&self, id: u32) -> String {
        match self.displays.read().iter().position(|d| d.id == id) {
            Some(i) => format!("Display {}", i + 1),
            None => format!("Display #{id}"),
        }
    }
}

struct Viewer {
    shared: Arc<ViewerShared>,
    render: Option<JoinHandle<()>>,
    /// Display this window should show.
    wanted: u32,
    /// Stream currently attached.
    stream: Option<u8>,
}

pub struct Controller {
    ui: Arc<SessionUi>,
    viewers: Vec<Viewer>,
    next_id: usize,
    control: ControlSender<ClientMsg>,
    events: std::sync::mpsc::Receiver<UiEvent>,
    actions: Receiver<(usize, Action)>,
    /// Set when the session is over.
    pub result: Option<Result<()>>,
    /// Show every host display: displays connected later get a window too.
    pub follow_all: bool,
    /// The user was told that the host cannot use gamepads.
    told_gamepads: bool,
    /// Files to send once the host opens file transfer.
    pub send_on_open: Vec<std::path::PathBuf>,
    hwnd: HWND,
}

thread_local! {
    static CONTROLLER: RefCell<Option<Controller>> = const { RefCell::new(None) };
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if msg == WM_APP_SESSION || msg == WM_APP_ACTION {
        CONTROLLER.with(|c| {
            // a re-entrant call leaves the queues to the outer one
            if let Ok(mut c) = c.try_borrow_mut()
                && let Some(c) = c.as_mut()
            {
                c.pump();
            }
        });
        return LRESULT(0);
    }
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

impl Controller {
    pub fn new(
        ui: Arc<SessionUi>,
        control: ControlSender<ClientMsg>,
        events: std::sync::mpsc::Receiver<UiEvent>,
        sink: &EventSink,
        actions: Receiver<(usize, Action)>,
    ) -> Result<Self> {
        let hwnd = unsafe {
            let instance = GetModuleHandleW(None)?;
            let class = w!("kesslController");
            let wc = WNDCLASSEXW {
                cbSize: size_of::<WNDCLASSEXW>() as u32,
                lpfnWndProc: Some(wndproc),
                hInstance: instance.into(),
                lpszClassName: class,
                ..Default::default()
            };
            RegisterClassExW(&wc);
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                class,
                w!(""),
                WINDOW_STYLE(0),
                0,
                0,
                0,
                0,
                Some(HWND_MESSAGE),
                None,
                Some(instance.into()),
                None,
            )?
        };
        ui.hwnd.store(hwnd.0 as isize, Ordering::Relaxed);
        let window = hwnd.0 as isize;
        sink.set_waker(move || unsafe {
            let _ = PostMessageW(Some(HWND(window as *mut _)), WM_APP_SESSION, WPARAM(0), LPARAM(0));
        });
        Ok(Self { ui, viewers: Vec::new(), next_id: 0, control, events, actions, result: None, follow_all: false, told_gamepads: false, send_on_open: Vec::new(), hwnd })
    }

    /// Opens a window for a host display.
    pub fn open_viewer(&mut self, display_id: u32) -> Result<()> {
        let id = self.next_id;
        self.next_id += 1;
        let size = self.ui.display(display_id).map_or((1280, 720), |d| (d.width, d.height));
        let (shared, cmds) = ViewerShared::new(id, self.ui.clone(), display_id, size);
        // each window on a monitor of its own while there are some: fullscreen fills its monitor
        let monitors = viewer::monitors();
        let taken: Vec<isize> = self.viewers.iter().map(|v| v.shared.monitor()).collect();
        let main = self.ui.display(display_id).is_none_or(|d| d.primary);
        let monitor = viewer::pick_monitor(&monitors, &taken, main);
        let cascade = taken.iter().filter(|m| monitor.is_some_and(|p| p.handle == **m)).count();
        viewer::create(&self.title(display_id), &shared, monitor.map(|m| m.work), 32 * cascade as i32)?;
        let render = render::spawn(shared.clone(), cmds, self.control.clone());
        self.viewers.push(Viewer { shared, render: Some(render), wanted: display_id, stream: None });
        self.update_shown();
        Ok(())
    }

    fn title(&self, display_id: u32) -> String {
        if self.ui.displays.read().len() > 1 {
            format!("Kessl — {} · {}", self.ui.host_name, self.ui.display_name(display_id))
        } else {
            format!("Kessl — {}", self.ui.host_name)
        }
    }

    /// Every window fullscreen, one per monitor: with more windows than monitors, the others
    /// stay windows (they would only hide the first).
    pub fn fullscreen_all(&self) {
        let mut taken = Vec::new();
        for v in &self.viewers {
            let monitor = v.shared.monitor();
            if !taken.contains(&monitor) {
                taken.push(monitor);
                v.shared.toggle_fullscreen();
            }
        }
        // the main display's window in front
        if let Some(v) = self.viewers.first() {
            v.shared.focus();
        }
    }

    fn update_shown(&self) {
        *self.ui.shown.lock() = self.viewers.iter().map(|v| v.wanted).collect();
    }

    /// Tells the host which displays the windows want.
    pub fn sync_displays(&self) {
        self.update_shown();
        let displays = self.viewers.iter().map(|v| v.wanted).collect();
        let _ = self.control.send(ClientMsg::SetDisplays { displays });
    }

    fn viewer(&self, id: usize) -> Option<&Viewer> {
        self.viewers.iter().find(|v| v.shared.id == id)
    }

    fn close_viewer(&mut self, id: usize) {
        let Some(i) = self.viewers.iter().position(|v| v.shared.id == id) else { return };
        let mut v = self.viewers.remove(i);
        v.shared.closed.store(true, Ordering::Release);
        let _ = v.shared.render.send(RenderCmd::Wake);
        if let Some(t) = v.render.take() {
            let _ = t.join();
        }
        unsafe {
            let _ = DestroyWindow(v.shared.hwnd());
        }
        self.update_shown();
    }

    /// Closes every window (session over).
    pub fn close_all(&mut self) {
        let ids: Vec<usize> = self.viewers.iter().map(|v| v.shared.id).collect();
        for id in ids {
            self.close_viewer(id);
        }
    }

    /// Handles everything queued.
    pub fn pump(&mut self) {
        while let Ok(event) = self.events.try_recv() {
            self.on_event(event);
        }
        while let Ok((viewer, action)) = self.actions.try_recv() {
            self.on_action(viewer, action);
        }
        if self.result.is_some() || self.viewers.is_empty() {
            unsafe { PostQuitMessage(0) };
        }
    }

    fn toast(&self, viewer: usize, text: impl Into<String>) {
        if let Some(v) = self.viewer(viewer) {
            let _ = v.shared.render.send(RenderCmd::Toast(text.into()));
        }
    }

    fn on_event(&mut self, event: UiEvent) {
        match event {
            UiEvent::Welcome { .. } => {}
            UiEvent::StreamReady { info, frames, stats } => {
                let target = self
                    .viewers
                    .iter_mut()
                    .filter(|v| v.wanted == info.display_id)
                    .min_by_key(|v| v.stream.is_some());
                match target {
                    Some(v) => {
                        v.stream = Some(info.stream_id);
                        v.shared.display_id.store(info.display_id, Ordering::Relaxed);
                        v.shared.stream_width.store(info.width, Ordering::Relaxed);
                        v.shared.stream_height.store(info.height, Ordering::Relaxed);
                        let _ = v.shared.render.send(RenderCmd::Attach { info, frames, stats });
                    }
                    None => tracing::debug!("stream {} of display {} has no window", info.stream_id, info.display_id),
                }
            }
            UiEvent::StreamEnded { stream_id } => {
                if let Some(v) = self.viewers.iter_mut().find(|v| v.stream == Some(stream_id)) {
                    v.stream = None;
                    let _ = v.shared.render.send(RenderCmd::Detach);
                }
            }
            UiEvent::DisplayError { display_id, reason } => {
                for v in self.viewers.iter().filter(|v| v.wanted == display_id) {
                    let _ = v.shared.render.send(RenderCmd::Error(reason.clone()));
                }
            }
            UiEvent::Displays(displays) => self.on_displays(displays),
            UiEvent::Bitrate { kbps, .. } => self.ui.current_kbps.store(kbps, Ordering::Relaxed),
            UiEvent::Files(cmds) => {
                let pending = std::mem::take(&mut self.send_on_open);
                if !pending.is_empty() {
                    let _ = cmds.send(kessl_net::files::FileCmd::Send(pending));
                }
                *self.ui.files.lock() = Some(cmds);
            }
            UiEvent::File(e) => self.on_file(e),
            UiEvent::Control { holder, you, guests } => {
                tracing::info!("control: {} ({guests} guests{})", holder.as_deref().unwrap_or("no one"), if you { ", this one" } else { "" });
                let now = ControlState { holder, you, guests };
                let before = std::mem::replace(&mut *self.ui.control.lock(), now.clone());
                // said only when it matters: others may take it
                if now.guests > 1 && (now.holder != before.holder || now.you != before.you) {
                    let text = match (&now.holder, now.you) {
                        (_, true) => "You have control".to_string(),
                        (Some(name), false) => format!("{name} has control: click or type once they stop, to take it"),
                        (None, _) => "No one has control: click or type to take it".to_string(),
                    };
                    for v in &self.viewers {
                        let _ = v.shared.render.send(RenderCmd::Toast(text.clone()));
                    }
                }
                for v in &self.viewers {
                    let _ = v.shared.render.send(RenderCmd::Refresh);
                }
            }
            UiEvent::GamepadRefused { .. } => {
                if !std::mem::replace(&mut self.told_gamepads, true)
                    && let Some(v) = self.viewers.iter().find(|v| v.shared.is_focused()).or(self.viewers.first())
                {
                    self.toast(v.shared.id, "Gamepad ignored: the host needs the ViGEmBus driver");
                }
            }
            UiEvent::Ended(res) => {
                self.result = Some(res);
            }
        }
    }

    /// Starts recording every window.
    pub fn record_all(&mut self) {
        let ids: Vec<usize> = self.viewers.iter().filter(|v| !v.shared.recording.load(Ordering::Relaxed)).map(|v| v.shared.id).collect();
        for id in ids {
            self.on_action(id, Action::ToggleRecording);
        }
    }

    /// A file transfer went on: said in the focused window (or the first).
    fn on_file(&self, e: kessl_net::files::FileEvent) {
        use kessl_net::files::FileEvent;
        let text = match e {
            FileEvent::Sending { name, size } => format!("Sending {name} ({})…", human_size(size)),
            FileEvent::Sent { name } => format!("{name} is on the host, in Downloads\\Kessl"),
            FileEvent::Received { path, size } => format!("Received {} ({})", path.display(), human_size(size)),
            FileEvent::Failed { name, reason } => format!("{name}: {reason}"),
            FileEvent::PickRequested => return, // hosts ask nothing
        };
        let focused = self.viewers.iter().find(|v| v.shared.is_focused()).or(self.viewers.first());
        if let Some(v) = focused {
            self.toast(v.shared.id, text);
        }
    }

    /// The host's displays changed. Windows keep their display (the host restarts or ends its
    /// stream); new displays open a window when following them all, or are announced.
    fn on_displays(&mut self, displays: Vec<DisplayInfo>) {
        let added: Vec<u32> = {
            let mut current = self.ui.displays.write();
            let added = displays.iter().map(|d| d.id).filter(|id| !current.iter().any(|d| d.id == *id)).collect();
            *current = displays;
            added
        };
        for v in &self.viewers {
            v.shared.set_title(&self.title(v.wanted));
            let _ = v.shared.render.send(RenderCmd::Refresh);
        }
        let added: Vec<u32> = added.into_iter().filter(|id| !self.viewers.iter().any(|v| v.wanted == *id)).collect();
        if added.is_empty() {
            return;
        }
        if self.follow_all {
            for id in &added {
                if let Err(e) = self.open_viewer(*id) {
                    tracing::warn!("cannot open a window: {e:#}");
                }
            }
            self.sync_displays();
        } else {
            let names: Vec<String> = added.iter().map(|id| self.ui.display_name(*id)).collect();
            let text = if names.len() == 1 {
                format!("{} is connected on the host: open it from the menu (Displays)", names[0])
            } else {
                format!("{} are connected on the host: open them from the menu (Displays)", names.join(", "))
            };
            for v in &self.viewers {
                let _ = v.shared.render.send(RenderCmd::Toast(text.clone()));
            }
        }
    }

    fn on_action(&mut self, id: usize, action: Action) {
        match action {
            Action::Hotkey(h) => {
                let action = match h {
                    Hotkey::Menu => Action::ToggleMenu,
                    Hotkey::Immersive => Action::ToggleImmersive,
                    Hotkey::Fullscreen => Action::ToggleFullscreen,
                    Hotkey::CtrlAltDel => Action::CtrlAltDel,
                    Hotkey::Disconnect => Action::Disconnect,
                    Hotkey::Release => Action::ReleaseInput,
                };
                self.on_action(id, action);
            }
            Action::ToggleMenu => {
                if let Some(v) = self.viewer(id) {
                    let _ = v.shared.render.send(RenderCmd::ToggleMenu);
                }
            }
            Action::ToggleFullscreen => {
                if let Some(v) = self.viewer(id) {
                    v.shared.toggle_fullscreen();
                }
            }
            Action::ToggleImmersive => {
                if let Some(input) = &self.ui.input {
                    let on = input.toggle_immersive();
                    tracing::info!("immersive mode {}", if on { "on" } else { "off" });
                    self.toast(id, if on { "Immersive mode on" } else { "Immersive mode off" });
                }
            }
            Action::ToggleMute => {
                if let Some(muted) = &self.ui.muted {
                    let on = !muted.fetch_xor(true, Ordering::Relaxed);
                    self.toast(id, if on { "Sound off" } else { "Sound on" });
                    for v in &self.viewers {
                        let _ = v.shared.render.send(RenderCmd::Refresh);
                    }
                }
            }
            Action::CtrlAltDel => {
                if let Some(input) = &self.ui.input {
                    input.send_ctrl_alt_del();
                    self.toast(id, "Ctrl+Alt+Del sent");
                }
            }
            Action::ReleaseInput => {
                if let Some(input) = &self.ui.input {
                    input.release();
                    if let Some(v) = self.viewer(id) {
                        v.shared.refresh_mouse_mode();
                    }
                    self.toast(id, "Mouse and keyboard released: click the stream to take control again");
                }
            }
            Action::Disconnect => {
                self.result.get_or_insert(Ok(()));
            }
            Action::SendFiles(paths) => {
                let Some(cmds) = self.ui.files.lock().clone() else {
                    self.toast(id, "This host does not take files (view only)");
                    return;
                };
                if paths.is_empty() {
                    // the dialog blocks its own thread only
                    let owner = self.viewer(id).map(|v| v.shared.hwnd().0 as isize);
                    std::thread::spawn(move || match kessl_media::shell::pick_files("Send files to the host — Kessl", owner) {
                        Ok(paths) if !paths.is_empty() => {
                            let _ = cmds.send(kessl_net::files::FileCmd::Send(paths));
                        }
                        Ok(_) => {}
                        Err(e) => tracing::warn!("file picker: {e:#}"),
                    });
                } else {
                    let _ = cmds.send(kessl_net::files::FileCmd::Send(paths));
                }
            }
            Action::ToggleRecording => {
                if let Some(v) = self.viewer(id) {
                    let path = if v.shared.recording.load(Ordering::Relaxed) {
                        None
                    } else {
                        let host = self.ui.host_name.clone();
                        let display = if self.viewers.len() > 1 { format!(" display {}", v.wanted + 1) } else { String::new() };
                        Some(kessl_media::record::default_path(&format!("{host}{display}")))
                    };
                    let _ = v.shared.render.send(RenderCmd::Record(path));
                }
            }
            Action::GetFiles => {
                match self.ui.files.lock().clone() {
                    Some(cmds) => {
                        let _ = cmds.send(kessl_net::files::FileCmd::Pick);
                        self.toast(id, "Choose the files on the host's screen: they come to Downloads\\Kessl");
                    }
                    None => self.toast(id, "This host does not share files (view only)"),
                }
            }
            Action::SetBitrate(kbps) => {
                self.ui.bitrate_kbps.store(kbps, Ordering::Relaxed);
                let _ = self.control.send(ClientMsg::SetBitrate { kbps });
                self.toast(id, format!("Bitrate: {} Mbit/s", kbps / 1000));
            }
            Action::ShowDisplay(display) => {
                if let Some(other) = self.viewers.iter().find(|v| v.wanted == display) {
                    other.shared.focus();
                } else {
                    let title = self.title(display);
                    if let Some(v) = self.viewers.iter_mut().find(|v| v.shared.id == id) {
                        v.wanted = display;
                        v.shared.wanted.store(display, Ordering::Relaxed);
                        v.shared.set_title(&title);
                        self.sync_displays();
                    }
                }
            }
            Action::OpenDisplay(display) => {
                if let Some(other) = self.viewers.iter().find(|v| v.wanted == display) {
                    other.shared.focus();
                } else {
                    match self.open_viewer(display) {
                        Ok(()) => self.sync_displays(),
                        Err(e) => tracing::warn!("cannot open a window: {e:#}"),
                    }
                }
            }
            Action::RenderFailed(e) => {
                self.close_viewer(id);
                if self.viewers.is_empty() {
                    self.result.get_or_insert(Err(anyhow::anyhow!("cannot display the stream: {e}")));
                } else {
                    self.sync_displays();
                }
            }
            Action::CloseViewer => {
                self.close_viewer(id);
                if self.viewers.is_empty() {
                    self.result.get_or_insert(Ok(()));
                } else {
                    self.sync_displays();
                }
            }
        }
    }

    /// Makes this controller the one the message-only window serves, runs the message loop
    /// until the session is over, and returns it.
    pub fn run(mut self) -> Self {
        self.pump();
        CONTROLLER.with(|c| *c.borrow_mut() = Some(self));
        unsafe {
            let mut msg = MSG::default();
            while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        CONTROLLER.with(|c| c.borrow_mut().take()).expect("controller")
    }
}

impl Drop for Controller {
    fn drop(&mut self) {
        self.close_all();
        unsafe {
            let _ = DestroyWindow(self.hwnd);
        }
    }
}

/// Who has the keyboard and mouse, when several guests may control the host.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ControlState {
    pub holder: Option<String>,
    pub you: bool,
    /// Guests that may control (1: just this one, nothing to show).
    pub guests: u32,
}

impl ControlState {
    /// For the menu, when it matters.
    pub fn describe(&self) -> Option<String> {
        if self.guests < 2 {
            return None;
        }
        Some(match (&self.holder, self.you) {
            (_, true) => format!("You · {} guests", self.guests),
            (Some(name), false) => format!("{name} · {} guests", self.guests),
            (None, _) => format!("No one · {} guests", self.guests),
        })
    }
}

fn human_size(bytes: u64) -> String {
    match bytes {
        0..1_000 => format!("{bytes} B"),
        1_000..1_000_000 => format!("{:.0} KB", bytes as f64 / 1e3),
        1_000_000..1_000_000_000 => format!("{:.1} MB", bytes as f64 / 1e6),
        _ => format!("{:.2} GB", bytes as f64 / 1e9),
    }
}
