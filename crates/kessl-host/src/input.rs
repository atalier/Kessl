//! Host input, built on Kyber's kynput: one shared pipeline fed by every guest's Kyber input
//! endpoint. Windows: SendInput injection with key repeat and secure-desktop handling,
//! clipboard sync, ViGEmBus gamepads, pointer shapes from desktop duplication. Linux: uinput
//! keyboard, mouse and gamepads, X11 pointer positions, shapes (XFixes) and clipboard.

use crate::floor::{Floor, Intent};
use crate::video::CursorEvent;
use anyhow::{Result, anyhow};
#[cfg(target_os = "linux")]
use kynput::linux::{
    ClipboardHandler, HostCursorHandler, HostGamepadHandler, HostKeyboardConfig, HostKeyboardHandler, HostMouseConfig,
    HostMouseHandler, HostMousePositionHandler,
};
#[cfg(windows)]
use kynput::windows::{ClipboardHandler, HostGamepadHandler, HostKeyboardMouseHandler};
use kynput::{
    Cursor, CursorData, CursorFormat, GamepadControl, GamepadEvent, InputConsumer, InputHandler, InputHandlerBuilder,
    InputPacket, InputPipeline,
    InputPipelineConfig, InputTarget, KeyboardKey, MouseButton, MouseButtonType, Payload,
};
use parking_lot::Mutex;
use kessl_media::display::Display;
use kessl_net::kymux_types::{InputEndpoint, InputPacket as WirePacket};
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::mpsc;

/// kynput packet → Kyber wire packet (`None` if it cannot fit the 16-bit length field).
pub fn to_wire(pkt: &InputPacket) -> Option<WirePacket> {
    let payload = pkt.serialize();
    if payload.len() > u16::MAX as usize {
        tracing::warn!("dropping oversized {:?} input packet ({} bytes)", pkt.get_type(), payload.len());
        return None;
    }
    Some(WirePacket { type_: pkt.get_type() as u8, payload: payload.into() })
}

/// Network side of the host pipeline: everything addressed to the client goes to every guest.
#[derive(Default)]
struct Fanout {
    guests: Mutex<Vec<(u64, mpsc::UnboundedSender<WirePacket>)>>,
    /// Current pointer, replayed to guests joining later.
    last_cursor: Mutex<Option<WirePacket>>,
}

impl InputConsumer for Fanout {
    fn consume(&self, pkt: InputPacket) -> kynput::Result<()> {
        // a game's vibration: only for the guest whose pad it is, under its own id
        if let Payload::GamepadEvent(GamepadEvent::Rumble { id, large_motor, small_motor, duration }) = pkt.payload {
            let (guest, id) = pad_owner(id);
            let pkt = InputPacket::new(
                InputTarget::Client,
                Payload::GamepadEvent(GamepadEvent::Rumble { id, large_motor, small_motor, duration }),
            );
            if let (Some(wire), Some((_, tx))) = (to_wire(&pkt), self.guests.lock().iter().find(|(g, _)| *g == guest)) {
                let _ = tx.send(wire);
            }
            return Ok(());
        }
        let Some(wire) = to_wire(&pkt) else { return Ok(()) };
        // a move without an image is not worth replaying: the last shape or hiding is
        if let Payload::Cursor(c) = &pkt.payload
            && !(c.visible && matches!(c.data, CursorData::None))
        {
            *self.last_cursor.lock() = Some(wire.clone());
        }
        for (_, tx) in self.guests.lock().iter() {
            let _ = tx.send(wire.clone());
        }
        Ok(())
    }
}

pub struct InputHub {
    pipeline: InputPipeline,
    /// Router of the pipeline: packets for the host go to the local handlers, packets for
    /// the client go to [`Fanout`].
    sink: Arc<dyn InputConsumer>,
    fanout: Arc<Fanout>,
    next_guest: AtomicU64,
    /// Which guest has control (keyboard and mouse; gamepads are everyone's).
    pub floor: Floor,
}

/// Where each display is on the desktop, for mouse positions.
fn host_config(displays: &[Display]) -> Arc<kynput::HostConfig> {
    Arc::new(kynput::HostConfig {
        display_list: displays
            .iter()
            .map(|d| kynput::Display { id: d.id, x: d.x, y: d.y, width: d.width as i32, height: d.height as i32 })
            .collect(),
    })
}

impl InputHub {
    pub fn new(displays: &[Display]) -> Result<Self> {
        let host_config = host_config(displays);
        let builders: Vec<InputHandlerBuilder> = if std::env::var("KESSL_INPUT_DRY_RUN").is_ok() {
            tracing::warn!("KESSL_INPUT_DRY_RUN: guest input is logged, not injected; clipboard off");
            vec![Box::new(|_router| Ok(Arc::new(DryRun) as Arc<dyn InputHandler>))]
        } else {
            platform_handlers(host_config)
        };
        let pipeline = InputPipeline::new(InputPipelineConfig {
            target: InputTarget::Host,
            cursor_format: CursorFormat::Png,
            builders,
        })
        .map_err(|e| anyhow!("kynput host pipeline: {e:?}"))?;
        let fanout = Arc::new(Fanout::default());
        pipeline.plug_network(fanout.clone()).map_err(|e| anyhow!("{e:?}"))?;
        pipeline.start().map_err(|e| anyhow!("kynput start: {e:?}"))?;
        let sink = pipeline.get_input_sink();
        tracing::info!("input: kynput host pipeline ready");
        Ok(Self { pipeline, sink, fanout, next_guest: AtomicU64::new(1), floor: Floor::new() })
    }

    /// The displays changed (connected, disconnected, moved, new mode). kynput maps mouse
    /// positions onto the virtual screen it measured last: without this, clicks land in the
    /// wrong place once the desktop has changed.
    pub fn set_displays(&self, displays: &[Display]) {
        if let Err(e) = self.pipeline.update_host_config(host_config(displays)) {
            tracing::warn!("input: cannot apply the new display layout: {e:?}");
        }
    }

    /// Host pointer changed on a streamed display.
    pub fn cursor(&self, ev: CursorEvent) {
        if !ev.moved_only {
            tracing::debug!(
                "host pointer on display {}: {}x{} hidden={}",
                ev.display_id, ev.shape.width, ev.shape.height, ev.hidden
            );
        }
        let cursor = if ev.hidden {
            Cursor { display_id: ev.display_id, visible: false, ..Default::default() }
        } else if ev.moved_only {
            // no image: the shape is unchanged (clients that follow the host pointer move it)
            Cursor {
                display_id: ev.display_id,
                visible: true,
                x: ev.x,
                y: ev.y,
                xhot: ev.shape.hot_x,
                yhot: ev.shape.hot_y,
                width: ev.shape.width,
                height: ev.shape.height,
                data: CursorData::None,
            }
        } else {
            Cursor {
                display_id: ev.display_id,
                visible: true,
                x: ev.x,
                y: ev.y,
                xhot: ev.shape.hot_x,
                yhot: ev.shape.hot_y,
                width: ev.shape.width,
                height: ev.shape.height,
                // converted to PNG by the pipeline's cursor filter
                data: CursorData::Raw(ev.shape.argb.clone()),
            }
        };
        let _ = self.sink.consume(InputPacket::new(InputTarget::Client, Payload::Cursor(cursor)));
    }

    /// A new guest's id (for [`serve_guest`] and the floor).
    pub fn guest_id(&self) -> u64 {
        self.next_guest.fetch_add(1, Ordering::Relaxed)
    }

    fn attach(&self, id: u64, name: &str) -> mpsc::UnboundedReceiver<WirePacket> {
        let (tx, rx) = mpsc::unbounded_channel();
        if let Some(c) = self.fanout.last_cursor.lock().clone() {
            let _ = tx.send(c);
        }
        self.fanout.guests.lock().push((id, tx));
        self.floor.join(id, name);
        rx
    }

    fn detach(&self, id: u64) {
        self.fanout.guests.lock().retain(|(g, _)| *g != id);
        self.floor.leave(id);
    }
}

/// Test aid: logs what would be injected.
struct DryRun;

impl InputConsumer for DryRun {
    fn consume(&self, pkt: InputPacket) -> kynput::Result<()> {
        tracing::info!("dry run input: {:?}", pkt.payload);
        Ok(())
    }
}

impl InputHandler for DryRun {
    fn start(self: Arc<Self>) -> kynput::Result<()> {
        Ok(())
    }
    fn stop(self: Arc<Self>) -> kynput::Result<()> {
        Ok(())
    }
    fn to_consumer(self: Arc<Self>) -> Option<kynput::InputConsumerHandle> {
        use kynput::InputType::*;
        Some(kynput::InputConsumerHandle {
            consumer: self,
            handled_types: vec![Keyboard, MouseButton, MousePosition, MouseMove, MouseWheel, Unicode, GamepadControl, GamepadEvent],
        })
    }
}

/// The handlers that act on this computer: keyboard, mouse, clipboard, gamepads.
#[cfg(windows)]
fn platform_handlers(host_config: Arc<kynput::HostConfig>) -> Vec<InputHandlerBuilder> {
    start_sas_watcher();
    let mut builders: Vec<InputHandlerBuilder> = vec![
        Box::new(move |_router| Ok(Arc::new(Reviving::new(host_config)?) as Arc<dyn InputHandler>)),
        Box::new(|router| {
            Ok(Arc::new(ClipboardHandler::new(InputTarget::Client, router, true, true)?)
                as Arc<dyn InputHandler>)
        }),
    ];
    match vigem_client::Client::connect() {
        Ok(_) => builders.push(Box::new(|router| {
            // Xbox 360 pads, DualShock 4 for Sony ones (by their USB ids)
            Ok(Arc::new(HostGamepadHandler::new(router, false)?) as Arc<dyn InputHandler>)
        })),
        Err(e) => tracing::warn!(
            "gamepads: the ViGEmBus driver is not available ({e:?}): guests' gamepads are ignored. \
             Install it from https://github.com/nefarius/ViGEmBus/releases"
        ),
    }
    builders
}

/// kynput's keyboard and mouse injector, made again when its thread has died. That thread
/// ends at the first SendInput it cannot do: a host that is not a service cannot reach the
/// secure desktop (lock screen, UAC prompt), and one mouse move there left the host without
/// keyboard and mouse until it restarted. A dead injector refuses packets: the next one makes
/// a new injector (at most one per [`Reviving::RETRY`]); packets are dropped until one works.
#[cfg(windows)]
struct Reviving {
    state: Mutex<RevivingState>,
}

#[cfg(windows)]
struct RevivingState {
    inner: Arc<HostKeyboardMouseHandler>,
    host_config: Arc<kynput::HostConfig>,
    last_try: std::time::Instant,
}

#[cfg(windows)]
impl Reviving {
    const RETRY: std::time::Duration = std::time::Duration::from_secs(1);

    fn new(host_config: Arc<kynput::HostConfig>) -> kynput::Result<Self> {
        let inner = Arc::new(HostKeyboardMouseHandler::new(host_config.clone(), true)?);
        Ok(Self { state: Mutex::new(RevivingState { inner, host_config, last_try: std::time::Instant::now() }) })
    }
}

#[cfg(windows)]
impl InputConsumer for Reviving {
    fn consume(&self, pkt: InputPacket) -> kynput::Result<()> {
        let mut state = self.state.lock();
        if state.inner.consume(pkt).is_ok() {
            return Ok(());
        }
        if state.last_try.elapsed() < Self::RETRY {
            return Ok(());
        }
        state.last_try = std::time::Instant::now();
        match HostKeyboardMouseHandler::new(state.host_config.clone(), true) {
            Ok(fresh) => {
                tracing::warn!("input: keyboard and mouse injection had stopped (secure desktop?), restarted");
                let old = std::mem::replace(&mut state.inner, Arc::new(fresh));
                let _ = old.stop();
            }
            Err(e) => tracing::warn!("input: cannot restart keyboard and mouse injection: {e:?}"),
        }
        Ok(())
    }
}

#[cfg(windows)]
impl InputHandler for Reviving {
    fn start(self: Arc<Self>) -> kynput::Result<()> {
        self.state.lock().inner.clone().start()
    }
    fn stop(self: Arc<Self>) -> kynput::Result<()> {
        self.state.lock().inner.clone().stop()
    }
    fn update_host_config(self: Arc<Self>, host_config: Arc<kynput::HostConfig>) -> kynput::Result<()> {
        let mut state = self.state.lock();
        state.host_config = host_config.clone();
        // a dead injector refuses it: the next one starts with it
        let _ = state.inner.clone().update_host_config(host_config);
        Ok(())
    }
    fn to_consumer(self: Arc<Self>) -> Option<kynput::InputConsumerHandle> {
        use kynput::InputType::*;
        Some(kynput::InputConsumerHandle {
            consumer: self,
            handled_types: vec![Keyboard, MouseButton, MousePosition, MouseMove, MouseWheel, Unicode],
        })
    }
}

/// The handlers that act on this computer. On X11, keyboard and mouse go through XTest;
/// elsewhere they are virtual uinput devices (`/dev/uinput` must be writable: the packages
/// install a udev rule), and so are gamepads. Pointer shapes and the clipboard go through X11.
/// A handler that cannot start is left out, with a warning, instead of stopping the others.
#[cfg(target_os = "linux")]
fn platform_handlers(host_config: Arc<kynput::HostConfig>) -> Vec<InputHandlerBuilder> {
    fn or_disabled(what: &'static str, handler: kynput::Result<Arc<dyn InputHandler>>) -> kynput::Result<Arc<dyn InputHandler>> {
        Ok(handler.unwrap_or_else(|e| {
            tracing::warn!("input: {what} unavailable: {e:?}");
            Arc::new(Disabled) as Arc<dyn InputHandler>
        }))
    }
    let mut builders: Vec<InputHandlerBuilder> = Vec::new();
    match crate::input_x11::XTestInput::new(&host_config) {
        Some(xtest) => {
            tracing::info!("input: keyboard and mouse through X11 (XTest)");
            builders.push(Box::new(move |_router| Ok(Arc::new(xtest) as Arc<dyn InputHandler>)));
        }
        None => {
            let positions = host_config.clone();
            builders.push(Box::new(|_router| {
                or_disabled(
                    "keyboard (is /dev/uinput writable?)",
                    HostKeyboardHandler::new(HostKeyboardConfig::default()).map(|h| Arc::new(h) as Arc<dyn InputHandler>),
                )
            }));
            builders.push(Box::new(|_router| {
                or_disabled(
                    "mouse buttons and wheel (is /dev/uinput writable?)",
                    HostMouseHandler::new(HostMouseConfig::default()).map(|h| Arc::new(h) as Arc<dyn InputHandler>),
                )
            }));
            builders.push(Box::new(move |_router| {
                or_disabled(
                    "mouse positions",
                    HostMousePositionHandler::new(positions).map(|h| Arc::new(h) as Arc<dyn InputHandler>),
                )
            }));
        }
    }
    builders.extend::<[InputHandlerBuilder; 3]>([
        Box::new(move |router| {
            or_disabled(
                "pointer shapes (X11)",
                HostCursorHandler::new(router, host_config).map(|h| Arc::new(h) as Arc<dyn InputHandler>),
            )
        }),
        Box::new(|router| {
            or_disabled(
                "gamepads (is /dev/uinput writable?)",
                HostGamepadHandler::new(router).map(|h| Arc::new(h) as Arc<dyn InputHandler>),
            )
        }),
        Box::new(|router| {
            or_disabled(
                "clipboard (X11)",
                ClipboardHandler::new(InputTarget::Client, router, true, true).map(|h| Arc::new(h) as Arc<dyn InputHandler>),
            )
        }),
    ]);
    builders
}

/// A handler that could not start: what it would have handled is dropped.
#[cfg(target_os = "linux")]
struct Disabled;

#[cfg(target_os = "linux")]
impl InputHandler for Disabled {
    fn start(self: Arc<Self>) -> kynput::Result<()> {
        Ok(())
    }
    fn stop(self: Arc<Self>) -> kynput::Result<()> {
        Ok(())
    }
    fn to_consumer(self: Arc<Self>) -> Option<kynput::InputConsumerHandle> {
        None
    }
}

impl Drop for InputHub {
    fn drop(&mut self) {
        let _ = self.pipeline.stop();
    }
}

/// Gamepads a guest may plug at once; their ids (chosen by the guest) are below this.
const PADS_PER_GUEST: u32 = 16;
const MAX_PADS_PER_GUEST: usize = 4;

/// Guests share the pipeline: their pad ids are made unique (guest, then its own id).
fn pad_id(guest: u64, id: u32) -> u32 {
    ((guest as u32) << 4) | id
}

/// The guest a host pad id belongs to, and the pad's id for that guest.
fn pad_owner(pad: u32) -> (u64, u32) {
    ((pad >> 4) as u64, pad & (PADS_PER_GUEST - 1))
}

/// One guest's input: validates and injects what it sends, and releases whatever it still
/// holds when it goes away (even if its task is aborted).
struct GuestInput {
    hub: Arc<InputHub>,
    id: u64,
    keys: HashSet<u16>,
    buttons: HashSet<MouseButtonType>,
    /// The guest's plugged pads (its ids).
    pads: HashSet<u32>,
}

impl GuestInput {
    fn inject(&mut self, wire: WirePacket) {
        let mut pkt = match InputPacket::deserialize(wire.type_, InputTarget::Host, &wire.payload) {
            Ok(p) => p,
            Err(e) => {
                tracing::debug!("bad input packet type {}: {e:?}", wire.type_);
                return;
            }
        };
        // keyboard and mouse: only from the guest in control (see `floor`); a key or button
        // it holds is always let go
        let held = self.keys.len() + self.buttons.len();
        let gate = match &pkt.payload {
            Payload::Keyboard(KeyboardKey { pressed: true, .. }) | Payload::MouseButton(MouseButton { pressed: true, .. }) => {
                Some((Intent::Take, true))
            }
            Payload::Keyboard(KeyboardKey { pressed: false, scancode, .. }) => {
                if !self.keys.contains(scancode) {
                    return;
                }
                self.hub.floor.allow(self.id, Intent::Follow, held > 1, std::time::Instant::now());
                None
            }
            Payload::MouseButton(MouseButton { pressed: false, button, .. }) => {
                if !self.buttons.contains(button) {
                    return;
                }
                self.hub.floor.allow(self.id, Intent::Follow, held > 1, std::time::Instant::now());
                None
            }
            Payload::MouseWheel(_) | Payload::Unicode(_) => Some((Intent::Take, held > 0)),
            Payload::MouseMove(_) | Payload::MousePosition(_) => Some((Intent::Follow, held > 0)),
            // a guest's clipboard changes as it works elsewhere: it reaches the computer while
            // that guest has control, or while no one has
            Payload::Clipboard(_) => {
                if !self.hub.floor.holds(self.id) && self.hub.floor.watch().borrow().holder.is_some() {
                    return;
                }
                None
            }
            _ => None,
        };
        if let Some((intent, busy)) = gate
            && !self.hub.floor.allow(self.id, intent, busy, std::time::Instant::now())
        {
            return;
        }
        match &pkt.payload {
            Payload::Keyboard(k) => {
                if k.pressed {
                    self.keys.insert(k.scancode);
                } else {
                    self.keys.remove(&k.scancode);
                }
            }
            Payload::MouseButton(b) => {
                if b.pressed {
                    self.buttons.insert(b.button);
                } else {
                    self.buttons.remove(&b.button);
                }
            }
            Payload::MouseMove(_)
            | Payload::MousePosition(_)
            | Payload::MouseWheel(_)
            | Payload::Unicode(_)
            | Payload::Clipboard(_) => {}
            Payload::GamepadControl(GamepadControl::Plug { id, .. }) => {
                if *id >= PADS_PER_GUEST || self.pads.contains(id) || self.pads.len() >= MAX_PADS_PER_GUEST {
                    tracing::debug!("guest {}: gamepad {id} refused", self.id);
                    return;
                }
                self.pads.insert(*id);
                tracing::info!("guest {}: gamepad {id} plugged", self.id);
            }
            Payload::GamepadControl(GamepadControl::Unplug { id }) => {
                if !self.pads.remove(id) {
                    return;
                }
                tracing::info!("guest {}: gamepad {id} unplugged", self.id);
            }
            Payload::GamepadEvent(GamepadEvent::Button { id, .. } | GamepadEvent::Axis { id, .. }) => {
                if !self.pads.contains(id) {
                    return;
                }
            }
            // guests do not get to send cursors, vibration or control events to the host
            _ => return,
        }
        // the pipeline's pad ids
        match &mut pkt.payload {
            Payload::GamepadControl(GamepadControl::Plug { id, .. } | GamepadControl::Unplug { id })
            | Payload::GamepadEvent(GamepadEvent::Button { id, .. } | GamepadEvent::Axis { id, .. }) => {
                *id = pad_id(self.id, *id);
            }
            _ => {}
        }
        if let Err(e) = self.hub.sink.consume(pkt) {
            tracing::debug!("input injection failed: {e:?}");
        }
    }
}

impl Drop for GuestInput {
    fn drop(&mut self) {
        self.hub.detach(self.id);
        for scancode in self.keys.drain() {
            let _ = self
                .hub
                .sink
                .consume(InputPacket::new(InputTarget::Host, Payload::Keyboard(KeyboardKey::new(scancode, false))));
        }
        for button in self.buttons.drain() {
            let _ = self
                .hub
                .sink
                .consume(InputPacket::new(InputTarget::Host, Payload::MouseButton(MouseButton::new(button, false))));
        }
        for id in self.pads.drain() {
            let id = pad_id(self.id, id);
            let _ = self.hub.sink.consume(InputPacket::new(InputTarget::Host, Payload::GamepadControl(GamepadControl::Unplug { id })));
        }
    }
}

/// Serves one guest's Kyber input endpoint (reliable, ordered).
/// `id` from [`InputHub::guest_id`], `name` shown to the other guests.
pub async fn serve_guest(hub: Arc<InputHub>, endpoint: InputEndpoint, id: u64, name: String) -> Result<()> {
    let (mut send, mut recv) = endpoint.ready().await?;
    let mut outgoing = hub.attach(id, &name);
    let mut guest = GuestInput { hub, id, keys: HashSet::new(), buttons: HashSet::new(), pads: HashSet::new() };
    let to_guest = async move {
        while let Some(p) = outgoing.recv().await {
            send.send(p).await?;
        }
        anyhow::Ok(())
    };
    let from_guest = async {
        while let Some(p) = recv.recv().await? {
            guest.inject(p);
        }
        anyhow::Ok(())
    };
    tokio::select! {
        r = to_guest => r,
        r = from_guest => r,
    }
}

#[cfg(windows)]
/// Ctrl+Alt+Del from guests: kynput signals the event whose handle is in `KYBER_SAS_EVENT`;
/// a watcher thread then asks Windows for the secure attention sequence. Windows honours
/// `SendSAS` only from a service, so this one is ignored by Windows; the kessl service hands
/// the host it starts an event of its own in `KYBER_SAS_EVENT`, and sends it itself.
fn start_sas_watcher() {
    if std::env::var_os("KYBER_SAS_EVENT").is_some() {
        tracing::info!("Ctrl+Alt+Del from guests goes to the Kessl service");
        return;
    }
    use windows::Win32::Foundation::{HANDLE, WAIT_OBJECT_0};
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW};
    use windows::Win32::System::Threading::{CreateEventW, INFINITE, ResetEvent, WaitForSingleObject};
    use windows::core::{BOOL, s, w};

    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let event = match unsafe { CreateEventW(None, true, false, None) } {
            Ok(h) => h,
            Err(e) => {
                tracing::warn!("Ctrl+Alt+Del unavailable: {e}");
                return;
            }
        };
        let raw = event.0 as isize;
        // SAFETY: set once, before the input pipeline (its only reader) is created.
        unsafe { std::env::set_var("KYBER_SAS_EVENT", raw.to_string()) };
        let spawned = std::thread::Builder::new().name("kessl-sas".into()).spawn(move || {
            let event = HANDLE(raw as *mut _);
            type SendSas = unsafe extern "system" fn(BOOL);
            let send_sas: Option<SendSas> = unsafe {
                LoadLibraryExW(w!("sas.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32)
                    .ok()
                    .and_then(|m| GetProcAddress(m, s!("SendSAS")))
                    .map(|f| std::mem::transmute::<unsafe extern "system" fn() -> isize, SendSas>(f))
            };
            while unsafe { WaitForSingleObject(event, INFINITE) } == WAIT_OBJECT_0 {
                unsafe {
                    let _ = ResetEvent(event);
                }
                match send_sas {
                    Some(send) => {
                        unsafe { send(false.into()) };
                        tracing::info!("guest sent Ctrl+Alt+Del (Windows honours it only from a service)");
                    }
                    None => tracing::warn!("guest sent Ctrl+Alt+Del, but sas.dll is unavailable"),
                }
            }
        });
        if let Err(e) = spawned {
            tracing::warn!("Ctrl+Alt+Del unavailable: {e}");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pad_ids_per_guest() {
        assert_ne!(pad_id(1, 0), pad_id(2, 0));
        for (guest, id) in [(1, 0), (2, 15), (7, 3)] {
            assert_eq!(pad_owner(pad_id(guest, id)), (guest, id));
        }
    }
}
