//! Client input, built on Kyber's kynput: the window feeds keyboard/mouse events into a
//! kynput client pipeline whose network side is the Kyber input endpoint; the pipeline also
//! runs kynput's clipboard sync and delivers the host pointer shape.
//!
//! Keyboard: a low-level hook installed only while a stream window has focus; it ignores
//! injected events, so host and client can share a machine without feedback loops. Client
//! hotkeys (see [`Hotkey`]) never reach the host. System shortcuts (Win, Alt+Tab, Ctrl+Esc,
//! Ctrl+Shift+Esc...) act locally unless immersive mode is on, which sends them to the host.
//! Mouse: absolute positions mapped through the letterbox, or raw relative motion while the
//! host hides its pointer (games).
//! Gamepads: see [`crate::gamepad`].

use crate::viewer::{WM_APP_CURSOR, WM_APP_HOTKEY};
use kessl_client_core::session::{EventSink, UiEvent};
use parking_lot::Mutex;
use kessl_net::kymux_types::InputPacket as WirePacket;
use kynput::windows::ClipboardHandler;
use kynput::{
    CursorData, InputConsumer, InputConsumerHandle, InputHandler, InputHandlerBuilder, InputPacket, InputPipeline,
    InputPipelineConfig, InputTarget, InputType, KeyboardKey, Modifiers, MouseButton, MouseButtonType, Payload,
};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU64, Ordering};
use std::sync::Weak;
use tokio::sync::mpsc;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::UI::WindowsAndMessaging::*;


/// Client shortcuts, handled locally and never sent to the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum Hotkey {
    /// Ctrl+Shift+M: open or close the overlay menu.
    Menu = 1,
    /// Ctrl+Shift+I: immersive mode (system shortcuts go to the host).
    Immersive,
    /// Ctrl+Alt+Enter: fullscreen / windowed.
    Fullscreen,
    /// Ctrl+Alt+End: Ctrl+Alt+Del on the host.
    CtrlAltDel,
    /// Ctrl+Alt+` (the key under Esc): disconnect.
    Disconnect,
    /// Ctrl+Shift+Alt+Z: give keyboard and mouse back to this computer.
    Release,
}

impl Hotkey {
    pub fn from_usize(v: usize) -> Option<Self> {
        [Self::Menu, Self::Immersive, Self::Fullscreen, Self::CtrlAltDel, Self::Disconnect, Self::Release]
            .into_iter()
            .find(|h| *h as usize == v)
    }

    /// Hotkey for a key press (set 1 scancode, 0xE0 prefix for extended keys).
    pub fn detect(scancode: u16, ctrl: bool, alt: bool, shift: bool) -> Option<Self> {
        Some(match (scancode, ctrl, alt, shift) {
            (0x32, true, false, true) => Self::Menu,
            (0x17, true, false, true) => Self::Immersive,
            (0x1C | 0xE01C, true, true, false) => Self::Fullscreen,
            (0xE04F | 0x4F, true, true, false) => Self::CtrlAltDel,
            (0x29, true, true, false) => Self::Disconnect,
            (0x2C, true, true, true) => Self::Release,
            _ => return None,
        })
    }

    /// Label shown in menus, with this keyboard's name for the key under Esc.
    pub fn label(self) -> String {
        match self {
            Self::Menu => "Ctrl+Shift+M".into(),
            Self::Immersive => "Ctrl+Shift+I".into(),
            Self::Fullscreen => "Ctrl+Alt+Enter".into(),
            Self::CtrlAltDel => "Ctrl+Alt+End".into(),
            Self::Disconnect => format!("Ctrl+Alt+{}", key_name(0x29).unwrap_or_else(|| "`".into())),
            Self::Release => "Ctrl+Shift+Alt+Z".into(),
        }
    }
}

/// The local keyboard layout's name for a scancode.
fn key_name(scancode: u16) -> Option<String> {
    let mut buf = [0u16; 32];
    let n = unsafe {
        windows::Win32::UI::Input::KeyboardAndMouse::GetKeyNameTextW(((scancode as i32) & 0xff) << 16, &mut buf)
    };
    (n > 0).then(|| String::from_utf16_lossy(&buf[..n as usize]))
}

/// Modifier state at a key event.
#[derive(Clone, Copy)]
struct Mods {
    ctrl: bool,
    alt: bool,
    shift: bool,
    win: bool,
}

/// Ctrl, Shift and Alt (left and right).
const MODIFIER_KEYS: [u16; 6] = [0x1D, 0xE01D, 0x2A, 0x36, 0x38, 0xE038];

/// Injects key events into this machine's input (the hook lets injected events through).
fn inject_local(keys: &[(u16, bool)]) {
    use windows::Win32::UI::Input::KeyboardAndMouse::*;
    let inputs: Vec<INPUT> = keys
        .iter()
        .map(|&(scancode, pressed)| {
            let mut flags = KEYEVENTF_SCANCODE;
            if scancode & 0xE000 == 0xE000 {
                flags |= KEYEVENTF_EXTENDEDKEY;
            }
            if !pressed {
                flags |= KEYEVENTF_KEYUP;
            }
            INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT { wScan: scancode & 0xff, dwFlags: flags, ..Default::default() },
                },
            }
        })
        .collect();
    unsafe {
        SendInput(&inputs, size_of::<INPUT>() as i32);
    }
}

/// Shortcuts Windows handles itself; they stay local outside immersive mode.
fn is_system_shortcut(scancode: u16, m: &Mods) -> bool {
    matches!(scancode, 0xE05B | 0xE05C) // Win keys
        || m.win
        || (scancode == 0x0F && m.alt) // Alt+Tab
        || (scancode == 0x01 && (m.alt || m.ctrl)) // Alt+Esc, Ctrl+Esc, Ctrl+Shift+Esc
}

/// kynput packet → Kyber wire packet (`None` if it cannot fit the 16-bit length field).
fn to_wire(pkt: &InputPacket) -> Option<WirePacket> {
    let payload = pkt.serialize();
    if payload.len() > u16::MAX as usize {
        tracing::warn!("dropping oversized {:?} input packet", pkt.get_type());
        return None;
    }
    Some(WirePacket { type_: pkt.get_type() as u8, payload: payload.into() })
}

/// Network side of the client pipeline (drops packets until the input endpoint is up).
#[derive(Default)]
struct NetSink {
    tx: Mutex<Option<mpsc::UnboundedSender<WirePacket>>>,
    /// Connections to the host's input so far (gamepads are plugged again on each).
    connections: Arc<AtomicU64>,
}

impl InputConsumer for NetSink {
    fn consume(&self, pkt: InputPacket) -> kynput::Result<()> {
        if let (Some(tx), Some(wire)) = (self.tx.lock().as_ref(), to_wire(&pkt)) {
            let _ = tx.send(wire);
        }
        Ok(())
    }
}

/// Sits in front of the pipeline router and remembers what is held down, to release it all
/// when the window loses focus (no stuck keys on the host).
struct Tracker {
    router: Arc<dyn InputConsumer>,
    keys: Mutex<HashSet<u16>>,
    buttons: Mutex<HashSet<MouseButtonType>>,
}

impl InputConsumer for Tracker {
    fn consume(&self, pkt: InputPacket) -> kynput::Result<()> {
        match &pkt.payload {
            Payload::Keyboard(k) if k.pressed => {
                self.keys.lock().insert(k.scancode);
            }
            Payload::Keyboard(k) => {
                self.keys.lock().remove(&k.scancode);
            }
            Payload::MouseButton(b) if b.pressed => {
                self.buttons.lock().insert(b.button);
            }
            Payload::MouseButton(b) => {
                self.buttons.lock().remove(&b.button);
            }
            _ => {}
        }
        self.router.consume(pkt)
    }
}

impl Tracker {
    fn release_all(&self) {
        let keys: Vec<u16> = self.keys.lock().drain().collect();
        let alt = keys.iter().any(|k| matches!(k, 0x38 | 0xE038));
        let ctrl = keys.iter().any(|k| matches!(k, 0x1D | 0xE01D));
        if alt && !ctrl {
            // releasing a lone Alt would open the menu bar of the host's focused app: tap Ctrl
            for pressed in [true, false] {
                let _ = self
                    .router
                    .consume(InputPacket::new(InputTarget::Host, Payload::Keyboard(KeyboardKey::new(0x1D, pressed))));
            }
        }
        for scancode in keys {
            let _ = self
                .router
                .consume(InputPacket::new(InputTarget::Host, Payload::Keyboard(KeyboardKey::new(scancode, false))));
        }
        let buttons: Vec<MouseButtonType> = self.buttons.lock().drain().collect();
        for button in buttons {
            let _ = self
                .router
                .consume(InputPacket::new(InputTarget::Host, Payload::MouseButton(MouseButton::new(button, false))));
        }
    }

    fn any_button(&self) -> bool {
        !self.buttons.lock().is_empty()
    }
}

/// Host pointer, as last reported.
struct CursorState {
    hidden: bool,
    current: Option<HCURSOR>,
    /// Shapes cycle (arrow, I-beam, hand...): keep the converted cursors.
    cache: HashMap<Vec<u8>, HCURSOR>,
}

/// Receives the host pointer from the pipeline and tells the window thread.
struct CursorHandler {
    hwnd: AtomicIsize,
    state: Mutex<CursorState>,
}

// HCURSOR handles are process-wide.
unsafe impl Send for CursorHandler {}
unsafe impl Sync for CursorHandler {}

impl InputConsumer for CursorHandler {
    fn consume(&self, pkt: InputPacket) -> kynput::Result<()> {
        let Payload::Cursor(c) = pkt.payload else { return Ok(()) };
        if c.visible && matches!(c.data, CursorData::None) {
            // the host pointer moved: here the pointer is this computer's own mouse
            return Ok(());
        }
        tracing::debug!("host pointer: visible={} {}x{} hotspot {},{}", c.visible, c.width, c.height, c.xhot, c.yhot);
        {
            let mut st = self.state.lock();
            st.hidden = !c.visible;
            if c.visible
                && let CursorData::Png(png) = &c.data {
                    let cached = st.cache.get(png).copied();
                    let cursor = match cached {
                        Some(h) => Some(h),
                        None => match create_cursor(png, c.xhot, c.yhot) {
                            Ok(h) => {
                                if st.cache.len() < 128 {
                                    st.cache.insert(png.clone(), h);
                                }
                                Some(h)
                            }
                            Err(e) => {
                                tracing::debug!("cannot create cursor: {e:#}");
                                None
                            }
                        },
                    };
                    if cursor.is_some() {
                        st.current = cursor;
                    }
                }
        }
        let hwnd = HWND(self.hwnd.load(Ordering::Acquire) as *mut _);
        if !hwnd.is_invalid() {
            unsafe {
                let _ = PostMessageW(Some(hwnd), WM_APP_CURSOR, WPARAM(0), LPARAM(0));
            }
        }
        Ok(())
    }
}

impl InputHandler for CursorHandler {
    fn start(self: Arc<Self>) -> kynput::Result<()> {
        Ok(())
    }
    fn stop(self: Arc<Self>) -> kynput::Result<()> {
        Ok(())
    }
    fn to_consumer(self: Arc<Self>) -> Option<InputConsumerHandle> {
        Some(InputConsumerHandle { consumer: self, handled_types: vec![InputType::Cursor] })
    }
}

/// PNG (straight alpha) → Win32 cursor.
fn create_cursor(png_data: &[u8], xhot: u32, yhot: u32) -> anyhow::Result<HCURSOR> {
    let mut decoder = png::Decoder::new(std::io::Cursor::new(png_data));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::ALPHA);
    let mut reader = decoder.read_info()?;
    let mut rgba = vec![0u8; reader.output_buffer_size().unwrap_or(0)];
    let info = reader.next_frame(&mut rgba)?;
    anyhow::ensure!(info.color_type == png::ColorType::Rgba, "unexpected cursor format {:?}", info.color_type);
    let (w, h) = (info.width as i32, info.height as i32);
    unsafe {
        let header = BITMAPV5HEADER {
            bV5Size: size_of::<BITMAPV5HEADER>() as u32,
            bV5Width: w,
            bV5Height: -h,
            bV5Planes: 1,
            bV5BitCount: 32,
            bV5Compression: BI_BITFIELDS,
            bV5RedMask: 0x00FF_0000,
            bV5GreenMask: 0x0000_FF00,
            bV5BlueMask: 0x0000_00FF,
            bV5AlphaMask: 0xFF00_0000,
            ..Default::default()
        };
        let mut bits = std::ptr::null_mut();
        let hdc = GetDC(None);
        let color = CreateDIBSection(Some(hdc), &header as *const _ as *const BITMAPINFO, DIB_RGB_COLORS, &mut bits, None, 0);
        ReleaseDC(None, hdc);
        let color = color?;
        let dst = std::slice::from_raw_parts_mut(bits as *mut u8, (w * h * 4) as usize);
        for (d, s) in dst.chunks_exact_mut(4).zip(rgba.chunks_exact(4)) {
            d.copy_from_slice(&[s[2], s[1], s[0], s[3]]);
        }
        let mask = CreateBitmap(w, h, 1, 1, None);
        let ii = ICONINFO { fIcon: false.into(), xHotspot: xhot, yHotspot: yhot, hbmMask: mask, hbmColor: color };
        let icon = CreateIconIndirect(&ii);
        let _ = DeleteObject(color.into());
        let _ = DeleteObject(mask.into());
        Ok(HCURSOR(icon?.0))
    }
}

pub struct ClientInput {
    pipeline: InputPipeline,
    router: Arc<dyn InputConsumer>,
    tracker: Arc<Tracker>,
    net: Arc<NetSink>,
    cursor: Arc<CursorHandler>,
    /// To the controller.
    events: EventSink,
    gamepads: Mutex<Option<crate::gamepad::Gamepads>>,
    hook: Mutex<Option<HHOOK>>,
    modifiers: Mutex<Modifiers>,
    /// Keys whose press was swallowed by the hook (their release must be swallowed too).
    swallowed: Mutex<HashSet<u16>>,
    /// Keys whose press stayed local (hotkeys, system shortcuts): their release too.
    local: Mutex<HashSet<u16>>,
    /// Modifiers held for the host, then replayed locally for a system shortcut (Alt for
    /// Alt+Tab...): their release goes to both.
    promoted: Mutex<HashSet<u16>>,
    /// The focused stream window.
    hwnd: AtomicIsize,
    /// Keyboard/mouse currently go to the host.
    pub captured: AtomicBool,
    /// Mouse in relative mode (pointer hidden and clipped).
    pub relative: AtomicBool,
    /// System shortcuts (Win, Alt+Tab, Ctrl+Esc...) go to the host.
    pub immersive: AtomicBool,
    /// `KESSL_INPUT_SELFTEST`: never capture the local keyboard/mouse.
    self_test: bool,
}

// The hook handle is only used on the window thread.
unsafe impl Send for ClientInput {}
unsafe impl Sync for ClientInput {}

static HOOK_TARGET: Mutex<Option<Weak<ClientInput>>> = Mutex::new(None);

unsafe extern "system" fn keyboard_hook(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    unsafe {
        if code == HC_ACTION as i32 {
            let kb = &*(lparam.0 as *const KBDLLHOOKSTRUCT);
            // Injected events come from SendInput (e.g. a host on this same machine).
            if kb.flags.0 & LLKHF_INJECTED.0 == 0 {
                let target = HOOK_TARGET.lock().as_ref().and_then(Weak::upgrade);
                if let Some(input) = target {
                    let pressed = matches!(wparam.0 as u32, WM_KEYDOWN | WM_SYSKEYDOWN);
                    let mut scancode = kb.scanCode as u16;
                    if kb.flags.0 & LLKHF_EXTENDED.0 != 0 && kb.vkCode != 0x90 /* VK_NUMLOCK */ {
                        scancode |= 0xE000;
                    }
                    if input.hook_key(scancode, pressed) {
                        return LRESULT(1);
                    }
                }
            }
        }
        CallNextHookEx(None, code, wparam, lparam)
    }
}

/// kynput's clipboard listener registers its window class and never unregisters it, so a
/// second session in the same process failed with "class already exists" (1410) and had no
/// clipboard. Once the earlier session's window is gone the class can be unregistered; while
/// another clipboard window lives this fails and the new listener fails as before.
fn forget_clipboard_class() {
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    // the class name kynput uses (kynput/src/windows/clipboard.rs)
    let Ok(module) = (unsafe { GetModuleHandleW(None) }) else { return };
    let _ = unsafe { UnregisterClassW(windows::core::w!("Clipboard classname"), Some(module.into())) };
}

impl ClientInput {
    pub fn new(clipboard: bool, events: EventSink) -> anyhow::Result<Arc<Self>> {
        let cursor = Arc::new(CursorHandler {
            hwnd: AtomicIsize::new(0),
            state: Mutex::new(CursorState { hidden: false, current: None, cache: HashMap::new() }),
        });
        let mut builders: Vec<InputHandlerBuilder> = Vec::new();
        let c = cursor.clone();
        builders.push(Box::new(move |_router| Ok(c as Arc<dyn InputHandler>)));
        if clipboard {
            builders.push(Box::new(|router| {
                forget_clipboard_class();
                Ok(Arc::new(ClipboardHandler::new(InputTarget::Host, router, true, true)?) as Arc<dyn InputHandler>)
            }));
        }
        let pipeline = InputPipeline::new(InputPipelineConfig {
            target: InputTarget::Client,
            cursor_format: Default::default(),
            builders,
        })
        .map_err(|e| anyhow::anyhow!("kynput client pipeline: {e:?}"))?;
        let net = Arc::new(NetSink::default());
        pipeline.plug_network(net.clone()).map_err(|e| anyhow::anyhow!("{e:?}"))?;
        pipeline.start().map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let router = pipeline.get_input_sink();
        let tracker = Arc::new(Tracker { router: router.clone(), keys: Default::default(), buttons: Default::default() });
        let self_test = std::env::var("KESSL_INPUT_SELFTEST").is_ok();
        // "pads": the pads plugged here are read all the same
        let real_pads = std::env::var("KESSL_INPUT_SELFTEST").is_ok_and(|v| v == "pads");
        // straight to the network: pads are not keyboard/mouse capture (see gamepad.rs)
        let gamepads = if (self_test && !real_pads) || std::env::var("KESSL_GAMEPAD_SELFTEST").is_ok() {
            None
        } else {
            let to_host = net.clone();
            crate::gamepad::Gamepads::start(
                move |payload| {
                    let _ = to_host.consume(InputPacket::new(InputTarget::Host, payload));
                },
                net.connections.clone(),
            )
            .inspect_err(|e| tracing::warn!("gamepads unavailable: {e}"))
            .ok()
        };
        Ok(Arc::new(Self {
            pipeline,
            router,
            tracker,
            net,
            cursor,
            events,
            gamepads: Mutex::new(gamepads),
            hook: Mutex::new(None),
            modifiers: Mutex::new(Modifiers::default()),
            swallowed: Mutex::new(HashSet::new()),
            local: Mutex::new(HashSet::new()),
            promoted: Mutex::new(HashSet::new()),
            hwnd: AtomicIsize::new(0),
            captured: AtomicBool::new(false),
            relative: AtomicBool::new(false),
            immersive: AtomicBool::new(false),
            self_test,
        }))
    }

    /// The stream window that has the focus (receives pointer and hotkey notifications).
    pub fn set_window(self: &Arc<Self>, hwnd: HWND) {
        self.cursor.hwnd.store(hwnd.0 as isize, Ordering::Release);
        self.hwnd.store(hwnd.0 as isize, Ordering::Release);
        *HOOK_TARGET.lock() = Some(Arc::downgrade(self));
    }


    /// Sends a keyboard/mouse event to the host, if captured.
    pub fn send(&self, payload: Payload) {
        if self.captured.load(Ordering::Relaxed) {
            let _ = self.tracker.consume(InputPacket::new(InputTarget::Host, payload));
        }
    }

    pub fn any_button(&self) -> bool {
        self.tracker.any_button()
    }

    pub fn host_cursor(&self) -> (bool, Option<HCURSOR>) {
        let st = self.cursor.state.lock();
        (st.hidden, st.current)
    }

    /// Test aid (`KESSL_INPUT_SELFTEST`): sends a fixed sequence without touching local devices.
    pub fn self_test(&self, display_id: u32) {
        let script = [
            Payload::MousePosition(kynput::MousePosition::new(display_id, 100, 200)),
            Payload::MouseButton(MouseButton::new(MouseButtonType::Left, true)),
            Payload::MouseButton(MouseButton::new(MouseButtonType::Left, false)),
            Payload::MouseWheel(kynput::MouseWheel::new(0.0, -1.0)),
            Payload::Keyboard(KeyboardKey::new(0x1E, true)),  // A
            Payload::Keyboard(KeyboardKey::new(0x1E, false)),
            Payload::MouseMove(kynput::MouseMove::new(5, -3)),
            Payload::Keyboard(KeyboardKey::new(0x2A, true)), // LShift, left held: released by the host on disconnect
        ];
        for p in script {
            let _ = self.tracker.consume(InputPacket::new(InputTarget::Host, p));
        }
        tracing::info!("input self test sent");
    }

    /// Sends Ctrl+Alt+Del to the host (the local one cannot be intercepted).
    pub fn send_ctrl_alt_del(&self) {
        for (scancode, pressed) in [(0x1D, true), (0x38, true), (0xE053, true), (0xE053, false), (0x38, false), (0x1D, false)]
        {
            let _ = self
                .tracker
                .consume(InputPacket::new(InputTarget::Host, Payload::Keyboard(KeyboardKey::new(scancode, pressed))));
        }
    }

    pub fn toggle_immersive(&self) -> bool {
        !self.immersive.fetch_xor(true, Ordering::Relaxed)
    }

    /// Keyboard hook (window thread): forwards the key, returns whether to swallow it locally.
    fn hook_key(&self, scancode: u16, pressed: bool) -> bool {
        if !self.captured.load(Ordering::Relaxed) {
            return false;
        }
        // The hook sees every key of this computer: only the viewer in front gets them, even
        // if it missed losing the focus (or took control without it).
        let hwnd = self.hwnd.load(Ordering::Acquire);
        if hwnd == 0 || unsafe { GetForegroundWindow() }.0 as isize != hwnd {
            return false;
        }
        let m = {
            let mut m = self.modifiers.lock();
            m.update(scancode, pressed);
            Mods { ctrl: m.ctrl, alt: m.alt, shift: m.shift, win: m.win }
        };
        if pressed && let Some(hotkey) = Hotkey::detect(scancode, m.ctrl, m.alt, m.shift) {
            self.local.lock().insert(scancode);
            self.swallowed.lock().insert(scancode);
            let hwnd = HWND(self.hwnd.load(Ordering::Acquire) as *mut _);
            unsafe {
                let _ = PostMessageW(Some(hwnd), WM_APP_HOTKEY, WPARAM(hotkey as usize), LPARAM(0));
            }
            return true;
        }
        if !pressed && self.promoted.lock().remove(&scancode) {
            self.send(Payload::Keyboard(KeyboardKey::new(scancode, false)));
            return false;
        }
        if !pressed && self.local.lock().remove(&scancode) {
            // release of a local key: hotkeys stay swallowed, system shortcuts go to Windows
            return self.swallowed.lock().remove(&scancode);
        }
        if !self.immersive.load(Ordering::Relaxed) && is_system_shortcut(scancode, &m) {
            if !pressed {
                return false;
            }
            self.local.lock().insert(scancode);
            // the held modifiers went to the host only: replay them locally, then the key
            let held: Vec<u16> = {
                let mut swallowed = self.swallowed.lock();
                MODIFIER_KEYS.into_iter().filter(|k| swallowed.remove(k)).collect()
            };
            if held.is_empty() {
                return false;
            }
            self.promoted.lock().extend(held.iter().copied());
            let keys: Vec<(u16, bool)> = held.iter().map(|k| (*k, true)).chain([(scancode, true)]).collect();
            inject_local(&keys);
            return true;
        }
        self.send(Payload::Keyboard(KeyboardKey::new(scancode, pressed)));
        let mut swallowed = self.swallowed.lock();
        if pressed {
            swallowed.insert(scancode);
            true
        } else {
            // a key pressed before the capture started: let the local system see its release
            swallowed.remove(&scancode)
        }
    }

    /// Starts sending keyboard and mouse (window focused or clicked). Window thread only.
    pub fn capture(&self) {
        if self.self_test || self.captured.swap(true, Ordering::Relaxed) {
            return;
        }
        *self.modifiers.lock() = Modifiers::default();
        self.local.lock().clear();
        self.promoted.lock().clear();
        let mut hook = self.hook.lock();
        if hook.is_none() {
            match unsafe { SetWindowsHookExW(WH_KEYBOARD_LL, Some(keyboard_hook), None, 0) } {
                Ok(h) => *hook = Some(h),
                Err(e) => tracing::warn!("keyboard hook unavailable: {e}"),
            }
        }
    }

    /// Stops sending keyboard and mouse and releases everything held. Window thread only.
    pub fn release(&self) {
        if !self.captured.swap(false, Ordering::Relaxed) {
            return;
        }
        if let Some(h) = self.hook.lock().take() {
            unsafe {
                let _ = UnhookWindowsHookEx(h);
            }
        }
        self.swallowed.lock().clear();
        self.tracker.release_all();
    }
}

impl kessl_client_core::session::InputBridge for ClientInput {
    /// Connects the pipeline to the Kyber input endpoint: returns the outgoing packets.
    fn connect(&self) -> mpsc::UnboundedReceiver<WirePacket> {
        let (tx, rx) = mpsc::unbounded_channel();
        *self.net.tx.lock() = Some(tx);
        self.net.connections.fetch_add(1, Ordering::Relaxed);
        rx
    }

    fn disconnect(&self) {
        *self.net.tx.lock() = None;
    }

    /// A packet from the host (pointer, clipboard, gamepad vibration).
    fn receive(&self, wire: WirePacket) {
        match InputPacket::deserialize(wire.type_, InputTarget::Client, &wire.payload) {
            Ok(InputPacket { payload: Payload::GamepadEvent(kynput::GamepadEvent::Rumble { id, large_motor, small_motor, .. }), .. }) => {
                crate::gamepad::Gamepads::rumble(id, large_motor, small_motor);
            }
            Ok(InputPacket { payload: Payload::GamepadControl(kynput::GamepadControl::Unplug { id }), .. }) => {
                tracing::warn!("the host cannot use gamepad {id} (it needs the ViGEmBus driver)");
                self.events.send(UiEvent::GamepadRefused { id });
            }
            Ok(pkt) => {
                let _ = self.router.consume(pkt);
            }
            Err(e) => tracing::debug!("bad input packet type {}: {e:?}", wire.type_),
        }
    }

    fn connected(&self, primary_display: u32) {
        if self.self_test {
            self.self_test(primary_display);
        }
        if std::env::var("KESSL_GAMEPAD_SELFTEST").is_ok() {
            let net = self.net.clone();
            crate::gamepad::self_test(move |p| {
                let _ = net.consume(InputPacket::new(InputTarget::Host, p));
            });
        }
    }
}

impl Drop for ClientInput {
    fn drop(&mut self) {
        // unplugs the pads on the host, if still connected
        self.gamepads.lock().take();
        if let Some(h) = self.hook.lock().take() {
            unsafe {
                let _ = UnhookWindowsHookEx(h);
            }
        }
        let _ = self.pipeline.stop();
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn png_to_cursor() {
        // 4x4 half transparent red, encoded like kynput's cursor filter does
        let mut png_data = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut png_data, 4, 4);
            enc.set_color(png::ColorType::Rgba);
            enc.set_depth(png::BitDepth::Eight);
            let mut w = enc.write_header().unwrap();
            w.write_image_data(&[255, 0, 0, 128].repeat(16)).unwrap();
        }
        let cursor = super::create_cursor(&png_data, 1, 1).unwrap();
        assert!(!cursor.is_invalid());
    }

    use super::*;

    #[test]
    fn hotkeys() {
        assert_eq!(Hotkey::detect(0x17, true, false, true), Some(Hotkey::Immersive));
        assert_eq!(Hotkey::detect(0x32, true, false, true), Some(Hotkey::Menu));
        assert_eq!(Hotkey::detect(0xE01C, true, true, false), Some(Hotkey::Fullscreen));
        assert_eq!(Hotkey::detect(0xE04F, true, true, false), Some(Hotkey::CtrlAltDel));
        assert_eq!(Hotkey::detect(0x2C, true, true, true), Some(Hotkey::Release));
        // Ctrl+I, Ctrl+Alt+Shift+I, Shift+I: for the host
        assert_eq!(Hotkey::detect(0x17, true, false, false), None);
        assert_eq!(Hotkey::detect(0x17, true, true, true), None);
        assert_eq!(Hotkey::detect(0x17, false, false, true), None);
        for h in [Hotkey::Menu, Hotkey::Immersive, Hotkey::Fullscreen, Hotkey::CtrlAltDel, Hotkey::Disconnect, Hotkey::Release] {
            assert_eq!(Hotkey::from_usize(h as usize), Some(h));
        }
        assert_eq!(Hotkey::from_usize(0), None);
    }

    #[test]
    fn system_shortcuts() {
        let none = Mods { ctrl: false, alt: false, shift: false, win: false };
        let alt = Mods { alt: true, ..none };
        let ctrl = Mods { ctrl: true, ..none };
        let win = Mods { win: true, ..none };
        assert!(is_system_shortcut(0xE05B, &none)); // Win
        assert!(is_system_shortcut(0x0F, &alt)); // Alt+Tab
        assert!(is_system_shortcut(0x01, &ctrl)); // Ctrl+Esc (and Ctrl+Shift+Esc)
        assert!(is_system_shortcut(0x26, &win)); // Win+L
        assert!(!is_system_shortcut(0x0F, &none)); // Tab
        assert!(!is_system_shortcut(0x01, &none)); // Esc
        assert!(!is_system_shortcut(0x3E, &alt)); // Alt+F4 goes to the host
        assert!(!is_system_shortcut(0x38, &alt)); // Alt itself
    }

    /// A second clipboard listener in the same process, once the first one stopped (a guest's
    /// second session): kynput's window class is still registered unless it is forgotten.
    #[test]
    fn second_clipboard_listener() {
        struct Nobody;
        impl kynput::InputConsumer for Nobody {
            fn consume(&self, _pkt: kynput::InputPacket) -> kynput::Result<()> {
                Ok(())
            }
        }
        let nobody: Arc<dyn kynput::InputConsumer> = Arc::new(Nobody);
        let listener = || ClipboardHandler::new(InputTarget::Host, Arc::downgrade(&nobody), true, true).map(Arc::new);
        // a listener that works has its (hidden) window; kynput only logs one that failed
        // (this process's: a running Kessl has its own)
        let listening = || {
            let mut after = None;
            while let Ok(w) = unsafe { FindWindowExW(None, after, windows::core::w!("Clipboard classname"), None) } {
                let mut pid = 0;
                unsafe { GetWindowThreadProcessId(w, Some(&mut pid)) };
                if pid == std::process::id() {
                    return true;
                }
                after = Some(w);
            }
            false
        };
        let first = listener().expect("first listener");
        assert!(listening());
        first.stop().expect("stop");
        let dead = listener().expect("second listener");
        assert!(!listening(), "kynput fixed? then forget_clipboard_class can go");
        let _ = dead.stop();
        forget_clipboard_class();
        let third = listener().expect("third listener");
        assert!(listening());
        third.stop().expect("stop");
    }
}
