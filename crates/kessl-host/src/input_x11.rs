//! Guest keyboard and mouse on an X11 desktop, through the XTest extension: what x11vnc and
//! other X11 remote desktops use. It needs no access to `/dev/uinput`, and it reaches X servers
//! that read no kernel devices (Xvfb, Xvnc).

use kynput::{
    InputConsumer, InputConsumerHandle, InputHandler, InputPacket, InputType, KeyboardKey, MouseButton,
    MouseButtonType, MousePosition, MouseWheel, Payload,
};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::Arc;
use xcb::{x, xtest};

pub struct XTestInput {
    state: Mutex<State>,
}

struct State {
    /// Made on first use, and again after an error: the X socket is this handler's alone.
    x: Option<XServer>,
    /// Where each display is on the X screen.
    displays: HashMap<u32, (i32, i32)>,
    /// Wheel amounts not yet a whole notch (smooth scrolling clients send fractions).
    wheel: (f32, f32),
    /// The last connection failure was reported.
    reported: bool,
}

struct XServer {
    conn: xcb::Connection,
    root: x::Window,
}

impl XServer {
    /// `None` when there is no X server, or it lacks XTest.
    fn connect() -> Option<Self> {
        let (conn, screen) = xcb::Connection::connect_with_extensions(None, &[xcb::Extension::Test], &[]).ok()?;
        let root = conn.get_setup().roots().nth(screen as usize)?.root();
        // the extension's version must be stated before its requests
        conn.wait_for_reply(conn.send_request(&xtest::GetVersion { major_version: 2, minor_version: 2 })).ok()?;
        Some(Self { conn, root })
    }
}

// core X events (fixed by the protocol)
const KEY_PRESS: u8 = 2;
const KEY_RELEASE: u8 = 3;
const BUTTON_PRESS: u8 = 4;
const BUTTON_RELEASE: u8 = 5;
const MOTION_NOTIFY: u8 = 6;

// X button numbers (wheel: 4 up, 5 down, 6 left, 7 right)
const BUTTON_WHEEL_UP: u8 = 4;
const BUTTON_WHEEL_DOWN: u8 = 5;
const BUTTON_WHEEL_LEFT: u8 = 6;
const BUTTON_WHEEL_RIGHT: u8 = 7;

impl XTestInput {
    /// `None` when there is no X server with XTest to reach.
    pub fn new(host_config: &kynput::HostConfig) -> Option<Self> {
        XServer::connect()?;
        let mut state = State { x: None, displays: HashMap::new(), wheel: (0.0, 0.0), reported: false };
        state.set_displays(host_config);
        Some(Self { state: Mutex::new(state) })
    }

    pub fn set_displays(&self, host_config: &kynput::HostConfig) {
        self.state.lock().set_displays(host_config);
    }
}

impl State {
    fn set_displays(&mut self, host_config: &kynput::HostConfig) {
        self.displays = host_config.display_list.iter().map(|d| (d.id, (d.x, d.y))).collect();
    }

    fn fake(&self, kind: u8, detail: u8, x: i16, y: i16) {
        let Some(server) = &self.x else { return };
        server.conn.send_request(&xtest::FakeInput {
            r#type: kind,
            detail,
            time: x::CURRENT_TIME,
            root: server.root,
            root_x: x,
            root_y: y,
            deviceid: 0,
        });
    }

    fn key(&self, key: &KeyboardKey) {
        // Windows scancode → evdev code; X keycodes are evdev codes + 8
        let Some(code) = kynput::linux::utils::keycode_convert::scancode_to_keycode(key.scancode) else {
            tracing::debug!("input: no X key for scancode {:#x}", key.scancode);
            return;
        };
        let Ok(keycode) = u8::try_from(code + 8) else { return };
        self.fake(if key.pressed { KEY_PRESS } else { KEY_RELEASE }, keycode, 0, 0);
    }

    fn button(&self, b: &MouseButton) {
        let button = match b.button {
            MouseButtonType::Left => 1,
            MouseButtonType::Middle => 2,
            MouseButtonType::Right => 3,
            MouseButtonType::Side => 8,
            MouseButtonType::Extra => 9,
        };
        self.fake(if b.pressed { BUTTON_PRESS } else { BUTTON_RELEASE }, button, 0, 0);
    }

    fn position(&self, p: &MousePosition) {
        let Some((dx, dy)) = self.displays.get(&p.display_id) else {
            tracing::debug!("input: position on unknown display {}", p.display_id);
            return;
        };
        let (x, y) = (dx + p.x as i32, dy + p.y as i32);
        self.fake(MOTION_NOTIFY, 0, x.clamp(0, i16::MAX as i32) as i16, y.clamp(0, i16::MAX as i32) as i16);
    }

    fn relative(&self, dx: i16, dy: i16) {
        // detail 1: relative to where the pointer is
        self.fake(MOTION_NOTIFY, 1, dx, dy);
    }

    fn wheel(&mut self, w: &MouseWheel) {
        self.wheel.0 += w.dx;
        self.wheel.1 += w.dy;
        let notches = |amount: &mut f32| {
            let whole = amount.trunc();
            *amount -= whole;
            whole as i32
        };
        let (h, v) = (notches(&mut self.wheel.0), notches(&mut self.wheel.1));
        let click = |button: u8, times: i32| {
            for _ in 0..times.unsigned_abs().min(20) {
                self.fake(BUTTON_PRESS, button, 0, 0);
                self.fake(BUTTON_RELEASE, button, 0, 0);
            }
        };
        click(if v > 0 { BUTTON_WHEEL_DOWN } else { BUTTON_WHEEL_UP }, v);
        click(if h > 0 { BUTTON_WHEEL_RIGHT } else { BUTTON_WHEEL_LEFT }, h);
    }
}

impl InputConsumer for XTestInput {
    fn consume(&self, pkt: InputPacket) -> kynput::Result<()> {
        let mut c = self.state.lock();
        if c.x.is_none() {
            c.x = XServer::connect();
            if c.x.is_none() {
                if !c.reported {
                    tracing::warn!("input: cannot reach the X server");
                    c.reported = true;
                }
                return Ok(());
            }
            c.reported = false;
        }
        match &pkt.payload {
            Payload::Keyboard(k) => c.key(k),
            Payload::MouseButton(b) => c.button(b),
            Payload::MousePosition(p) => c.position(p),
            Payload::MouseMove(m) => c.relative(m.dx, m.dy),
            Payload::MouseWheel(w) => c.wheel(w),
            other => tracing::debug!("input: {other:?} is not injected on X11"),
        }
        if let Some(Err(e)) = c.x.as_ref().map(|x| x.conn.flush()) {
            tracing::warn!("input: lost the X server ({e}): connecting again");
            c.x = None;
        }
        Ok(())
    }
}

impl InputHandler for XTestInput {
    fn start(self: Arc<Self>) -> kynput::Result<()> {
        Ok(())
    }
    fn update_host_config(self: Arc<Self>, host_config: Arc<kynput::HostConfig>) -> kynput::Result<()> {
        self.set_displays(&host_config);
        Ok(())
    }
    fn stop(self: Arc<Self>) -> kynput::Result<()> {
        Ok(())
    }
    fn to_consumer(self: Arc<Self>) -> Option<InputConsumerHandle> {
        use InputType::*;
        Some(InputConsumerHandle {
            consumer: self,
            handled_types: vec![Keyboard, MouseButton, MousePosition, MouseMove, MouseWheel],
        })
    }
}
