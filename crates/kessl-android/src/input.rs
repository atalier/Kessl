//! Input from the app (remote, gamepad, keyboard, mouse, on-screen keyboard), already turned
//! into keyboard, mouse, text and gamepad events by the Kotlin side, sent as kynput packets.
//! From the host: the pointer shape, which the app draws itself (the host does not draw it in
//! the video), and gamepad vibration.

use crate::client::Events;
use kynput::{
    CursorData, GamepadAxis, GamepadButton, GamepadControl, GamepadEvent, InputPacket, InputTarget, KeyboardKey,
    MouseButton, MouseButtonType, MouseMove, MousePosition, MouseWheel, Payload, UnicodeInput,
};
use kessl_client_core::session::InputBridge;
use kessl_net::kymux_types::InputPacket as WirePacket;
use std::collections::HashSet;
use std::sync::{Mutex, PoisonError};
use tokio::sync::mpsc;

/// The host's pointer, as it last reported it.
#[derive(Default)]
pub struct HostCursor {
    pub visible: bool,
    pub png: Vec<u8>,
    pub xhot: u32,
    pub yhot: u32,
    /// Changes with the shape: the app fetches the PNG again.
    pub serial: u64,
}

pub struct AndroidInput {
    tx: Mutex<Option<mpsc::UnboundedSender<WirePacket>>>,
    /// Keys and buttons held down, released when the app goes to the background.
    held_keys: Mutex<HashSet<u16>>,
    held_buttons: Mutex<HashSet<u8>>,
    pub cursor: Mutex<HostCursor>,
    events: Events,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The app's button numbers (see `core`'s `Native.kt`).
fn button(id: u8) -> Option<MouseButtonType> {
    Some(match id {
        0 => MouseButtonType::Left,
        1 => MouseButtonType::Right,
        2 => MouseButtonType::Middle,
        3 => MouseButtonType::Side,
        4 => MouseButtonType::Extra,
        _ => return None,
    })
}

/// The app's gamepad button numbers: kynput's order (see `core`'s `Native.kt`).
fn pad_button(id: u8) -> Option<GamepadButton> {
    GamepadButton::values().get(id as usize).copied()
}

/// The app's axis numbers: kynput's order (left X, left Y, right X, right Y, left trigger,
/// right trigger).
fn pad_axis(id: u8) -> Option<GamepadAxis> {
    GamepadAxis::values().get(id as usize).copied()
}

impl AndroidInput {
    pub fn new(events: Events) -> Self {
        Self {
            tx: Mutex::new(None),
            held_keys: Default::default(),
            held_buttons: Default::default(),
            cursor: Default::default(),
            events,
        }
    }

    fn send(&self, payload: Payload) {
        let pkt = InputPacket::new(InputTarget::Host, payload);
        let data = pkt.serialize();
        if data.len() > u16::MAX as usize {
            return;
        }
        if let Some(tx) = lock(&self.tx).as_ref() {
            let _ = tx.send(WirePacket { type_: pkt.get_type() as u8, payload: data.into() });
        }
    }

    /// A key, as a set 1 scancode (0xE0xx for extended keys).
    pub fn key(&self, scancode: u16, pressed: bool) {
        let mut held = lock(&self.held_keys);
        if pressed {
            held.insert(scancode);
        } else if !held.remove(&scancode) {
            return; // its press was not sent (pressed before the session)
        }
        drop(held);
        self.send(Payload::Keyboard(KeyboardKey::new(scancode, pressed)));
    }

    pub fn text(&self, text: &str) {
        for c in text.chars() {
            self.send(Payload::Unicode(UnicodeInput::new(c)));
        }
    }

    pub fn mouse_move(&self, dx: i16, dy: i16) {
        self.send(Payload::MouseMove(MouseMove::new(dx, dy)));
    }

    pub fn mouse_position(&self, display_id: u32, x: i16, y: i16) {
        self.send(Payload::MousePosition(MousePosition::new(display_id, x, y)));
    }

    pub fn mouse_button(&self, id: u8, pressed: bool) {
        let Some(b) = button(id) else { return };
        let mut held = lock(&self.held_buttons);
        if pressed {
            held.insert(id);
        } else if !held.remove(&id) {
            return;
        }
        drop(held);
        self.send(Payload::MouseButton(MouseButton::new(b, pressed)));
    }

    pub fn wheel(&self, dx: f32, dy: f32) {
        self.send(Payload::MouseWheel(MouseWheel::new(dx, dy)));
    }

    /// A gamepad appeared (ids chosen by the app, below 16). USB ids let the host pick the
    /// kind of virtual pad (DualShock 4 for Sony's, else Xbox 360).
    pub fn gamepad_plug(&self, id: u32, vendor_id: u16, product_id: u16) {
        let nonzero = |v: u16| (v != 0).then_some(v);
        self.send(Payload::GamepadControl(GamepadControl::Plug {
            id,
            vendor_id: nonzero(vendor_id),
            product_id: nonzero(product_id),
        }));
    }

    pub fn gamepad_unplug(&self, id: u32) {
        self.send(Payload::GamepadControl(GamepadControl::Unplug { id }));
    }

    pub fn gamepad_button(&self, id: u32, button: u8, pressed: bool) {
        if let Some(type_) = pad_button(button) {
            self.send(Payload::GamepadEvent(GamepadEvent::Button { id, type_, pressed }));
        }
    }

    /// Sticks -32768..32767 (Y down), triggers 0..32767.
    pub fn gamepad_axis(&self, id: u32, axis: u8, value: i16) {
        if let Some(type_) = pad_axis(axis) {
            self.send(Payload::GamepadEvent(GamepadEvent::Axis { id, type_, value }));
        }
    }

    /// Releases everything held (the app lost the focus): no stuck keys on the host.
    pub fn release_all(&self) {
        let keys: Vec<u16> = lock(&self.held_keys).drain().collect();
        for k in keys {
            self.send(Payload::Keyboard(KeyboardKey::new(k, false)));
        }
        let buttons: Vec<u8> = lock(&self.held_buttons).drain().collect();
        for b in buttons.into_iter().filter_map(button) {
            self.send(Payload::MouseButton(MouseButton::new(b, false)));
        }
    }
}

impl InputBridge for AndroidInput {
    fn connect(&self) -> mpsc::UnboundedReceiver<WirePacket> {
        let (tx, rx) = mpsc::unbounded_channel();
        *lock(&self.tx) = Some(tx);
        self.events.push(serde_json::json!({ "type": "input" }));
        rx
    }

    fn receive(&self, wire: WirePacket) {
        let pkt = match InputPacket::deserialize(wire.type_, InputTarget::Client, &wire.payload) {
            Ok(p) => p,
            Err(e) => {
                tracing::debug!("bad input packet type {}: {e:?}", wire.type_);
                return;
            }
        };
        if let Payload::GamepadEvent(GamepadEvent::Rumble { id, large_motor, small_motor, .. }) = pkt.payload {
            self.events.push(serde_json::json!({ "type": "rumble", "id": id, "large": large_motor, "small": small_motor }));
            return;
        }
        if let Payload::GamepadControl(GamepadControl::Unplug { id }) = pkt.payload {
            tracing::warn!("the host cannot use gamepad {id} (it needs the ViGEmBus driver)");
            self.events.push(serde_json::json!({ "type": "gamepadRefused", "id": id }));
            return;
        }
        if let Payload::Cursor(c) = pkt.payload {
            if c.visible {
                // where the host pointer is (its hotspot, in host display pixels): the app
                // draws it there unless its own input moved it a moment ago
                let (x, y) = (c.x + c.xhot as i32, c.y + c.yhot as i32);
                self.events.push(serde_json::json!({ "type": "cursorPos", "display": c.display_id, "x": x, "y": y }));
            }
            if c.visible && matches!(c.data, CursorData::None) {
                return; // moved only
            }
            let mut cursor = lock(&self.cursor);
            cursor.visible = c.visible;
            if let CursorData::Png(png) = c.data
                && (png != cursor.png || (c.xhot, c.yhot) != (cursor.xhot, cursor.yhot))
            {
                cursor.png = png;
                cursor.xhot = c.xhot;
                cursor.yhot = c.yhot;
                cursor.serial += 1;
            }
            let event = serde_json::json!({
                "type": "cursor", "visible": c.visible, "serial": cursor.serial, "xhot": cursor.xhot, "yhot": cursor.yhot,
            });
            drop(cursor);
            self.events.push(event);
        }
    }

    fn disconnect(&self) {
        *lock(&self.tx) = None;
    }
}
