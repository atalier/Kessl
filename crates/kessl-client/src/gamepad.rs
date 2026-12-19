//! Gamepads for the host: Xbox controllers and compatibles, read through XInput while a
//! stream window of this app is in front, sent as kynput gamepad packets. The host plugs a
//! virtual controller for each (ViGEm) and sends its vibration back ([`Gamepads::rumble`]).
//!
//! When no stream window is in front the pads stay plugged on the host but read as idle: a
//! game the user plays locally meanwhile does not drive the host.
//!
//! On a computer that is also the host, the host's virtual controllers are XInput controllers
//! too: this app sees them like real ones (the host takes at most 4 per guest).

use kynput::{GamepadAxis, GamepadButton, GamepadControl, GamepadEvent, Payload};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::UI::Input::XboxController::*;
use windows::Win32::UI::WindowsAndMessaging::{GetClassNameW, GetForegroundWindow};

const SLOTS: u32 = XUSER_MAX_COUNT;
/// Polling period while a pad is connected (a pad reports every 4 to 8 ms).
const POLL: Duration = Duration::from_millis(4);
/// Empty slots are slow to query: looked at once a second for new pads.
const SCAN_EMPTY: Duration = Duration::from_secs(1);

const BUTTONS: [(XINPUT_GAMEPAD_BUTTON_FLAGS, GamepadButton); 14] = [
    (XINPUT_GAMEPAD_A, GamepadButton::A),
    (XINPUT_GAMEPAD_B, GamepadButton::B),
    (XINPUT_GAMEPAD_X, GamepadButton::X),
    (XINPUT_GAMEPAD_Y, GamepadButton::Y),
    (XINPUT_GAMEPAD_BACK, GamepadButton::Back),
    (XINPUT_GAMEPAD_START, GamepadButton::Start),
    (XINPUT_GAMEPAD_LEFT_THUMB, GamepadButton::LeftStick),
    (XINPUT_GAMEPAD_RIGHT_THUMB, GamepadButton::RightStick),
    (XINPUT_GAMEPAD_LEFT_SHOULDER, GamepadButton::LeftShoulder),
    (XINPUT_GAMEPAD_RIGHT_SHOULDER, GamepadButton::RightShoulder),
    (XINPUT_GAMEPAD_DPAD_UP, GamepadButton::DPadUp),
    (XINPUT_GAMEPAD_DPAD_DOWN, GamepadButton::DPadDown),
    (XINPUT_GAMEPAD_DPAD_LEFT, GamepadButton::DPadLeft),
    (XINPUT_GAMEPAD_DPAD_RIGHT, GamepadButton::DPadRight),
];

const AXES: [GamepadAxis; 6] = [
    GamepadAxis::LeftX,
    GamepadAxis::LeftY,
    GamepadAxis::RightX,
    GamepadAxis::RightY,
    GamepadAxis::TriggerLeft,
    GamepadAxis::TriggerRight,
];

/// A pad as kynput sees it: SDL conventions (sticks -32768..32767 with Y pointing down,
/// triggers 0..32767).
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
struct Report {
    buttons: u16,
    axes: [i16; 6],
}

impl Report {
    fn from_xinput(g: &XINPUT_GAMEPAD) -> Self {
        // XInput's Y points up
        let flip = |v: i16| v.saturating_neg().max(-32767);
        let trigger = |t: u8| (t as i32 * 32767 / 255) as i16;
        Self {
            buttons: g.wButtons.0,
            axes: [g.sThumbLX, flip(g.sThumbLY), g.sThumbRX, flip(g.sThumbRY), trigger(g.bLeftTrigger), trigger(g.bRightTrigger)],
        }
    }

    /// The packets that take a pad from `self` to `next`.
    fn diff(&self, id: u32, next: &Report, out: &mut Vec<Payload>) {
        for (mask, button) in BUTTONS {
            let (was, is) = (self.buttons & mask.0 != 0, next.buttons & mask.0 != 0);
            if was != is {
                out.push(Payload::GamepadEvent(GamepadEvent::Button { id, type_: button, pressed: is }));
            }
        }
        for (i, axis) in AXES.into_iter().enumerate() {
            if self.axes[i] != next.axes[i] {
                out.push(Payload::GamepadEvent(GamepadEvent::Axis { id, type_: axis, value: next.axes[i] }));
            }
        }
    }
}

/// A stream window of this app is in front (not the launcher, not another app).
fn stream_window_in_front() -> bool {
    let mut name = [0u16; 32];
    let n = unsafe { GetClassNameW(GetForegroundWindow(), &mut name) } as usize;
    String::from_utf16_lossy(&name[..n]) == crate::viewer::CLASS_NAME_STR
}

pub struct Gamepads {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Gamepads {
    /// Polls the pads on a thread; `send` gets their packets. `connection` counts the
    /// connections to the host: a new one gets every pad plugged again.
    pub fn start(send: impl Fn(Payload) + Send + 'static, connection: Arc<AtomicU64>) -> std::io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let stop = stop.clone();
            std::thread::Builder::new().name("kessl-gamepads".into()).spawn(move || poll(&stop, &send, &connection))?
        };
        Ok(Self { stop, thread: Some(thread) })
    }

    /// The host's game made pad `id` vibrate (motor speeds 0..65535; 0, 0 stops).
    pub fn rumble(id: u32, large_motor: u16, small_motor: u16) {
        if id < SLOTS {
            let v = XINPUT_VIBRATION { wLeftMotorSpeed: large_motor, wRightMotorSpeed: small_motor };
            unsafe { XInputSetState(id, &v) };
        }
    }
}

impl Drop for Gamepads {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

struct Pad {
    /// What the host was last told.
    sent: Report,
    /// The connection it was plugged on.
    connection: u64,
}

fn poll(stop: &AtomicBool, send: &dyn Fn(Payload), connection: &AtomicU64) {
    let mut pads: [Option<Pad>; SLOTS as usize] = Default::default();
    let mut last_scan: Option<Instant> = None;
    let mut out = Vec::new();
    while !stop.load(Ordering::Relaxed) {
        let scan = last_scan.is_none_or(|t| t.elapsed() >= SCAN_EMPTY);
        if scan {
            last_scan = Some(Instant::now());
        }
        let active = stream_window_in_front();
        let current = connection.load(Ordering::Relaxed);
        for slot in 0..SLOTS {
            let pad = &mut pads[slot as usize];
            if pad.is_none() && !scan {
                continue;
            }
            let mut state = XINPUT_STATE::default();
            if unsafe { XInputGetState(slot, &mut state) } != ERROR_SUCCESS.0 {
                if pad.take().is_some() {
                    tracing::info!("gamepad {slot} unplugged");
                    out.push(Payload::GamepadControl(GamepadControl::Unplug { id: slot }));
                }
                continue;
            }
            let report = if active { Report::from_xinput(&state.Gamepad) } else { Report::default() };
            match pad {
                Some(p) if p.connection == current => {
                    p.sent.diff(slot, &report, &mut out);
                    p.sent = report;
                }
                _ => {
                    // new pad, or a new connection: the host knows nothing of it
                    if pad.is_none() {
                        tracing::info!("gamepad {slot} plugged");
                    }
                    out.push(Payload::GamepadControl(GamepadControl::Plug { id: slot, vendor_id: None, product_id: None }));
                    Report::default().diff(slot, &report, &mut out);
                    *pad = Some(Pad { sent: report, connection: current });
                }
            }
        }
        for p in out.drain(..) {
            send(p);
        }
        std::thread::sleep(if pads.iter().any(Option::is_some) { POLL } else { Duration::from_millis(100) });
    }
    for slot in 0..SLOTS {
        if pads[slot as usize].is_some() {
            Gamepads::rumble(slot, 0, 0);
            send(Payload::GamepadControl(GamepadControl::Unplug { id: slot }));
        }
    }
}

/// Test aid (`KESSL_GAMEPAD_SELFTEST`, local pads not read): plugs pad 0, holds A with the left
/// stick to the right for 8 s, then unplugs it.
pub fn self_test(send: impl Fn(Payload) + Send + 'static) {
    let _ = std::thread::Builder::new().name("kessl-gamepad-test".into()).spawn(move || {
        send(Payload::GamepadControl(GamepadControl::Plug { id: 0, vendor_id: None, product_id: None }));
        std::thread::sleep(Duration::from_millis(500));
        send(Payload::GamepadEvent(GamepadEvent::Button { id: 0, type_: GamepadButton::A, pressed: true }));
        send(Payload::GamepadEvent(GamepadEvent::Axis { id: 0, type_: GamepadAxis::LeftX, value: 20000 }));
        tracing::info!("gamepad self test: pad 0 plugged, A held, left stick right");
        std::thread::sleep(Duration::from_secs(8));
        send(Payload::GamepadControl(GamepadControl::Unplug { id: 0 }));
        tracing::info!("gamepad self test: pad 0 unplugged");
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xinput_to_kynput() {
        let g = XINPUT_GAMEPAD {
            wButtons: XINPUT_GAMEPAD_BUTTON_FLAGS(XINPUT_GAMEPAD_A.0 | XINPUT_GAMEPAD_DPAD_LEFT.0),
            bLeftTrigger: 255,
            bRightTrigger: 0,
            sThumbLX: -32768,
            sThumbLY: -32768,
            sThumbRX: 100,
            sThumbRY: 32767,
        };
        let r = Report::from_xinput(&g);
        assert_eq!(r.axes, [-32768, 32767, 100, -32767, 32767, 0]);
        let mut out = Vec::new();
        Report::default().diff(2, &r, &mut out);
        assert_eq!(out.len(), 2 + 5); // A, D-pad left; every axis but the right trigger
        assert!(matches!(out[0], Payload::GamepadEvent(GamepadEvent::Button { id: 2, type_: GamepadButton::A, pressed: true })));
        out.clear();
        r.diff(2, &r, &mut out);
        assert!(out.is_empty());
    }
}
