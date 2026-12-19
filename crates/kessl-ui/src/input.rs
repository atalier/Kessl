//! Win32 window messages → egui input events.

use egui::{Event, Key, Modifiers, MouseWheelUnit, PointerButton, Pos2, RawInput, Rect, Vec2};
use std::time::Instant;
use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::UI::Input::KeyboardAndMouse::*;
use windows::Win32::UI::WindowsAndMessaging::*;

/// Not exported by the `windows` crate's WindowsAndMessaging module.
pub const WM_MOUSELEAVE: u32 = 0x02A3;

pub fn modifiers() -> Modifiers {
    let down = |vk: VIRTUAL_KEY| unsafe { GetKeyState(vk.0 as i32) } < 0;
    let ctrl = down(VK_CONTROL);
    Modifiers { alt: down(VK_MENU), ctrl, shift: down(VK_SHIFT), mac_cmd: false, command: ctrl }
}

fn key_from_vk(vk: u16) -> Option<Key> {
    let vk = VIRTUAL_KEY(vk);
    Some(match vk {
        VK_LEFT => Key::ArrowLeft,
        VK_RIGHT => Key::ArrowRight,
        VK_UP => Key::ArrowUp,
        VK_DOWN => Key::ArrowDown,
        VK_BACK => Key::Backspace,
        VK_DELETE => Key::Delete,
        VK_RETURN => Key::Enter,
        VK_ESCAPE => Key::Escape,
        VK_TAB => Key::Tab,
        VK_HOME => Key::Home,
        VK_END => Key::End,
        VK_PRIOR => Key::PageUp,
        VK_NEXT => Key::PageDown,
        VK_INSERT => Key::Insert,
        VK_SPACE => Key::Space,
        _ => {
            let c = vk.0 as u8;
            if vk.0 < 0x80 && (c.is_ascii_uppercase() || c.is_ascii_digit()) {
                return Key::from_name(&(c as char).to_string());
            }
            return None;
        }
    })
}

/// Collects egui events from window messages (window thread) until the next frame takes them.
pub struct EguiInput {
    events: Vec<Event>,
    start: Instant,
    high_surrogate: Option<u16>,
    focused: bool,
}

impl Default for EguiInput {
    fn default() -> Self {
        Self { events: Vec::new(), start: Instant::now(), high_surrogate: None, focused: true }
    }
}

impl EguiInput {
    pub fn push(&mut self, event: Event) {
        self.events.push(event);
    }

    pub fn has_events(&self) -> bool {
        !self.events.is_empty()
    }

    /// Mouse position (client pixels) → points.
    pub fn pointer(x: i32, y: i32, pixels_per_point: f32) -> Pos2 {
        Pos2::new(x as f32 / pixels_per_point, y as f32 / pixels_per_point)
    }

    /// Mouse messages. Returns `true` when the message was a mouse event.
    pub fn handle_mouse(&mut self, msg: u32, wparam: WPARAM, lparam: LPARAM, ppp: f32) -> bool {
        let x = (lparam.0 & 0xffff) as i16 as i32;
        let y = ((lparam.0 >> 16) & 0xffff) as i16 as i32;
        let pos = Self::pointer(x, y, ppp);
        let button = |pressed: bool, button: PointerButton| Event::PointerButton { pos, button, pressed, modifiers: modifiers() };
        let event = match msg {
            WM_MOUSEMOVE => Event::PointerMoved(pos),
            WM_LBUTTONDOWN | WM_LBUTTONDBLCLK => button(true, PointerButton::Primary),
            WM_LBUTTONUP => button(false, PointerButton::Primary),
            WM_RBUTTONDOWN | WM_RBUTTONDBLCLK => button(true, PointerButton::Secondary),
            WM_RBUTTONUP => button(false, PointerButton::Secondary),
            WM_MBUTTONDOWN | WM_MBUTTONDBLCLK => button(true, PointerButton::Middle),
            WM_MBUTTONUP => button(false, PointerButton::Middle),
            WM_MOUSEWHEEL | WM_MOUSEHWHEEL => {
                let delta = ((wparam.0 >> 16) & 0xffff) as i16 as f32 / WHEEL_DELTA as f32;
                let delta = if msg == WM_MOUSEWHEEL { Vec2::new(0.0, delta) } else { Vec2::new(-delta, 0.0) };
                Event::MouseWheel {
                    unit: MouseWheelUnit::Line,
                    delta,
                    phase: egui::TouchPhase::Move,
                    source: egui::MouseWheelSource::Wheel,
                    modifiers: modifiers(),
                }
            }
            WM_MOUSELEAVE => Event::PointerGone,
            _ => return false,
        };
        self.events.push(event);
        true
    }

    /// Keyboard and text messages (for text fields). Returns `true` when handled.
    pub fn handle_key(&mut self, msg: u32, wparam: WPARAM, lparam: LPARAM) -> bool {
        match msg {
            WM_KEYDOWN | WM_SYSKEYDOWN | WM_KEYUP | WM_SYSKEYUP => {
                let pressed = matches!(msg, WM_KEYDOWN | WM_SYSKEYDOWN);
                let m = modifiers();
                let Some(key) = key_from_vk(wparam.0 as u16) else { return false };
                if pressed && m.ctrl && !m.alt {
                    let clip = match key {
                        Key::C => Some(Event::Copy),
                        Key::X => Some(Event::Cut),
                        Key::V => Some(Event::Paste(crate::clipboard::get_text().unwrap_or_default())),
                        _ => None,
                    };
                    if let Some(e) = clip {
                        self.events.push(e);
                        return true;
                    }
                }
                let repeat = pressed && (lparam.0 >> 30) & 1 == 1;
                self.events.push(Event::Key { key, physical_key: None, pressed, repeat, modifiers: m });
                true
            }
            WM_CHAR => {
                let unit = wparam.0 as u16;
                if (0xD800..0xDC00).contains(&unit) {
                    self.high_surrogate = Some(unit);
                    return true;
                }
                let units: Vec<u16> = match self.high_surrogate.take() {
                    Some(high) => vec![high, unit],
                    None => vec![unit],
                };
                let text: String = char::decode_utf16(units).filter_map(Result::ok).collect();
                let m = modifiers();
                if !text.chars().any(char::is_control) && !(m.ctrl && !m.alt) {
                    self.events.push(Event::Text(text));
                }
                true
            }
            WM_SETFOCUS | WM_KILLFOCUS => {
                self.focused = msg == WM_SETFOCUS;
                self.events.push(Event::WindowFocused(self.focused));
                false
            }
            _ => false,
        }
    }

    /// Everything since the last frame, for a `size` pixels viewport.
    pub fn take(&mut self, size: (u32, u32), pixels_per_point: f32) -> RawInput {
        let mut raw = raw_input(std::mem::take(&mut self.events), size, pixels_per_point, self.start.elapsed().as_secs_f64());
        raw.focused = self.focused;
        raw
    }
}

/// egui input for one frame of a `size` pixels viewport.
pub fn raw_input(events: Vec<Event>, size: (u32, u32), pixels_per_point: f32, time: f64) -> RawInput {
    let mut raw = RawInput {
        screen_rect: Some(Rect::from_min_size(
            Pos2::ZERO,
            Vec2::new(size.0 as f32, size.1 as f32) / pixels_per_point,
        )),
        time: Some(time),
        focused: true,
        events,
        ..Default::default()
    };
    raw.viewports.entry(raw.viewport_id).or_default().native_pixels_per_point = Some(pixels_per_point);
    raw
}

/// Window DPI scale (per-monitor DPI aware process).
pub fn pixels_per_point(hwnd: HWND) -> f32 {
    let dpi = unsafe { windows::Win32::UI::HiDpi::GetDpiForWindow(hwnd) };
    if dpi == 0 { 1.0 } else { dpi as f32 / 96.0 }
}

/// Asks Windows for a WM_MOUSELEAVE when the pointer leaves `hwnd`.
pub fn track_mouse_leave(hwnd: HWND) {
    let mut tme = TRACKMOUSEEVENT {
        cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
        dwFlags: TME_LEAVE,
        hwndTrack: hwnd,
        dwHoverTime: 0,
    };
    unsafe {
        let _ = TrackMouseEvent(&mut tme);
    }
}
