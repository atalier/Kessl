//! A stream window (UI thread): one per watched host display. Its render thread presents
//! into it through a DXGI swapchain; this module turns window messages into host input,
//! or into overlay input when the pointer is on the overlay.

use crate::controller::{Action, SessionUi};
use crate::input::{ClientInput, Hotkey};
use crate::render::RenderCmd;
use crossbeam_channel::{Receiver, Sender};
use anyhow::Result;
use kynput::{MouseButton, MouseButtonType, MouseMove, MousePosition, MouseWheel, Payload};
use parking_lot::Mutex;
use kessl_ui::egui;
use kessl_ui::input::{EguiInput, WM_MOUSELEAVE};
use std::cell::Cell;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};
use windows::Win32::Foundation::*;
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Input::KeyboardAndMouse::{GetKeyState, ReleaseCapture, SetCapture, VK_CONTROL, VK_MENU, VK_SHIFT};
use windows::Win32::UI::Input::*;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{HSTRING, PCWSTR, w};

/// Host pointer changed (posted by the input pipeline).
pub const WM_APP_CURSOR: u32 = WM_APP + 1;
/// A client hotkey was pressed while the keyboard is captured (`wparam`: [`Hotkey`]).
pub const WM_APP_HOTKEY: u32 = WM_APP + 2;
/// The title changed (other threads must not call `SetWindowText`: it waits for this thread).
const WM_APP_TITLE: u32 = WM_APP + 3;

/// Overlay input, written by the window thread and consumed by the render thread.
#[derive(Default)]
pub struct OverlayInput {
    pub events: Vec<egui::Event>,
    /// Interactive overlay areas (client pixels).
    pub hit: Vec<RECT>,
    /// A menu is open: every click goes to the overlay.
    pub modal: bool,
    /// The pointer is on the overlay.
    inside: bool,
    /// The last button press went to the overlay (its release must too).
    pressed: bool,
}

pub struct ViewerShared {
    pub id: usize,
    pub ui: Arc<SessionUi>,
    pub hwnd: AtomicIsize,
    pub width: AtomicU32,
    pub height: AtomicU32,
    pub closed: AtomicBool,
    /// Stream size, for mapping window coordinates to host coordinates.
    pub stream_width: AtomicU32,
    pub stream_height: AtomicU32,
    /// Host display shown (mouse positions are relative to it).
    pub display_id: AtomicU32,
    /// Host display this window should show (differs from `display_id` while switching).
    pub wanted: AtomicU32,
    /// To the render thread.
    pub render: Sender<RenderCmd>,
    pub overlay: Mutex<OverlayInput>,
    pub fullscreen: AtomicBool,
    /// The render thread records this window to a file.
    pub recording: AtomicBool,
    placement: Mutex<WINDOWPLACEMENT>,
    title: Mutex<String>,
}

impl ViewerShared {
    pub fn new(id: usize, ui: Arc<SessionUi>, display_id: u32, stream: (u32, u32)) -> (Arc<Self>, Receiver<RenderCmd>) {
        let (render, cmds) = crossbeam_channel::unbounded();
        let shared = Arc::new(Self {
            id,
            ui,
            hwnd: AtomicIsize::new(0),
            width: AtomicU32::new(0),
            height: AtomicU32::new(0),
            closed: AtomicBool::new(false),
            stream_width: AtomicU32::new(stream.0),
            stream_height: AtomicU32::new(stream.1),
            display_id: AtomicU32::new(display_id),
            wanted: AtomicU32::new(display_id),
            render,
            overlay: Mutex::new(OverlayInput::default()),
            fullscreen: AtomicBool::new(false),
            recording: AtomicBool::new(false),
            placement: Mutex::new(WINDOWPLACEMENT { length: size_of::<WINDOWPLACEMENT>() as u32, ..Default::default() }),
            title: Mutex::new(String::new()),
        });
        (shared, cmds)
    }

    pub fn hwnd(&self) -> HWND {
        HWND(self.hwnd.load(Ordering::Acquire) as *mut _)
    }

    pub fn size(&self) -> (u32, u32) {
        (self.width.load(Ordering::Relaxed), self.height.load(Ordering::Relaxed))
    }

    pub fn stream_size(&self) -> (u32, u32) {
        (self.stream_width.load(Ordering::Relaxed), self.stream_height.load(Ordering::Relaxed))
    }

    /// Sets the window title (any thread).
    pub fn set_title(&self, title: &str) {
        *self.title.lock() = title.to_string();
        unsafe {
            let _ = PostMessageW(Some(self.hwnd()), WM_APP_TITLE, WPARAM(0), LPARAM(0));
        }
    }

    fn input(&self) -> Option<&Arc<ClientInput>> {
        self.ui.input.as_ref()
    }

    /// Borderless fullscreen on the window's monitor, or back to the saved window.
    pub fn toggle_fullscreen(&self) {
        let hwnd = self.hwnd();
        unsafe {
            let style = GetWindowLongW(hwnd, GWL_STYLE) as u32;
            if style & WS_OVERLAPPEDWINDOW.0 != 0 {
                let mut mi = MONITORINFO { cbSize: size_of::<MONITORINFO>() as u32, ..Default::default() };
                let mut placement = self.placement.lock();
                if GetWindowPlacement(hwnd, &mut *placement).is_ok()
                    && GetMonitorInfoW(MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST), &mut mi).as_bool()
                {
                    SetWindowLongW(hwnd, GWL_STYLE, (style & !WS_OVERLAPPEDWINDOW.0) as i32);
                    let r = mi.rcMonitor;
                    let _ = SetWindowPos(
                        hwnd,
                        Some(HWND_TOP),
                        r.left,
                        r.top,
                        r.right - r.left,
                        r.bottom - r.top,
                        SWP_NOOWNERZORDER | SWP_FRAMECHANGED,
                    );
                    self.fullscreen.store(true, Ordering::Relaxed);
                }
            } else {
                SetWindowLongW(hwnd, GWL_STYLE, (style | WS_OVERLAPPEDWINDOW.0) as i32);
                let _ = SetWindowPlacement(hwnd, &*self.placement.lock());
                let _ = SetWindowPos(
                    hwnd,
                    None,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOOWNERZORDER | SWP_FRAMECHANGED,
                );
                self.fullscreen.store(false, Ordering::Relaxed);
            }
        }
        if let Some(input) = self.input() {
            update_mouse_mode(hwnd, self, input);
        }
    }

    /// The monitor most of the window is on.
    pub fn monitor(&self) -> isize {
        unsafe { MonitorFromWindow(self.hwnd(), MONITOR_DEFAULTTONEAREST) }.0 as isize
    }

    pub fn is_focused(&self) -> bool {
        unsafe { GetForegroundWindow() == self.hwnd() }
    }

    pub fn focus(&self) {
        let hwnd = self.hwnd();
        unsafe {
            if IsIconic(hwnd).as_bool() {
                let _ = ShowWindow(hwnd, SW_RESTORE);
            }
            let _ = SetForegroundWindow(hwnd);
        }
    }

    /// Mouse mode may change (menu opened or closed).
    pub fn refresh_mouse_mode(&self) {
        let hwnd = self.hwnd();
        unsafe {
            let _ = PostMessageW(Some(hwnd), WM_APP_CURSOR, WPARAM(0), LPARAM(0));
        }
    }
}

/// Largest rectangle of the source aspect ratio centered in `dst`.
pub fn letterbox(src: (u32, u32), dst: (u32, u32)) -> RECT {
    let scale = (dst.0 as f64 / src.0.max(1) as f64).min(dst.1 as f64 / src.1.max(1) as f64);
    let (w, h) = ((src.0 as f64 * scale).round() as i32, (src.1 as f64 * scale).round() as i32);
    let (x, y) = ((dst.0 as i32 - w) / 2, (dst.1 as i32 - h) / 2);
    RECT { left: x, top: y, right: x + w, bottom: y + h }
}

const CLASS_NAME: PCWSTR = w!("kesslViewerWindow");
/// [`CLASS_NAME`] as a string.
pub(crate) const CLASS_NAME_STR: &str = "kesslViewerWindow";

thread_local! {
    static LAST_POS: Cell<Option<(u32, i16, i16)>> = const { Cell::new(None) };
}

fn lparam_point(lparam: LPARAM) -> (i32, i32) {
    ((lparam.0 & 0xffff) as i16 as i32, ((lparam.0 >> 16) & 0xffff) as i16 as i32)
}

/// Window client coordinates → host display pixels (`None` outside the video unless `clamp`).
fn to_host(shared: &ViewerShared, x: i32, y: i32, clamp: bool) -> Option<(i16, i16)> {
    let stream = shared.stream_size();
    let r = letterbox(stream, shared.size());
    let (vw, vh) = (r.right - r.left, r.bottom - r.top);
    if vw <= 0 || vh <= 0 {
        return None;
    }
    if !clamp && (x < r.left || x >= r.right || y < r.top || y >= r.bottom) {
        return None;
    }
    let hx = ((x - r.left) as f64 * stream.0 as f64 / vw as f64).clamp(0.0, stream.0 as f64 - 1.0);
    let hy = ((y - r.top) as f64 * stream.1 as f64 / vh as f64).clamp(0.0, stream.1 as f64 - 1.0);
    Some((hx as i16, hy as i16))
}

fn send_position(shared: &ViewerShared, input: &ClientInput, lparam: LPARAM) {
    if input.relative.load(Ordering::Relaxed) {
        return;
    }
    let (x, y) = lparam_point(lparam);
    let display_id = shared.display_id.load(Ordering::Relaxed);
    if let Some(pos) = to_host(shared, x, y, input.any_button())
        && LAST_POS.get() != Some((display_id, pos.0, pos.1))
    {
        LAST_POS.set(Some((display_id, pos.0, pos.1)));
        input.send(Payload::MousePosition(MousePosition::new(display_id, pos.0, pos.1)));
    }
}

fn arrow() {
    unsafe {
        let _ = SetCursor(LoadCursorW(None, IDC_ARROW).ok());
    }
}

/// Shows the host pointer shape (or nothing in relative mode / when the host hides it).
fn apply_cursor(input: &ClientInput) {
    unsafe {
        if !input.captured.load(Ordering::Relaxed) {
            arrow();
            return;
        }
        let (hidden, cursor) = input.host_cursor();
        if hidden || input.relative.load(Ordering::Relaxed) {
            SetCursor(None);
        } else {
            let _ = SetCursor(cursor.or_else(|| LoadCursorW(None, IDC_ARROW).ok()));
        }
    }
}

fn pointer_in_client(hwnd: HWND) -> Option<POINT> {
    unsafe {
        let mut pt = POINT::default();
        let mut rc = RECT::default();
        (GetCursorPos(&mut pt).is_ok()
            && ScreenToClient(hwnd, &mut pt).as_bool()
            && GetClientRect(hwnd, &mut rc).is_ok()
            && PtInRect(&rc, pt).as_bool())
        .then_some(pt)
    }
}

/// Relative mode while captured, the host hides its pointer and no menu is open (games read
/// raw motion).
fn update_mouse_mode(hwnd: HWND, shared: &ViewerShared, input: &ClientInput) {
    let (hidden, _) = input.host_cursor();
    let menu = shared.overlay.lock().modal;
    let want = hidden && !menu && input.captured.load(Ordering::Relaxed) && unsafe { GetForegroundWindow() } == hwnd;
    unsafe {
        if want {
            // (re)clip to the video area
            let r = letterbox(shared.stream_size(), shared.size());
            let mut tl = POINT { x: r.left, y: r.top };
            let mut br = POINT { x: r.right, y: r.bottom };
            let _ = ClientToScreen(hwnd, &mut tl);
            let _ = ClientToScreen(hwnd, &mut br);
            let _ = ClipCursor(Some(&RECT { left: tl.x, top: tl.y, right: br.x, bottom: br.y }));
            if !input.relative.swap(true, Ordering::Relaxed) {
                tracing::info!("host pointer hidden: relative mouse mode");
            }
        } else if input.relative.swap(false, Ordering::Relaxed) {
            let _ = ClipCursor(None);
            LAST_POS.set(None);
            tracing::info!("absolute mouse mode");
        }
    }
    if let Some(pt) = pointer_in_client(hwnd) {
        if on_overlay(shared, pt) {
            arrow();
        } else {
            apply_cursor(input);
        }
    }
}

fn on_overlay(shared: &ViewerShared, pt: POINT) -> bool {
    let o = shared.overlay.lock();
    o.modal || o.hit.iter().any(|r| unsafe { PtInRect(r, pt) }.as_bool())
}

fn mouse_button(msg: u32, wparam: WPARAM) -> Option<(MouseButtonType, bool)> {
    let xbutton = || {
        if (wparam.0 >> 16) & 0xffff == XBUTTON1 as usize { MouseButtonType::Side } else { MouseButtonType::Extra }
    };
    Some(match msg {
        WM_LBUTTONDOWN => (MouseButtonType::Left, true),
        WM_LBUTTONUP => (MouseButtonType::Left, false),
        WM_RBUTTONDOWN => (MouseButtonType::Right, true),
        WM_RBUTTONUP => (MouseButtonType::Right, false),
        WM_MBUTTONDOWN => (MouseButtonType::Middle, true),
        WM_MBUTTONUP => (MouseButtonType::Middle, false),
        WM_XBUTTONDOWN => (xbutton(), true),
        WM_XBUTTONUP => (xbutton(), false),
        _ => return None,
    })
}

/// Mouse on the overlay: hand the event to egui. Returns `Some` when consumed.
fn handle_overlay(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM, shared: &ViewerShared) -> Option<LRESULT> {
    let is_mouse = matches!(
        msg,
        WM_MOUSEMOVE
            | WM_LBUTTONDOWN
            | WM_LBUTTONUP
            | WM_RBUTTONDOWN
            | WM_RBUTTONUP
            | WM_MBUTTONDOWN
            | WM_MBUTTONUP
            | WM_MOUSEWHEEL
            | WM_MOUSEHWHEEL
            | WM_MOUSELEAVE
    );
    if !is_mouse {
        return None;
    }
    let host_drag = shared.input().is_some_and(|i| i.any_button());
    let ppp = kessl_ui::input::pixels_per_point(hwnd);
    let mut o = shared.overlay.lock();
    let idle = o.events.is_empty();
    let result = overlay_event(hwnd, msg, wparam, lparam, &mut o, host_drag, ppp);
    if idle && !o.events.is_empty() {
        drop(o);
        let _ = shared.render.send(RenderCmd::Wake);
    }
    result
}

fn overlay_event(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    o: &mut OverlayInput,
    host_drag: bool,
    ppp: f32,
) -> Option<LRESULT> {
    if msg == WM_MOUSELEAVE {
        if std::mem::take(&mut o.inside) {
            o.events.push(egui::Event::PointerGone);
        }
        return None;
    }
    let (x, y) = lparam_point(lparam);
    // wheel positions are in screen coordinates
    let pt = if matches!(msg, WM_MOUSEWHEEL | WM_MOUSEHWHEEL) {
        pointer_in_client(hwnd).unwrap_or(POINT { x: -1, y: -1 })
    } else {
        POINT { x, y }
    };
    let over = o.modal || o.hit.iter().any(|r| unsafe { PtInRect(r, pt) }.as_bool());
    let push = |o: &mut OverlayInput| {
        let mut input = EguiInput::default();
        input.handle_mouse(msg, wparam, lparam, ppp);
        let mut raw = input.take((1, 1), ppp);
        o.events.append(&mut raw.events);
    };
    match msg {
        WM_MOUSEMOVE => {
            if over || o.pressed {
                push(o);
                o.inside = true;
                arrow();
                return Some(LRESULT(0));
            }
            if std::mem::take(&mut o.inside) {
                o.events.push(egui::Event::PointerGone);
            }
            None
        }
        WM_LBUTTONDOWN | WM_RBUTTONDOWN | WM_MBUTTONDOWN if over && !host_drag => {
            // egui needs the position of the press
            o.events.push(egui::Event::PointerMoved(EguiInput::pointer(x, y, ppp)));
            push(o);
            o.pressed = true;
            unsafe {
                SetCapture(hwnd);
            }
            Some(LRESULT(0))
        }
        WM_LBUTTONUP | WM_RBUTTONUP | WM_MBUTTONUP if o.pressed => {
            push(o);
            o.pressed = false;
            unsafe {
                let _ = ReleaseCapture();
            }
            Some(LRESULT(0))
        }
        WM_MOUSEWHEEL | WM_MOUSEHWHEEL if over => {
            push(o);
            Some(LRESULT(0))
        }
        _ => None,
    }
}

/// Host input; returns `Some` when the message is consumed.
fn handle_input(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM, shared: &ViewerShared) -> Option<LRESULT> {
    let input = shared.input()?;
    let captured = input.captured.load(Ordering::Relaxed);
    match msg {
        WM_SETFOCUS => {
            input.set_window(hwnd);
            input.capture();
            update_mouse_mode(hwnd, shared, input);
            None
        }
        WM_KILLFOCUS => {
            input.release();
            update_mouse_mode(hwnd, shared, input);
            None
        }
        WM_APP_CURSOR => {
            update_mouse_mode(hwnd, shared, input);
            Some(LRESULT(0))
        }
        WM_SIZE | WM_MOVE if input.relative.load(Ordering::Relaxed) => {
            update_mouse_mode(hwnd, shared, input);
            None
        }
        WM_SETCURSOR if (lparam.0 & 0xffff) as u32 == HTCLIENT => {
            match pointer_in_client(hwnd) {
                Some(pt) if on_overlay(shared, pt) => arrow(),
                _ => apply_cursor(input),
            }
            Some(LRESULT(1))
        }
        WM_MOUSEMOVE if captured => {
            send_position(shared, input, lparam);
            Some(LRESULT(0))
        }
        WM_LBUTTONDOWN | WM_LBUTTONUP | WM_RBUTTONDOWN | WM_RBUTTONUP | WM_MBUTTONDOWN | WM_MBUTTONUP
        | WM_XBUTTONDOWN | WM_XBUTTONUP => {
            let (button, pressed) = mouse_button(msg, wparam)?;
            if !captured {
                if !pressed {
                    return None;
                }
                // click to take control again after a release
                input.capture();
                update_mouse_mode(hwnd, shared, input);
            }
            send_position(shared, input, lparam);
            input.send(Payload::MouseButton(MouseButton::new(button, pressed)));
            unsafe {
                if pressed {
                    SetCapture(hwnd); // keep dragging outside the window
                } else if !input.any_button() {
                    let _ = ReleaseCapture();
                }
            }
            Some(LRESULT(if matches!(msg, WM_XBUTTONDOWN | WM_XBUTTONUP) { 1 } else { 0 }))
        }
        WM_MOUSEWHEEL | WM_MOUSEHWHEEL if captured => {
            let delta = ((wparam.0 >> 16) & 0xffff) as i16 as f32 / WHEEL_DELTA as f32;
            let wheel = if msg == WM_MOUSEWHEEL { MouseWheel::new(0.0, -delta) } else { MouseWheel::new(-delta, 0.0) };
            input.send(Payload::MouseWheel(wheel));
            Some(LRESULT(0))
        }
        WM_INPUT => {
            if input.relative.load(Ordering::Relaxed) {
                let mut raw = RAWINPUT::default();
                let mut size = size_of::<RAWINPUT>() as u32;
                let read = unsafe {
                    GetRawInputData(
                        HRAWINPUT(lparam.0 as *mut _),
                        RID_INPUT,
                        Some(&mut raw as *mut _ as *mut _),
                        &mut size,
                        size_of::<RAWINPUTHEADER>() as u32,
                    )
                };
                if read != u32::MAX && raw.header.dwType == RIM_TYPEMOUSE.0 {
                    let m = unsafe { raw.data.mouse };
                    if m.usFlags.0 & MOUSE_MOVE_ABSOLUTE.0 == 0 && (m.lLastX != 0 || m.lLastY != 0) {
                        let clamp = |v: i32| v.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
                        input.send(Payload::MouseMove(MouseMove::new(clamp(m.lLastX), clamp(m.lLastY))));
                    }
                }
            }
            None // DefWindowProc cleans up
        }
        // keys go through the low-level hook while captured: keep them away from the menu logic
        WM_KEYDOWN | WM_KEYUP | WM_SYSKEYDOWN | WM_SYSKEYUP | WM_SYSCHAR | WM_CHAR if captured => Some(LRESULT(0)),
        WM_SYSCOMMAND if captured && (wparam.0 & 0xfff0) as u32 == SC_KEYMENU => Some(LRESULT(0)),
        _ => None,
    }
}

/// Hotkeys while the keyboard is not captured (they arrive as window messages).
fn released_hotkey(msg: u32, lparam: LPARAM) -> Option<Hotkey> {
    if !matches!(msg, WM_KEYDOWN | WM_SYSKEYDOWN) {
        return None;
    }
    let mut scancode = ((lparam.0 >> 16) & 0xff) as u16;
    if (lparam.0 >> 24) & 1 == 1 {
        scancode |= 0xE000;
    }
    let down = |vk: windows::Win32::UI::Input::KeyboardAndMouse::VIRTUAL_KEY| unsafe { GetKeyState(vk.0 as i32) } < 0;
    Hotkey::detect(scancode, down(VK_CONTROL), down(VK_MENU), down(VK_SHIFT))
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    unsafe {
        if msg == WM_NCCREATE {
            let cs = &*(lparam.0 as *const CREATESTRUCTW);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, cs.lpCreateParams as isize);
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const ViewerShared;
        if ptr.is_null() {
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        let shared = &*ptr;
        if msg == WM_SIZE {
            let w = (lparam.0 & 0xffff) as u32;
            let h = ((lparam.0 >> 16) & 0xffff) as u32;
            if w > 0 && h > 0 {
                shared.width.store(w, Ordering::Relaxed);
                shared.height.store(h, Ordering::Relaxed);
            }
        }
        if msg == WM_MOUSEMOVE {
            kessl_ui::input::track_mouse_leave(hwnd);
        }
        if let Some(r) = handle_overlay(hwnd, msg, wparam, lparam, shared) {
            return r;
        }
        if msg == WM_APP_HOTKEY {
            if let Some(h) = Hotkey::from_usize(wparam.0) {
                shared.ui.act(shared.id, Action::Hotkey(h));
            }
            return LRESULT(0);
        }
        if let Some(h) = released_hotkey(msg, lparam) {
            shared.ui.act(shared.id, Action::Hotkey(h));
            return LRESULT(0);
        }
        if let Some(r) = handle_input(hwnd, msg, wparam, lparam, shared) {
            return r;
        }
        match msg {
            WM_SIZE => LRESULT(0),
            WM_ERASEBKGND => LRESULT(1),
            WM_APP_TITLE => {
                let title = shared.title.lock().clone();
                let _ = SetWindowTextW(hwnd, &HSTRING::from(title));
                LRESULT(0)
            }
            WM_DPICHANGED => {
                let r = &*(lparam.0 as *const RECT);
                let _ = SetWindowPos(hwnd, None, r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOZORDER);
                LRESULT(0)
            }
            WM_DROPFILES => {
                // files dropped on the window: to the host
                use windows::Win32::UI::Shell::{DragFinish, DragQueryFileW, HDROP};
                let drop = HDROP(wparam.0 as *mut _);
                let count = DragQueryFileW(drop, u32::MAX, None);
                let mut paths = Vec::new();
                for i in 0..count {
                    let mut buf = vec![0u16; DragQueryFileW(drop, i, None) as usize + 1];
                    let n = DragQueryFileW(drop, i, Some(&mut buf)) as usize;
                    paths.push(std::path::PathBuf::from(String::from_utf16_lossy(&buf[..n])));
                }
                DragFinish(drop);
                if !paths.is_empty() {
                    shared.ui.act(shared.id, Action::SendFiles(paths));
                }
                LRESULT(0)
            }
            WM_CLOSE => {
                // the controller decides (closes this window, or the session if it is the last)
                shared.ui.act(shared.id, Action::CloseViewer);
                LRESULT(0)
            }
            WM_DESTROY => {
                if let Some(input) = shared.input()
                    && GetForegroundWindow() == hwnd
                {
                    input.release();
                    let _ = ClipCursor(None);
                }
                shared.closed.store(true, Ordering::Release);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

/// A monitor of this computer.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Monitor {
    pub handle: isize,
    pub primary: bool,
    /// Without the taskbar.
    pub work: RECT,
}

/// This computer's monitors, left to right.
pub fn monitors() -> Vec<Monitor> {
    unsafe extern "system" fn add(monitor: HMONITOR, _: HDC, _: *mut RECT, list: LPARAM) -> windows::core::BOOL {
        let mut mi = MONITORINFO { cbSize: size_of::<MONITORINFO>() as u32, ..Default::default() };
        unsafe {
            if GetMonitorInfoW(monitor, &mut mi).as_bool() {
                let list = &mut *(list.0 as *mut Vec<Monitor>);
                list.push(Monitor { handle: monitor.0 as isize, primary: mi.dwFlags & MONITORINFOF_PRIMARY != 0, work: mi.rcWork });
            }
        }
        true.into()
    }
    let mut list: Vec<Monitor> = Vec::new();
    unsafe {
        let _ = EnumDisplayMonitors(None, None, Some(add), LPARAM(&mut list as *mut _ as isize));
    }
    list.sort_by_key(|m| (m.work.left, m.work.top));
    list
}

/// Where a new window goes: a monitor without one (`taken`: the monitors of the others). `main`:
/// it shows the host's main display, which goes to this computer's main monitor if it is free;
/// the host's other displays leave it that one while they can. With none free: the main monitor.
pub fn pick_monitor<'a>(monitors: &'a [Monitor], taken: &[isize], main: bool) -> Option<&'a Monitor> {
    let free = || monitors.iter().filter(|m| !taken.contains(&m.handle));
    free().find(|m| m.primary == main).or_else(|| free().next()).or_else(|| monitors.iter().find(|m| m.primary))
}

/// Creates a window for a `width`x`height` stream, fitted to the work area `work` (None: the main
/// monitor's), `offset` pixels from its center (cascade).
pub fn create(title: &str, shared: &Arc<ViewerShared>, work: Option<RECT>, offset: i32) -> Result<HWND> {
    let (width, height) = shared.stream_size();
    unsafe {
        let instance = GetModuleHandleW(None)?;
        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wndproc),
            hInstance: instance.into(),
            hCursor: HCURSOR::default(), // set per message (host pointer)
            hIcon: LoadIconW(Some(instance.into()), PCWSTR(1 as _)).unwrap_or_default(),
            hbrBackground: HBRUSH(GetStockObject(BLACK_BRUSH).0),
            lpszClassName: CLASS_NAME,
            ..Default::default()
        };
        RegisterClassExW(&wc);

        // fit to 90% of the work area, keeping the aspect ratio
        let work = work.unwrap_or_else(|| {
            let mut work = RECT::default();
            let _ = SystemParametersInfoW(
                SPI_GETWORKAREA,
                0,
                Some(&mut work as *mut _ as *mut _),
                SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
            );
            work
        });
        let max_w = ((work.right - work.left) as f64 * 0.9) as u32;
        let max_h = ((work.bottom - work.top) as f64 * 0.9) as u32;
        let scale = (max_w as f64 / width.max(1) as f64).min(max_h as f64 / height.max(1) as f64).min(1.0);
        let (cw, ch) = ((width as f64 * scale) as i32, (height as f64 * scale) as i32);

        let style = WS_OVERLAPPEDWINDOW;
        let mut rc = RECT { left: 0, top: 0, right: cw, bottom: ch };
        let _ = AdjustWindowRectEx(&mut rc, style, false, WINDOW_EX_STYLE(0));
        shared.width.store(cw as u32, Ordering::Relaxed);
        shared.height.store(ch as u32, Ordering::Relaxed);
        let (ww, wh) = (rc.right - rc.left, rc.bottom - rc.top);
        let x = work.left + ((work.right - work.left) - ww) / 2 + offset;
        let y = work.top + ((work.bottom - work.top) - wh) / 2 + offset;

        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            CLASS_NAME,
            &HSTRING::from(title),
            style,
            x.max(work.left),
            y.max(work.top),
            ww,
            wh,
            None,
            None,
            Some(instance.into()),
            Some(Arc::as_ptr(shared) as *const _),
        )?;
        shared.hwnd.store(hwnd.0 as isize, Ordering::Release);
        // files dropped on a stream go to the host (when it takes them)
        windows::Win32::UI::Shell::DragAcceptFiles(hwnd, true);
        if shared.input().is_some() {
            // raw mouse motion for relative mode, to whichever stream window has the focus
            let device =
                RAWINPUTDEVICE { usUsagePage: 1, usUsage: 2, dwFlags: RAWINPUTDEVICE_FLAGS(0), hwndTarget: HWND::default() };
            if let Err(e) = RegisterRawInputDevices(&[device], size_of::<RAWINPUTDEVICE>() as u32) {
                tracing::warn!("raw mouse input unavailable: {e}");
            }
        }
        let _ = ShowWindow(hwnd, SW_SHOW);
        Ok(hwnd)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_window_per_monitor() {
        let monitor = |handle, primary| Monitor { handle, primary, work: RECT::default() };
        let three = [monitor(1, false), monitor(2, true), monitor(3, false)];
        let pick = |taken: &[isize], main| pick_monitor(&three, taken, main).unwrap().handle;
        assert_eq!(pick(&[], true), 2, "main display, main monitor");
        assert_eq!(pick(&[2], false), 1);
        assert_eq!(pick(&[2, 1], false), 3);
        assert_eq!(pick(&[], false), 1, "the main monitor is left to the main display");
        assert_eq!(pick(&[1, 3], false), 2, "unless it is the last free one");
        assert_eq!(pick(&[1, 2, 3], false), 2, "all taken");
        assert!(pick_monitor(&[], &[], true).is_none());
    }
}
