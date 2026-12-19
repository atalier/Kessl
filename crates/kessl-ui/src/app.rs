//! A standalone egui window (Win32 + D3D11 swapchain), repainted only when needed:
//! input, a requested repaint (also from other threads via `Context::request_repaint`), or
//! an animation.

use crate::input::{EguiInput, WM_MOUSELEAVE, pixels_per_point, track_mouse_leave};
use crate::painter::Painter;
use crate::tray::{Tray, TrayItem, WM_APP_TRAY};
use anyhow::{Context as _, Result};
use std::cell::{Cell, OnceCell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::*;
use windows::Win32::Graphics::Direct3D::*;
use windows::Win32::Graphics::Direct3D11::*;
use windows::Win32::Graphics::Dxgi::Common::*;
use windows::Win32::Graphics::Dxgi::*;
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::System::DataExchange::COPYDATASTRUCT;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::{NIN_SELECT, NINF_KEY};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{HSTRING, Interface, w};

const WM_APP_WAKE: u32 = WM_APP + 0x40;
/// The tray icon chosen with the keyboard (Enter or Space on it).
const NIN_KEYSELECT: u32 = NIN_SELECT | NINF_KEY;
const CLASS: windows::core::PCWSTR = w!("kesslAppWindow");
/// `dwData` of the WM_COPYDATA messages [`forward_to_running`] sends.
const COPYDATA_KIND: usize = 0x6b65_736c;

/// How [`run_with`] opens its window.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// A notification-area icon with this tooltip. The window's close button then only asks
    /// ([`AppFrame::close_requested`]): the UI hides the window or closes it.
    pub tray: Option<String>,
    /// Start hidden (in the notification area, with `tray`).
    pub hidden: bool,
}

/// Between the window procedure and the UI code.
#[derive(Default)]
struct Shared {
    close_requested: Cell<bool>,
    commands: RefCell<VecDeque<u32>>,
    received: RefCell<Vec<String>>,
    tray: OnceCell<Tray>,
}

/// What the UI code may ask of its window.
pub struct AppFrame {
    hwnd: HWND,
    close: bool,
    shared: Rc<Shared>,
}

impl AppFrame {
    pub fn close(&mut self) {
        self.close = true;
    }

    pub fn set_title(&self, title: &str) {
        unsafe {
            let _ = SetWindowTextW(self.hwnd, &HSTRING::from(title));
        }
    }

    pub fn minimize(&self) {
        unsafe {
            let _ = ShowWindow(self.hwnd, SW_MINIMIZE);
        }
    }

    pub fn restore(&self) {
        unsafe {
            let _ = ShowWindow(self.hwnd, SW_RESTORE);
            let _ = SetForegroundWindow(self.hwnd);
        }
    }

    /// Hides the window (to the notification area, with [`Options::tray`]).
    pub fn hide(&self) {
        unsafe {
            let _ = ShowWindow(self.hwnd, SW_HIDE);
        }
    }

    /// Shows the window in front, hidden or minimized as it may be.
    pub fn show(&self) {
        unsafe {
            let _ = ShowWindow(self.hwnd, if IsIconic(self.hwnd).as_bool() { SW_RESTORE } else { SW_SHOW });
            let _ = SetForegroundWindow(self.hwnd);
        }
    }

    /// Shown (minimized counts as shown), not hidden in the notification area.
    pub fn is_visible(&self) -> bool {
        unsafe { IsWindowVisible(self.hwnd).as_bool() }
    }

    /// The user closed the window (with a tray icon: the window is still there).
    pub fn close_requested(&self) -> bool {
        self.shared.close_requested.replace(false)
    }

    /// The tray icon's tooltip and menu.
    pub fn set_tray(&self, tooltip: &str, items: Vec<TrayItem>) {
        if let Some(tray) = self.shared.tray.get() {
            tray.set_tooltip(tooltip);
            *tray.items.borrow_mut() = items;
        }
    }

    /// The next tray menu entry the user chose.
    pub fn tray_command(&self) -> Option<u32> {
        self.shared.commands.borrow_mut().pop_front()
    }

    /// A notification from the tray icon.
    pub fn notify(&self, title: &str, text: &str) {
        if let Some(tray) = self.shared.tray.get() {
            tray.notify(title, text);
        }
    }

    /// What other processes sent with [`forward_to_running`] since the last frame.
    pub fn received(&self) -> Vec<String> {
        std::mem::take(&mut *self.shared.received.borrow_mut())
    }
}

/// Hands `message` to the app window already open in this session, if any (a second start of
/// the app: it shows the first one instead). Its UI gets it from [`AppFrame::received`].
pub fn forward_to_running(message: &str) -> bool {
    unsafe {
        let Ok(hwnd) = FindWindowW(CLASS, None) else { return false };
        // let it come to the front: only the foreground process may hand that over
        let mut pid = 0;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
        let _ = AllowSetForegroundWindow(pid);
        let data = COPYDATASTRUCT {
            dwData: COPYDATA_KIND,
            cbData: message.len() as u32,
            lpData: message.as_ptr() as *mut _,
        };
        let mut result = 0;
        SendMessageTimeoutW(
            hwnd,
            WM_COPYDATA,
            WPARAM(0),
            LPARAM(&data as *const _ as isize),
            SMTO_ABORTIFHUNG,
            5000,
            Some(&mut result),
        )
        .0 != 0
            && result == 1
    }
}

struct WindowState {
    input: RefCell<EguiInput>,
    size: Cell<(u32, u32)>,
    dirty: Cell<bool>,
    closed: Cell<bool>,
    wake_at: Cell<Option<Instant>>,
    cursor: Cell<egui::CursorIcon>,
    tracking: Cell<bool>,
    shared: Rc<Shared>,
    /// Sent to every window when Explorer (re)starts: the tray icon must be added again.
    taskbar_created: u32,
}

fn cursor_for(icon: egui::CursorIcon) -> windows::core::PCWSTR {
    use egui::CursorIcon::*;
    match icon {
        Text | VerticalText => IDC_IBEAM,
        PointingHand => IDC_HAND,
        ResizeHorizontal | ResizeEast | ResizeWest | ResizeColumn => IDC_SIZEWE,
        ResizeVertical | ResizeNorth | ResizeSouth | ResizeRow => IDC_SIZENS,
        NotAllowed | NoDrop => IDC_NO,
        Wait | Progress => IDC_WAIT,
        Move | Grab | Grabbing | AllScroll => IDC_SIZEALL,
        _ => IDC_ARROW,
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    unsafe {
        if msg == WM_NCCREATE {
            let cs = &*(lparam.0 as *const CREATESTRUCTW);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, cs.lpCreateParams as isize);
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const WindowState;
        if ptr.is_null() {
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        let st = &*ptr;
        let ppp = pixels_per_point(hwnd);
        if msg == WM_MOUSEMOVE && !st.tracking.replace(true) {
            track_mouse_leave(hwnd);
        }
        if msg == WM_MOUSELEAVE {
            st.tracking.set(false);
        }
        if st.input.borrow_mut().handle_mouse(msg, wparam, lparam, ppp) {
            if matches!(msg, WM_LBUTTONDOWN | WM_RBUTTONDOWN | WM_MBUTTONDOWN) {
                let _ = windows::Win32::UI::Input::KeyboardAndMouse::SetCapture(hwnd);
            } else if matches!(msg, WM_LBUTTONUP | WM_RBUTTONUP | WM_MBUTTONUP) {
                let _ = windows::Win32::UI::Input::KeyboardAndMouse::ReleaseCapture();
            }
            return LRESULT(0);
        }
        if st.input.borrow_mut().handle_key(msg, wparam, lparam) && msg != WM_SYSKEYDOWN {
            return LRESULT(0);
        }
        if msg == st.taskbar_created && st.taskbar_created != 0 {
            if let Some(tray) = st.shared.tray.get() {
                tray.add();
            }
            return LRESULT(0);
        }
        match msg {
            WM_APP_TRAY => {
                // NOTIFYICON_VERSION_4: the event in the low word, the anchor point in wparam
                match (lparam.0 & 0xffff) as u32 {
                    NIN_SELECT | NIN_KEYSELECT => {
                        let _ = ShowWindow(hwnd, if IsIconic(hwnd).as_bool() { SW_RESTORE } else { SW_SHOW });
                        let _ = SetForegroundWindow(hwnd);
                        st.dirty.set(true);
                    }
                    WM_CONTEXTMENU => {
                        let at = POINT { x: (wparam.0 & 0xffff) as i16 as i32, y: ((wparam.0 >> 16) & 0xffff) as i16 as i32 };
                        if let Some(id) = st.shared.tray.get().and_then(|t| t.menu(at)) {
                            st.shared.commands.borrow_mut().push_back(id);
                            st.dirty.set(true);
                        }
                    }
                    _ => {}
                }
                LRESULT(0)
            }
            WM_COPYDATA => {
                let data = &*(lparam.0 as *const COPYDATASTRUCT);
                if data.dwData != COPYDATA_KIND {
                    return LRESULT(0);
                }
                let bytes = if data.cbData == 0 {
                    &[][..]
                } else {
                    std::slice::from_raw_parts(data.lpData as *const u8, data.cbData as usize)
                };
                st.shared.received.borrow_mut().push(String::from_utf8_lossy(bytes).into_owned());
                st.dirty.set(true);
                LRESULT(1)
            }
            WM_SIZE => {
                let (w, h) = ((lparam.0 & 0xffff) as u32, ((lparam.0 >> 16) & 0xffff) as u32);
                if w > 0 && h > 0 {
                    st.size.set((w, h));
                    st.dirty.set(true);
                }
                LRESULT(0)
            }
            WM_PAINT => {
                let mut ps = PAINTSTRUCT::default();
                BeginPaint(hwnd, &mut ps);
                let _ = EndPaint(hwnd, &ps);
                st.dirty.set(true);
                LRESULT(0)
            }
            WM_ERASEBKGND => LRESULT(1),
            WM_SETCURSOR if (lparam.0 & 0xffff) as u32 == HTCLIENT => {
                let _ = SetCursor(LoadCursorW(None, cursor_for(st.cursor.get())).ok());
                LRESULT(1)
            }
            WM_DPICHANGED => {
                let r = &*(lparam.0 as *const RECT);
                let _ = SetWindowPos(
                    hwnd,
                    None,
                    r.left,
                    r.top,
                    r.right - r.left,
                    r.bottom - r.top,
                    SWP_NOZORDER | SWP_NOACTIVATE,
                );
                st.dirty.set(true);
                LRESULT(0)
            }
            WM_APP_WAKE => {
                let at = Instant::now() + Duration::from_millis(wparam.0 as u64);
                if st.wake_at.get().is_none_or(|t| at < t) {
                    st.wake_at.set(Some(at));
                }
                LRESULT(0)
            }
            // Windows signs out or shuts down, or an installer replaces the program (the
            // Restart Manager): end, whatever the close button would do
            WM_QUERYENDSESSION => LRESULT(1),
            WM_ENDSESSION => {
                if wparam.0 != 0 {
                    st.closed.set(true);
                    st.dirty.set(true);
                }
                LRESULT(0)
            }
            WM_CLOSE => {
                if st.shared.tray.get().is_some() {
                    st.shared.close_requested.set(true);
                    st.dirty.set(true);
                } else {
                    st.closed.set(true);
                }
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

fn create_device() -> Result<ID3D11Device> {
    unsafe {
        for driver in [D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP] {
            let mut device = None;
            if D3D11CreateDevice(
                None,
                driver,
                HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                Some(&[D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_1, D3D_FEATURE_LEVEL_10_0]),
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                None,
            )
            .is_ok()
            {
                return device.context("no device");
            }
        }
        anyhow::bail!("no Direct3D 11 device")
    }
}

/// Opens a window of `size` points and runs `ui` for each frame until it closes.
pub fn run(title: &str, size: (f32, f32), ui: impl FnMut(&mut egui::Ui, &mut AppFrame)) -> Result<()> {
    run_with(title, size, Options::default(), ui)
}

/// [`run`], with a tray icon or hidden at first.
pub fn run_with(
    title: &str,
    size: (f32, f32),
    options: Options,
    mut ui: impl FnMut(&mut egui::Ui, &mut AppFrame),
) -> Result<()> {
    unsafe {
        let instance = GetModuleHandleW(None)?;
        let class = CLASS;
        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wndproc),
            hInstance: instance.into(),
            hCursor: LoadCursorW(None, IDC_ARROW)?,
            hIcon: LoadIconW(Some(instance.into()), windows::core::PCWSTR(1 as _)).unwrap_or_default(),
            lpszClassName: class,
            ..Default::default()
        };
        RegisterClassExW(&wc);
        let state = Box::new(WindowState {
            input: RefCell::new(EguiInput::default()),
            size: Cell::new((1, 1)),
            dirty: Cell::new(true),
            closed: Cell::new(false),
            wake_at: Cell::new(None),
            cursor: Cell::new(egui::CursorIcon::Default),
            tracking: Cell::new(false),
            shared: Rc::default(),
            taskbar_created: RegisterWindowMessageW(w!("TaskbarCreated")),
        });
        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            class,
            &HSTRING::from(title),
            WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            400,
            300,
            None,
            None,
            Some(instance.into()),
            Some(&*state as *const WindowState as *const _),
        )?;
        // size for the window's monitor DPI, centered in the work area
        let ppp = pixels_per_point(hwnd);
        let mut rc = RECT { left: 0, top: 0, right: (size.0 * ppp) as i32, bottom: (size.1 * ppp) as i32 };
        let _ = AdjustWindowRectEx(&mut rc, WS_OVERLAPPEDWINDOW, false, WINDOW_EX_STYLE(0));
        let mut work = RECT::default();
        let _ = SystemParametersInfoW(SPI_GETWORKAREA, 0, Some(&mut work as *mut _ as *mut _), Default::default());
        let (ww, wh) = (rc.right - rc.left, rc.bottom - rc.top);
        let _ = SetWindowPos(
            hwnd,
            None,
            work.left + ((work.right - work.left) - ww) / 2,
            work.top + ((work.bottom - work.top) - wh) / 2,
            ww,
            wh,
            SWP_NOZORDER,
        );

        let device = create_device()?;
        let factory: IDXGIFactory2 = device.cast::<IDXGIDevice>()?.GetAdapter()?.GetParent()?;
        let swapchain = factory.CreateSwapChainForHwnd(
            &device,
            hwnd,
            &DXGI_SWAP_CHAIN_DESC1 {
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
                BufferUsage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
                BufferCount: 2,
                Scaling: DXGI_SCALING_STRETCH,
                SwapEffect: DXGI_SWAP_EFFECT_FLIP_DISCARD,
                AlphaMode: DXGI_ALPHA_MODE_IGNORE,
                ..Default::default()
            },
            None,
            None,
        )?;
        let _ = factory.MakeWindowAssociation(hwnd, DXGI_MWA_NO_ALT_ENTER);
        let mut painter = Painter::new(&device)?;
        let context = device.GetImmediateContext()?;
        let mut buffers = swapchain.GetDesc1()?;

        let ctx = egui::Context::default();
        crate::style::apply(&ctx);
        let wake_hwnd = hwnd.0 as isize;
        ctx.set_request_repaint_callback(move |info| {
            let ms = info.delay.as_millis().min(60_000) as usize;
            let _ = PostMessageW(Some(HWND(wake_hwnd as *mut _)), WM_APP_WAKE, WPARAM(ms), LPARAM(0));
        });

        if let Some(tooltip) = &options.tray {
            let _ = state.shared.tray.set(Tray::new(hwnd, tooltip));
        }
        if !(options.hidden && options.tray.is_some()) {
            let _ = ShowWindow(hwnd, SW_SHOW);
            let _ = UpdateWindow(hwnd);
        }
        let mut frame = AppFrame { hwnd, close: false, shared: state.shared.clone() };
        let mut msg = MSG::default();
        'outer: loop {
            while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
                if msg.message == WM_QUIT {
                    break 'outer;
                }
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            if state.closed.get() || frame.close {
                break;
            }
            let now = Instant::now();
            let due = state.wake_at.get().is_some_and(|t| t <= now);
            if !(state.dirty.get() || due || state.input.borrow().has_events()) {
                let timeout = state
                    .wake_at
                    .get()
                    .map(|t| t.saturating_duration_since(now).as_millis().min(u32::MAX as u128) as u32)
                    .unwrap_or(u32::MAX);
                MsgWaitForMultipleObjectsEx(None, timeout, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
                continue;
            }
            state.dirty.set(false);
            state.wake_at.set(None);

            let size = state.size.get();
            if (buffers.Width, buffers.Height) != size {
                swapchain.ResizeBuffers(0, size.0, size.1, DXGI_FORMAT_UNKNOWN, DXGI_SWAP_CHAIN_FLAG(0))?;
                buffers = swapchain.GetDesc1()?;
            }
            let ppp = pixels_per_point(hwnd);
            let raw = state.input.borrow_mut().take(size, ppp);
            let mut out = ctx.run_ui(raw, |root| ui(root, &mut frame));
            for cmd in &out.platform_output.commands {
                if let egui::OutputCommand::CopyText(text) = cmd {
                    crate::clipboard::set_text(text);
                }
            }
            if state.cursor.replace(out.platform_output.cursor_icon) != out.platform_output.cursor_icon {
                let _ = SetCursor(LoadCursorW(None, cursor_for(out.platform_output.cursor_icon)).ok());
            }
            let primitives = ctx.tessellate(out.shapes, out.pixels_per_point);
            let backbuffer: ID3D11Texture2D = swapchain.GetBuffer(0)?;
            let mut rtv = None;
            device.CreateRenderTargetView(&backbuffer, None, Some(&mut rtv))?;
            let bg = crate::style::BG;
            context.ClearRenderTargetView(
                rtv.as_ref().unwrap(),
                &[bg.r() as f32 / 255.0, bg.g() as f32 / 255.0, bg.b() as f32 / 255.0, 1.0],
            );
            drop(rtv);
            let painted = painter.paint(&backbuffer, size, out.pixels_per_point, &primitives, &out.textures_delta);
            // applied: egui checks (debug builds) that no texture change is dropped unhandled
            out.textures_delta.clear();
            painted?;
            if let Ok(path) = std::env::var("KESSL_DUMP_FRAME") {
                // debug aid: the last frame drawn
                let _ = crate::debug::dump_bmp(&device, &context, &backbuffer, &path);
            }
            drop(backbuffer);
            // hidden in the notification area: the UI still runs, nothing to show
            if IsWindowVisible(hwnd).as_bool() {
                let _ = swapchain.Present(1, DXGI_PRESENT(0));
            }

            if let Some(v) = out.viewport_output.get(&egui::ViewportId::ROOT)
                && v.repaint_delay < Duration::from_secs(3600)
            {
                let at = Instant::now() + v.repaint_delay;
                if state.wake_at.get().is_none_or(|t| at < t) {
                    state.wake_at.set(Some(at));
                }
            }
        }
        // the icon goes with the window
        drop(frame);
        if let Some(tray) = state.shared.tray.get() {
            tray.remove();
        }
        let _ = DestroyWindow(hwnd);
        // drop the window state only after the window is gone
        drop(state);
    }
    Ok(())
}
