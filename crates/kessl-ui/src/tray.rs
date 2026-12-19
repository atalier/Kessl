//! The notification-area ("tray") icon of an [`app`](crate::app) window: a click shows the
//! window, a right click opens a menu the UI code fills ([`TrayItem`]). Explorer restarting
//! (it forgets every icon) adds it again.

use std::cell::{Cell, RefCell};
use windows::Win32::Foundation::{HWND, POINT};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIIF_INFO, NIM_ADD, NIM_DELETE, NIM_MODIFY, NIM_SETVERSION,
    NOTIFYICON_VERSION_4, NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{HSTRING, PCWSTR};

/// The tray icon's callback message to its window.
pub(crate) const WM_APP_TRAY: u32 = WM_APP + 0x41;
const ICON_ID: u32 = 1;

/// A line of the tray menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayItem {
    /// `id` comes back from [`AppFrame::tray_command`](crate::app::AppFrame::tray_command).
    Entry { id: u32, label: String, checked: bool, enabled: bool },
    Separator,
}

impl TrayItem {
    pub fn entry(id: u32, label: impl Into<String>) -> Self {
        Self::Entry { id, label: label.into(), checked: false, enabled: true }
    }

    pub fn checked(self, on: bool) -> Self {
        match self {
            Self::Entry { id, label, enabled, .. } => Self::Entry { id, label, checked: on, enabled },
            s => s,
        }
    }

    pub fn enabled(self, on: bool) -> Self {
        match self {
            Self::Entry { id, label, checked, .. } => Self::Entry { id, label, checked, enabled: on },
            s => s,
        }
    }
}

pub(crate) struct Tray {
    hwnd: HWND,
    pub(crate) tooltip: RefCell<String>,
    pub(crate) items: RefCell<Vec<TrayItem>>,
    added: Cell<bool>,
}

/// Copies `s` into a fixed UTF-16 buffer, cut to fit with its terminating zero.
fn fill(buf: &mut [u16], s: &str) {
    let mut n = 0;
    let room = buf.len() - 1;
    for (dst, c) in buf.iter_mut().take(room).zip(s.encode_utf16()) {
        *dst = c;
        n += 1;
    }
    buf[n] = 0;
}

impl Tray {
    pub(crate) fn new(hwnd: HWND, tooltip: &str) -> Self {
        let tray = Self { hwnd, tooltip: RefCell::new(tooltip.to_string()), items: RefCell::default(), added: Cell::new(false) };
        tray.add();
        tray
    }

    fn data(&self) -> NOTIFYICONDATAW {
        let mut d = NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.hwnd,
            uID: ICON_ID,
            ..Default::default()
        };
        d.Anonymous.uVersion = NOTIFYICON_VERSION_4;
        d
    }

    /// Adds the icon (again, after Explorer restarted).
    pub(crate) fn add(&self) {
        unsafe {
            let mut d = self.data();
            d.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP | NIF_SHOWTIP;
            d.uCallbackMessage = WM_APP_TRAY;
            // the program's icon (resource 1), at the small icon size of this screen
            if let Ok(instance) = GetModuleHandleW(None) {
                let (cx, cy) = (GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON));
                if let Ok(icon) = LoadImageW(Some(instance.into()), PCWSTR(1 as _), IMAGE_ICON, cx, cy, LR_DEFAULTCOLOR) {
                    d.hIcon = HICON(icon.0);
                }
            }
            fill(&mut d.szTip, &self.tooltip.borrow());
            let added = Shell_NotifyIconW(NIM_ADD, &d).as_bool();
            if added {
                let _ = Shell_NotifyIconW(NIM_SETVERSION, &d);
            } else {
                tracing::warn!("cannot add the notification area icon");
            }
            self.added.set(added);
        }
    }

    pub(crate) fn set_tooltip(&self, tooltip: &str) {
        if *self.tooltip.borrow() == tooltip {
            return;
        }
        *self.tooltip.borrow_mut() = tooltip.to_string();
        unsafe {
            let mut d = self.data();
            d.uFlags = NIF_TIP | NIF_SHOWTIP;
            fill(&mut d.szTip, tooltip);
            let _ = Shell_NotifyIconW(NIM_MODIFY, &d);
        }
    }

    /// A notification from the icon (Windows shows it as a toast).
    pub(crate) fn notify(&self, title: &str, text: &str) {
        unsafe {
            let mut d = self.data();
            d.uFlags = NIF_INFO;
            d.dwInfoFlags = NIIF_INFO;
            fill(&mut d.szInfoTitle, title);
            fill(&mut d.szInfo, text);
            let _ = Shell_NotifyIconW(NIM_MODIFY, &d);
        }
    }

    /// The menu at `at` (screen coordinates); the chosen entry's id, if any.
    pub(crate) fn menu(&self, at: POINT) -> Option<u32> {
        let items = self.items.borrow().clone();
        if items.is_empty() {
            return None;
        }
        unsafe {
            let menu = CreatePopupMenu().ok()?;
            let mut first = None;
            for item in &items {
                match item {
                    TrayItem::Separator => {
                        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
                    }
                    TrayItem::Entry { id, label, checked, enabled } => {
                        let mut flags = MF_STRING;
                        if *checked {
                            flags |= MF_CHECKED;
                        }
                        if !*enabled {
                            flags |= MF_GRAYED;
                        }
                        let _ = AppendMenuW(menu, flags, *id as usize, &HSTRING::from(label.as_str()));
                        first.get_or_insert(*id);
                    }
                }
            }
            if let Some(id) = first {
                // the first entry is what a click on the icon does: shown in bold
                let _ = SetMenuDefaultItem(menu, id, 0);
            }
            // the menu closes when the user clicks elsewhere only if its window is in front
            let _ = SetForegroundWindow(self.hwnd);
            let chosen = TrackPopupMenu(
                menu,
                TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY,
                at.x,
                at.y,
                None,
                self.hwnd,
                None,
            );
            let _ = PostMessageW(Some(self.hwnd), WM_NULL, Default::default(), Default::default());
            let _ = DestroyMenu(menu);
            (chosen.0 != 0).then_some(chosen.0 as u32)
        }
    }
}

impl Tray {
    /// Removes the icon (before its window goes).
    pub(crate) fn remove(&self) {
        if self.added.replace(false) {
            unsafe {
                let _ = Shell_NotifyIconW(NIM_DELETE, &self.data());
            }
        }
    }
}

impl Drop for Tray {
    fn drop(&mut self) {
        self.remove();
    }
}
