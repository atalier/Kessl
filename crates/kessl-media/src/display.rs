//! Display (DXGI output) enumeration.

use anyhow::Result;
use windows::Win32::Graphics::Dxgi::*;
use windows::Win32::Graphics::Gdi::*;
use windows::core::{Interface, PCWSTR};

#[derive(Clone)]
pub struct Display {
    /// Enumeration index; [`DisplayIds`] makes it stable for a monitor while the host runs.
    pub id: u32,
    /// GDI device name, e.g. `\\.\DISPLAY1`.
    pub device_name: String,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub refresh_hz: u32,
    pub primary: bool,
    pub adapter: IDXGIAdapter1,
    pub adapter_name: String,
    pub output: IDXGIOutput1,
}

unsafe impl Send for Display {}
unsafe impl Sync for Display {}

impl std::fmt::Debug for Display {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "#{} {} {}x{}@{}Hz at ({},{}){} on {}",
            self.id,
            self.device_name,
            self.width,
            self.height,
            self.refresh_hz,
            self.x,
            self.y,
            if self.primary { " primary" } else { "" },
            self.adapter_name
        )
    }
}

impl Display {
    pub fn to_info(&self) -> kessl_proto::msg::DisplayInfo {
        kessl_proto::msg::DisplayInfo {
            id: self.id,
            name: self.device_name.clone(),
            x: self.x,
            y: self.y,
            width: self.width,
            height: self.height,
            refresh_hz: self.refresh_hz,
            primary: self.primary,
        }
    }

    /// Same id, monitor, place on the desktop, mode and adapter.
    pub fn same_layout(&self, other: &Display) -> bool {
        self.id == other.id
            && self.device_name == other.device_name
            && (self.x, self.y, self.width, self.height) == (other.x, other.y, other.width, other.height)
            && self.refresh_hz == other.refresh_hz
            && self.primary == other.primary
            && self.adapter_name == other.adapter_name
    }
}

/// Whether two display lists describe the same desktop.
pub fn same_layouts(a: &[Display], b: &[Display]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(a, b)| a.same_layout(b))
}

/// Display ids that stay the same for a monitor while the host runs, whatever the
/// enumeration order: monitors connected, disconnected or rearranged keep their id, and one
/// that comes back gets its old id again.
#[derive(Default)]
pub struct DisplayIds {
    /// GDI device names; the index is the id.
    known: Vec<String>,
}

impl DisplayIds {
    pub fn id(&mut self, device_name: &str) -> u32 {
        let index = match self.known.iter().position(|n| n == device_name) {
            Some(i) => i,
            None => {
                self.known.push(device_name.to_string());
                self.known.len() - 1
            }
        };
        index as u32
    }

    pub fn assign(&mut self, displays: &mut [Display]) {
        for d in displays {
            d.id = self.id(&d.device_name);
        }
    }
}

/// The virtual screen (every monitor): left, top, width, height in physical pixels.
pub fn virtual_screen() -> (i32, i32, i32, i32) {
    use windows::Win32::UI::WindowsAndMessaging::*;
    unsafe {
        (
            GetSystemMetrics(SM_XVIRTUALSCREEN),
            GetSystemMetrics(SM_YVIRTUALSCREEN),
            GetSystemMetrics(SM_CXVIRTUALSCREEN),
            GetSystemMetrics(SM_CYVIRTUALSCREEN),
        )
    }
}

pub fn enumerate() -> Result<Vec<Display>> {
    let mut displays = Vec::new();
    unsafe {
        let factory: IDXGIFactory1 = CreateDXGIFactory1()?;
        let mut ai = 0;
        while let Ok(adapter) = factory.EnumAdapters1(ai) {
            ai += 1;
            let adesc = adapter.GetDesc1()?;
            let adapter_name =
                String::from_utf16_lossy(&adesc.Description).trim_end_matches('\0').to_string();
            let mut oi = 0;
            while let Ok(output) = adapter.EnumOutputs(oi) {
                oi += 1;
                let desc = output.GetDesc()?;
                if !desc.AttachedToDesktop.as_bool() {
                    continue;
                }
                let Ok(output1) = output.cast::<IDXGIOutput1>() else { continue };
                let rc = desc.DesktopCoordinates;
                let device_name =
                    String::from_utf16_lossy(&desc.DeviceName).trim_end_matches('\0').to_string();

                let mut mode = DEVMODEW { dmSize: size_of::<DEVMODEW>() as u16, ..Default::default() };
                let refresh_hz = if EnumDisplaySettingsW(
                    PCWSTR(desc.DeviceName.as_ptr()),
                    ENUM_CURRENT_SETTINGS,
                    &mut mode,
                )
                .as_bool()
                {
                    mode.dmDisplayFrequency.max(1)
                } else {
                    60
                };

                displays.push(Display {
                    id: displays.len() as u32,
                    device_name,
                    x: rc.left,
                    y: rc.top,
                    width: (rc.right - rc.left) as u32,
                    height: (rc.bottom - rc.top) as u32,
                    refresh_hz,
                    primary: rc.left == 0 && rc.top == 0,
                    adapter: adapter.clone(),
                    adapter_name: adapter_name.clone(),
                    output: output1,
                });
            }
        }
    }
    Ok(displays)
}

/// Explains adapters that cannot capture/encode (remote sessions, missing GPU driver).
pub fn adapter_hint(adapter_name: &str) -> Option<&'static str> {
    let n = adapter_name.to_ascii_lowercase();
    if n.contains("remote display") {
        Some("this display belongs to a Remote Desktop session; start the host from the machine's own console \
              (or another remote tool), then disconnect Remote Desktop")
    } else if is_basic_adapter(adapter_name) {
        Some("Windows' basic display adapter (a virtual machine's emulated screen, or a GPU whose driver \
              is not installed)")
    } else {
        None
    }
}

/// Windows' basic display/render adapter: no video engine, but its screen can still be
/// captured and encoded on another GPU.
pub fn is_basic_adapter(adapter_name: &str) -> bool {
    let n = adapter_name.to_ascii_lowercase();
    n.contains("basic display") || n.contains("basic render")
}

/// Whether this process runs inside a Remote Desktop session.
pub fn in_remote_session() -> bool {
    use windows::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_REMOTESESSION};
    unsafe { GetSystemMetrics(SM_REMOTESESSION) != 0 }
}

#[cfg(test)]
mod tests {
    use super::DisplayIds;

    #[test]
    fn display_ids_follow_monitors() {
        let mut ids = DisplayIds::default();
        // first enumeration: ids are the enumeration order
        assert_eq!(ids.id(r"\\.\DISPLAY1"), 0);
        assert_eq!(ids.id(r"\\.\DISPLAY2"), 1);
        // a monitor connected later, enumerated first: the others keep their id
        assert_eq!(ids.id(r"\\.\DISPLAY3"), 2);
        assert_eq!(ids.id(r"\\.\DISPLAY1"), 0);
        assert_eq!(ids.id(r"\\.\DISPLAY2"), 1);
        // DISPLAY2 disconnected then back: same id
        assert_eq!(ids.id(r"\\.\DISPLAY2"), 1);
    }
}
