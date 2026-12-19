//! Desktop capture with DXGI Desktop Duplication: the desktop image stays on the GPU.

use anyhow::{Context, Result};
use windows::Win32::Graphics::Direct3D11::{ID3D11Device, ID3D11Texture2D};
use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM;
use windows::Win32::Graphics::Dxgi::*;
use windows::core::Interface;

pub struct CapturedFrame {
    /// Valid until the next [`Capture::acquire`] / [`Capture::release`].
    pub texture: ID3D11Texture2D,
    /// QueryPerformanceCounter ticks of the last present (0 if unknown).
    pub present_qpc: i64,
}

/// Mouse pointer image, converted to straight-alpha ARGB (`0xAARRGGBB`).
#[derive(Clone)]
pub struct PointerShape {
    pub width: u32,
    pub height: u32,
    pub hot_x: u32,
    pub hot_y: u32,
    pub argb: Vec<u32>,
}

/// The desktop image does not contain the pointer: it is reported separately.
pub struct PointerUpdate {
    /// Pointer drawn on this output.
    pub visible: bool,
    /// Position relative to the output's top-left corner.
    pub x: i32,
    pub y: i32,
    /// New pointer image, if it changed.
    pub shape: Option<PointerShape>,
}

#[derive(Default)]
pub struct Acquired {
    pub frame: Option<CapturedFrame>,
    pub pointer: Option<PointerUpdate>,
}

pub struct Capture {
    device: ID3D11Device,
    output: IDXGIOutput1,
    dup: Option<IDXGIOutputDuplication>,
    holding: bool,
    width: u32,
    height: u32,
}

impl Capture {
    /// `device` must be on the adapter that owns `output`.
    pub fn new(device: &ID3D11Device, output: &IDXGIOutput1) -> Result<Self> {
        let mut c = Self {
            device: device.clone(),
            output: output.clone(),
            dup: None,
            holding: false,
            width: 0,
            height: 0,
        };
        c.duplicate()?;
        Ok(c)
    }

    /// Current desktop size (may change after a mode switch).
    pub fn size(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    fn duplicate(&mut self) -> Result<()> {
        follow_input_desktop();
        unsafe {
            let dup = match self.output.cast::<IDXGIOutput5>() {
                Ok(o5) => o5
                    .DuplicateOutput1(&self.device, 0, &[DXGI_FORMAT_B8G8R8A8_UNORM])
                    .or_else(|_| self.output.DuplicateOutput(&self.device)),
                Err(_) => self.output.DuplicateOutput(&self.device),
            }
            .context("DuplicateOutput failed (secure desktop, or output owned by another GPU?)")?;
            let desc = dup.GetDesc();
            self.width = desc.ModeDesc.Width;
            self.height = desc.ModeDesc.Height;
            self.dup = Some(dup);
        }
        Ok(())
    }

    /// Waits up to `timeout_ms` for a new desktop image and/or pointer update.
    pub fn acquire(&mut self, timeout_ms: u32) -> Result<Acquired> {
        self.release();
        if self.dup.is_none()
            && let Err(e) = self.duplicate() {
                std::thread::sleep(std::time::Duration::from_millis(100));
                return Err(e);
            }
        let dup = self.dup.as_ref().unwrap();
        let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
        let mut resource: Option<IDXGIResource> = None;
        match unsafe { dup.AcquireNextFrame(timeout_ms, &mut info, &mut resource) } {
            Ok(()) => {
                self.holding = true;
                let mut out = Acquired::default();
                if info.LastMouseUpdateTime != 0 {
                    let shape = if info.PointerShapeBufferSize > 0 {
                        pointer_shape(dup, info.PointerShapeBufferSize)
                    } else {
                        None
                    };
                    out.pointer = Some(PointerUpdate {
                        visible: info.PointerPosition.Visible.as_bool(),
                        x: info.PointerPosition.Position.x,
                        y: info.PointerPosition.Position.y,
                        shape,
                    });
                }
                if info.LastPresentTime != 0 {
                    let texture: ID3D11Texture2D = resource.unwrap().cast()?;
                    out.frame = Some(CapturedFrame { texture, present_qpc: info.LastPresentTime });
                }
                Ok(out)
            }
            Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT => Ok(Acquired::default()),
            Err(e) if e.code() == DXGI_ERROR_ACCESS_LOST => {
                tracing::info!("desktop duplication lost (mode change or desktop switch), recreating");
                self.dup = None;
                Ok(Acquired::default())
            }
            Err(e) => Err(e.into()),
        }
    }

    pub fn release(&mut self) {
        if self.holding {
            if let Some(dup) = &self.dup {
                let _ = unsafe { dup.ReleaseFrame() };
            }
            self.holding = false;
        }
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        self.release();
    }
}

/// Moves the calling thread to the desktop that receives input, when it changed: the sign-in
/// screen and UAC prompts are on the secure desktop (Winlogon), the user's session on Default.
/// Desktop duplication captures the thread's desktop. Only a host running as LocalSystem (the
/// kessl service) may open the secure desktop; elsewhere this does nothing, and duplication
/// fails until the user's desktop is back.
pub fn follow_input_desktop() {
    use windows::Win32::System::StationsAndDesktops::{
        CloseDesktop, DESKTOP_ACCESS_FLAGS, DESKTOP_CONTROL_FLAGS, HDESK, OpenInputDesktop, SetThreadDesktop,
    };
    // the desktop this thread was moved to (closed when it moves again)
    thread_local! {
        static CURRENT: std::cell::Cell<isize> = const { std::cell::Cell::new(0) };
        static WARNED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    const GENERIC_ALL: u32 = 0x1000_0000;
    let Ok(desktop) = (unsafe { OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_ACCESS_FLAGS(GENERIC_ALL)) }) else {
        return;
    };
    match unsafe { SetThreadDesktop(desktop) } {
        Ok(()) => {
            let previous = CURRENT.with(|c| c.replace(desktop.0 as isize));
            if previous != 0 {
                let _ = unsafe { CloseDesktop(HDESK(previous as *mut _)) };
            }
        }
        Err(e) => {
            // a thread with windows cannot move: said once
            if !WARNED.with(|w| w.replace(true)) {
                tracing::warn!("capture cannot follow the input desktop: {e}");
            }
            let _ = unsafe { CloseDesktop(desktop) };
        }
    }
}

fn pointer_shape(dup: &IDXGIOutputDuplication, size: u32) -> Option<PointerShape> {
    let mut buf = vec![0u8; size as usize];
    let mut required = 0u32;
    let mut info = DXGI_OUTDUPL_POINTER_SHAPE_INFO::default();
    unsafe { dup.GetFramePointerShape(size, buf.as_mut_ptr() as *mut _, &mut required, &mut info) }.ok()?;
    convert_shape(&info, &buf)
}

/// Converts a DXGI pointer shape to straight-alpha ARGB. XOR (inverting) pixels cannot be
/// expressed with alpha: they become white with a black outline, visible on any background.
fn convert_shape(info: &DXGI_OUTDUPL_POINTER_SHAPE_INFO, buf: &[u8]) -> Option<PointerShape> {
    let (w, pitch) = (info.Width as usize, info.Pitch as usize);
    const INVERT: u32 = 0x00FF_00FF; // marker, resolved below
    let (h, mut px) = match info.Type {
        t if t == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MONOCHROME.0 as u32 => {
            let h = info.Height as usize / 2;
            let mut px = vec![0u32; w * h];
            for y in 0..h {
                for x in 0..w {
                    let bit = 0x80u8 >> (x % 8);
                    let and = buf.get(y * pitch + x / 8)? & bit != 0;
                    let xor = buf.get((y + h) * pitch + x / 8)? & bit != 0;
                    px[y * w + x] = match (and, xor) {
                        (false, false) => 0xFF00_0000,
                        (false, true) => 0xFFFF_FFFF,
                        (true, false) => 0,
                        (true, true) => INVERT,
                    };
                }
            }
            (h, px)
        }
        t if t == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_COLOR.0 as u32
            || t == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MASKED_COLOR.0 as u32 =>
        {
            let masked = t == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MASKED_COLOR.0 as u32;
            let h = info.Height as usize;
            let mut px = vec![0u32; w * h];
            for y in 0..h {
                for x in 0..w {
                    let o = y * pitch + x * 4;
                    let v = u32::from_le_bytes(buf.get(o..o + 4)?.try_into().ok()?);
                    px[y * w + x] = if !masked {
                        v
                    } else if v >> 24 == 0 {
                        v | 0xFF00_0000 // mask 0: opaque color
                    } else if v & 0x00FF_FFFF == 0 {
                        0 // XOR with black: transparent
                    } else {
                        INVERT
                    };
                }
            }
            (h, px)
        }
        _ => return None,
    };
    if px.contains(&INVERT) {
        let src = px.clone();
        for y in 0..h {
            for x in 0..w {
                if src[y * w + x] != 0 {
                    continue;
                }
                let near_invert = (y.saturating_sub(1)..=(y + 1).min(h - 1))
                    .any(|ny| (x.saturating_sub(1)..=(x + 1).min(w - 1)).any(|nx| src[ny * w + nx] == INVERT));
                if near_invert {
                    px[y * w + x] = 0xFF00_0000;
                }
            }
        }
        for p in px.iter_mut().filter(|p| **p == INVERT) {
            *p = 0xFFFF_FFFF;
        }
    }
    Some(PointerShape {
        width: w as u32,
        height: h as u32,
        hot_x: info.HotSpot.x.max(0) as u32,
        hot_y: info.HotSpot.y.max(0) as u32,
        argb: px,
    })
}

/// Whether the system pointer is hidden (typically by a game that captured the mouse).
pub fn system_cursor_hidden() -> bool {
    use windows::Win32::UI::WindowsAndMessaging::{CURSOR_SHOWING, CURSORINFO, GetCursorInfo};
    let mut ci = CURSORINFO { cbSize: size_of::<CURSORINFO>() as u32, ..Default::default() };
    if unsafe { GetCursorInfo(&mut ci) }.is_err() {
        return false;
    }
    ci.flags.0 & CURSOR_SHOWING.0 == 0 || ci.hCursor.is_invalid()
}

/// Per-monitor DPI awareness: desktop coordinates, capture sizes and injected mouse positions
/// are then all in physical pixels. Call before any window or DXGI work.
pub fn set_dpi_awareness() {
    use windows::Win32::UI::HiDpi::{DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext};
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::Foundation::POINT;

    fn info(ty: DXGI_OUTDUPL_POINTER_SHAPE_TYPE, w: u32, h: u32, pitch: u32) -> DXGI_OUTDUPL_POINTER_SHAPE_INFO {
        DXGI_OUTDUPL_POINTER_SHAPE_INFO { Type: ty.0 as u32, Width: w, Height: h, Pitch: pitch, HotSpot: POINT { x: 1, y: 2 } }
    }

    #[test]
    fn monochrome_shape() {
        // 8x2 cursor: AND rows then XOR rows (1 byte per row)
        // row0: pixels 0-1 black (and=0,xor=0), 2-3 white (and=0,xor=1), 4-5 transparent, 6-7 invert
        // row1: all transparent
        let and = [0b0000_1111u8, 0xFF];
        let xor = [0b0011_0011u8, 0x00];
        let buf = [and[0], and[1], xor[0], xor[1]];
        let s = convert_shape(&info(DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MONOCHROME, 8, 4, 1), &buf).unwrap();
        assert_eq!((s.width, s.height, s.hot_x, s.hot_y), (8, 2, 1, 2));
        assert_eq!(&s.argb[0..2], &[0xFF00_0000, 0xFF00_0000]);
        assert_eq!(&s.argb[2..4], &[0xFFFF_FFFF, 0xFFFF_FFFF]);
        // pixel 5 is transparent but touches an inverted pixel: outline
        assert_eq!(s.argb[4], 0);
        assert_eq!(s.argb[5], 0xFF00_0000);
        // inverted pixels become white
        assert_eq!(&s.argb[6..8], &[0xFFFF_FFFF, 0xFFFF_FFFF]);
        // second row: outline under the inverted pixels only
        assert_eq!(s.argb[8], 0);
        assert_eq!(s.argb[8 + 6], 0xFF00_0000);
    }

    #[test]
    fn color_shapes() {
        let px = [0x80FF_0000u32, 0x0000_FF00];
        let buf: Vec<u8> = px.iter().flat_map(|v| v.to_le_bytes()).collect();
        let s = convert_shape(&info(DXGI_OUTDUPL_POINTER_SHAPE_TYPE_COLOR, 2, 1, 8), &buf).unwrap();
        assert_eq!(s.argb, px);
        // masked: alpha 0 = opaque color, 0xFF + black = transparent
        let px = [0x0012_3456u32, 0xFF00_0000];
        let buf: Vec<u8> = px.iter().flat_map(|v| v.to_le_bytes()).collect();
        let s = convert_shape(&info(DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MASKED_COLOR, 2, 1, 8), &buf).unwrap();
        assert_eq!(s.argb, [0xFF12_3456, 0]);
    }
}
