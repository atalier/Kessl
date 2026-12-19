//! Linux desktop capture into system memory (BGRX): shared-memory reads of the X11 root
//! window, or the frames of a screen-cast portal stream (Wayland, [`crate::portal`]). The
//! pointer is not in the image: kynput reports it to the guests.

use crate::display::{Display, Source};
use anyhow::{Context, Result, bail};
use std::time::Duration;
use xcb::{shm, x};

/// Mouse pointer image, straight-alpha ARGB (`0xAARRGGBB`). On Linux, kynput sends the X11
/// pointer itself; the type is shared with the Windows pipeline.
#[derive(Clone)]
pub struct PointerShape {
    pub width: u32,
    pub height: u32,
    pub hot_x: u32,
    pub hot_y: u32,
    pub argb: Vec<u32>,
}

/// The byte order of captured pixels (4 bytes each, the 4th unused).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PixelFormat {
    Bgrx,
    Rgbx,
}

/// One captured image, valid until the next [`Capture::grab`].
pub struct Frame<'a> {
    /// `stride` bytes per row.
    pub data: &'a [u8],
    pub stride: usize,
    pub width: u32,
    pub height: u32,
    pub format: PixelFormat,
    /// The image differs from the previous one (portal streams tell; X11 is read anew each time).
    pub changed: bool,
}

pub enum Capture {
    X11(X11Capture),
    Portal(crate::portal::PortalCapture),
}

impl Capture {
    pub fn new(display: &Display) -> Result<Self> {
        Ok(match &display.source {
            Source::X11 => Self::X11(X11Capture::new(display)?),
            Source::Portal { node_id } => Self::Portal(crate::portal::PortalCapture::new(*node_id, display)?),
        })
    }

    pub fn size(&self) -> (u32, u32) {
        match self {
            Self::X11(c) => (c.width, c.height),
            Self::Portal(c) => c.size(),
        }
    }

    /// The current image; waits up to `timeout` for a new one (portal streams).
    pub fn grab(&mut self, timeout: Duration) -> Result<Option<Frame<'_>>> {
        match self {
            Self::X11(c) => c.grab().map(Some),
            Self::Portal(c) => c.grab(timeout),
        }
    }
}

/// A System V shared memory segment, attached to this process.
struct Segment {
    id: i32,
    ptr: *mut u8,
    len: usize,
}

impl Segment {
    fn new(len: usize) -> Result<Self> {
        unsafe {
            let id = libc::shmget(libc::IPC_PRIVATE, len, libc::IPC_CREAT | 0o600);
            if id < 0 {
                bail!("shmget: {}", std::io::Error::last_os_error());
            }
            let ptr = libc::shmat(id, std::ptr::null(), 0);
            if ptr as isize == -1 {
                let e = std::io::Error::last_os_error();
                libc::shmctl(id, libc::IPC_RMID, std::ptr::null_mut());
                bail!("shmat: {e}");
            }
            Ok(Self { id, ptr: ptr as *mut u8, len })
        }
    }
}

impl Drop for Segment {
    fn drop(&mut self) {
        unsafe {
            libc::shmdt(self.ptr as *const _);
            libc::shmctl(self.id, libc::IPC_RMID, std::ptr::null_mut());
        }
    }
}

pub struct X11Capture {
    conn: xcb::Connection,
    root: x::Window,
    seg: shm::Seg,
    memory: Segment,
    x: i16,
    y: i16,
    width: u32,
    height: u32,
}

// the connection and the segment are used by the capture thread only
unsafe impl Send for X11Capture {}

impl X11Capture {
    fn new(display: &Display) -> Result<Self> {
        let (conn, screen) = xcb::Connection::connect_with_extensions(None, &[xcb::Extension::Shm], &[])
            .context("cannot reach the X server (DISPLAY)")?;
        let root = conn.get_setup().roots().nth(screen as usize).context("no X screen")?.root();
        let (width, height) = (display.width, display.height);
        let memory = Segment::new(width as usize * height as usize * 4)?;
        let seg = conn.generate_id();
        conn.send_and_check_request(&shm::Attach { shmseg: seg, shmid: memory.id as u32, read_only: false })
            .context("the X server refuses shared memory (a remote X display?)")?;
        // gone once both sides detach
        unsafe {
            libc::shmctl(memory.id, libc::IPC_RMID, std::ptr::null_mut());
        }
        Ok(Self { conn, root, seg, memory, x: display.x as i16, y: display.y as i16, width, height })
    }

    fn grab(&mut self) -> Result<Frame<'_>> {
        let reply = self
            .conn
            .wait_for_reply(self.conn.send_request(&shm::GetImage {
                drawable: x::Drawable::Window(self.root),
                x: self.x,
                y: self.y,
                width: self.width as u16,
                height: self.height as u16,
                plane_mask: u32::MAX,
                format: x::ImageFormat::ZPixmap as u8,
                shmseg: self.seg,
                offset: 0,
            }))
            .context("cannot read the screen (the display changed?)")?;
        if reply.depth() < 24 {
            bail!("the X screen has {} bits per pixel: 24 or 32 needed", reply.depth());
        }
        let data = unsafe { std::slice::from_raw_parts(self.memory.ptr, self.memory.len) };
        Ok(Frame {
            data,
            stride: self.width as usize * 4,
            width: self.width,
            height: self.height,
            format: PixelFormat::Bgrx,
            changed: true,
        })
    }
}

impl Drop for X11Capture {
    fn drop(&mut self) {
        let _ = self.conn.send_and_check_request(&shm::Detach { shmseg: self.seg });
    }
}
