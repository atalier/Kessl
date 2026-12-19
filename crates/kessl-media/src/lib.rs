//! Native media pipelines for kessl.
//!
//! Windows (zero copy, GPU resident):
//! Host:   [`capture`] (DXGI Desktop Duplication) → [`convert`] (D3D11 video processor,
//!         BGRA→NV12) → [`encoder`] (NVENC direct, or Media Foundation hardware MFT:
//!         QuickSync/AMF)
//! Client: [`decoder`] (Media Foundation DXVA decoder) → [`convert`] (NV12→BGRA + scaling)
//!         → swapchain (in kessl-client).
//!
//! Linux:
//! Host:   [`capture`] (X11 shared memory, or the screen-cast portal's PipeWire streams on
//!         Wayland) → [`encoder`] (FFmpeg: NVENC, VA-API or x264/x265).

#[cfg(windows)]
pub mod bridge;
#[cfg(windows)]
pub mod capture;
#[cfg(windows)]
pub mod convert;
#[cfg(windows)]
pub mod d3d;
#[cfg(windows)]
pub mod decoder;
#[cfg(windows)]
pub mod display;
#[cfg(windows)]
pub mod encoder;
#[cfg(windows)]
pub mod mf;
pub mod nal;
#[cfg(windows)]
pub mod nvenc;
#[cfg(windows)]
pub mod record;
#[cfg(windows)]
pub mod shell;

#[cfg(target_os = "linux")]
#[path = "linux/capture.rs"]
pub mod capture;
#[cfg(target_os = "linux")]
#[path = "linux/display.rs"]
pub mod display;
#[cfg(target_os = "linux")]
#[path = "linux/encoder.rs"]
pub mod encoder;
#[cfg(target_os = "linux")]
#[path = "linux/portal.rs"]
pub mod portal;
#[cfg(target_os = "linux")]
#[path = "linux/shell.rs"]
pub mod shell;

#[cfg(windows)]
/// Makes a COM interface movable across threads. Media Foundation and D3D11 objects used here
/// are free-threaded (D3D11 immediate context access is serialized with multithread
/// protection), but `windows` interfaces are conservatively `!Send`.
pub struct SendCom<T>(pub T);
#[cfg(windows)]
unsafe impl<T> Send for SendCom<T> {}
#[cfg(windows)]
unsafe impl<T> Sync for SendCom<T> {}

#[cfg(windows)]
impl<T> std::ops::Deref for SendCom<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

/// Raises the current thread to the MMCSS "Games" class (or a high priority as fallback):
/// the capture/encode and decode/present threads are latency critical.
#[cfg(windows)]
pub fn boost_thread_priority(task: &str) {
    use windows::Win32::System::Threading::*;
    use windows::core::HSTRING;
    unsafe {
        let mut index = 0u32;
        let name = HSTRING::from(task);
        if AvSetMmThreadCharacteristicsW(&name, &mut index).is_err() {
            let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
        }
    }
}

/// Raises the current thread's priority as far as this user may (a lower nice value): the
/// capture/encode and decode/present threads are latency critical.
#[cfg(target_os = "linux")]
pub fn boost_thread_priority(_task: &str) {
    unsafe {
        let tid = libc::gettid() as libc::id_t;
        for nice in [-10, -5, -1] {
            if libc::setpriority(libc::PRIO_PROCESS, tid, nice) == 0 {
                return;
            }
        }
    }
}
