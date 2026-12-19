//! The displays of a Linux desktop. On X11 (and XWayland): the RandR monitors of the screen.
//! A Wayland session shares its screens through the desktop portal instead
//! ([`crate::capture`]); its displays are the portal's streams.

use anyhow::{Context, Result};
use xcb::{Xid, randr, x};

/// How frames of a display are captured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// A rectangle of the X11 screen (shared memory reads of the root window).
    X11,
    /// A PipeWire stream of the screen-cast portal (Wayland).
    Portal { node_id: u32 },
}

#[derive(Clone)]
pub struct Display {
    /// Enumeration index; [`DisplayIds`] makes it stable for a monitor while the host runs.
    pub id: u32,
    /// RandR monitor name (`HDMI-1`…), or `portal-<node>`.
    pub device_name: String,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub refresh_hz: u32,
    pub primary: bool,
    /// What renders it (the X server, or the compositor through the portal).
    pub adapter_name: String,
    pub source: Source,
}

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

    /// Same id, monitor, place on the desktop, mode and source.
    pub fn same_layout(&self, other: &Display) -> bool {
        self.id == other.id
            && self.device_name == other.device_name
            && (self.x, self.y, self.width, self.height) == (other.x, other.y, other.width, other.height)
            && self.refresh_hz == other.refresh_hz
            && self.primary == other.primary
            && self.source == other.source
    }
}

/// Whether two display lists describe the same desktop.
pub fn same_layouts(a: &[Display], b: &[Display]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(a, b)| a.same_layout(b))
}

/// Display ids that stay the same for a monitor while the host runs, whatever the
/// enumeration order.
#[derive(Default)]
pub struct DisplayIds {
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

/// A Wayland session: X11 capture would only see the applications running under XWayland.
pub fn wayland_session() -> bool {
    std::env::var("XDG_SESSION_TYPE").is_ok_and(|t| t.eq_ignore_ascii_case("wayland"))
        || (std::env::var_os("WAYLAND_DISPLAY").is_some() && std::env::var_os("DISPLAY").is_none())
}

/// The displays to share: the portal's streams on Wayland (once the user picked them), else
/// the X11 monitors. `KESSL_CAPTURE=x11|portal` forces one.
pub fn enumerate() -> Result<Vec<Display>> {
    let forced = std::env::var("KESSL_CAPTURE").unwrap_or_default().to_ascii_lowercase();
    if forced == "portal" || (forced != "x11" && wayland_session()) {
        return crate::portal::displays();
    }
    x11_monitors()
}

fn x11_monitors() -> Result<Vec<Display>> {
    let (conn, screen) = xcb::Connection::connect_with_extensions(None, &[xcb::Extension::RandR], &[])
        .context("cannot reach the X server (DISPLAY)")?;
    let setup = conn.get_setup();
    let screen = setup.roots().nth(screen as usize).context("no X screen")?;
    let root = screen.root();
    let vendor = setup.vendor().to_utf8().into_owned();
    let whole = || Display {
        id: 0,
        device_name: "screen".into(),
        x: 0,
        y: 0,
        width: screen.width_in_pixels() as u32,
        height: screen.height_in_pixels() as u32,
        refresh_hz: 60,
        primary: true,
        adapter_name: vendor.clone(),
        source: Source::X11,
    };
    let monitors = match conn.wait_for_reply(conn.send_request(&randr::GetMonitors { window: root, get_active: true })) {
        Ok(m) => m,
        Err(e) => {
            tracing::debug!("RandR monitors: {e}: the whole screen is one display");
            return Ok(vec![whole()]);
        }
    };
    let rates = refresh_rates(&conn, root);
    let mut displays = Vec::new();
    for m in monitors.monitors() {
        let name = conn
            .wait_for_reply(conn.send_request(&x::GetAtomName { atom: m.name() }))
            .map(|r| r.name().to_string())
            .unwrap_or_else(|_| format!("monitor-{}", displays.len()));
        let refresh_hz = m.outputs().iter().find_map(|o| rates.iter().find(|(out, _)| out == o).map(|(_, hz)| *hz)).unwrap_or(60);
        displays.push(Display {
            id: displays.len() as u32,
            device_name: name,
            x: m.x() as i32,
            y: m.y() as i32,
            width: m.width() as u32,
            height: m.height() as u32,
            refresh_hz,
            primary: m.primary(),
            adapter_name: vendor.clone(),
            source: Source::X11,
        });
    }
    if displays.is_empty() {
        return Ok(vec![whole()]);
    }
    if !displays.iter().any(|d| d.primary) {
        displays[0].primary = true;
    }
    Ok(displays)
}

/// Each enabled output's refresh rate (rounded Hz), from its CRTC's mode.
fn refresh_rates(conn: &xcb::Connection, root: x::Window) -> Vec<(randr::Output, u32)> {
    let Ok(res) = conn.wait_for_reply(conn.send_request(&randr::GetScreenResourcesCurrent { window: root })) else {
        return Vec::new();
    };
    let mut rates = Vec::new();
    for &output in res.outputs() {
        let Ok(info) = conn.wait_for_reply(conn.send_request(&randr::GetOutputInfo {
            output,
            config_timestamp: res.config_timestamp(),
        })) else {
            continue;
        };
        if info.crtc().is_none() {
            continue;
        }
        let Ok(crtc) = conn.wait_for_reply(conn.send_request(&randr::GetCrtcInfo {
            crtc: info.crtc(),
            config_timestamp: res.config_timestamp(),
        })) else {
            continue;
        };
        if let Some(mode) = res.modes().iter().find(|m| m.id == crtc.mode().resource_id()) {
            let total = mode.htotal as u64 * mode.vtotal as u64;
            if let Some(hz) = (mode.dot_clock as u64 + total / 2).checked_div(total) {
                rates.push((output, hz as u32));
            }
        }
    }
    rates
}

/// The whole desktop (every monitor): left, top, width, height in pixels. A layout check
/// only: an empty rectangle when there is no X server (Wayland without XWayland).
pub fn virtual_screen() -> (i32, i32, i32, i32) {
    let Ok((conn, screen)) = xcb::Connection::connect(None) else { return (0, 0, 0, 0) };
    let setup = conn.get_setup();
    match setup.roots().nth(screen as usize) {
        Some(s) => (0, 0, s.width_in_pixels() as i32, s.height_in_pixels() as i32),
        None => (0, 0, 0, 0),
    }
}

/// Remote desktop sessions (RDP) have nothing to capture: Windows only.
pub fn in_remote_session() -> bool {
    false
}

/// Advice about a display adapter (Windows only).
pub fn adapter_hint(_adapter_name: &str) -> Option<&'static str> {
    None
}

pub fn is_basic_adapter(_adapter_name: &str) -> bool {
    false
}
