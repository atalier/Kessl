//! Stream overlay, drawn with egui by the render thread over the video: a small button that
//! opens a menu, notifications, metrics graphs, and the waiting screen.
//!
//! egui runs only when something changed (input, a toast, new metrics); each present
//! repaints the last tessellated output over the video frame.

use crate::controller::Action;
use crate::input::Hotkey;
use kessl_client_core::stats::History;
use crate::viewer::ViewerShared;
use anyhow::Result;
use kessl_proto::msg::VideoStreamInfo;
use kessl_ui::egui::{
    self, Align2, Color32, FontId, Id, Order, Pos2, Rect, RichText, Sense, Stroke, TexturesDelta, Vec2, ViewportId,
    epaint::ClippedPrimitive,
};
use kessl_ui::style;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::RECT;
use windows::Win32::Graphics::Direct3D11::{ID3D11Device, ID3D11Texture2D};

const MENU_WIDTH: f32 = 300.0;
const BUTTON_SIZE: f32 = 30.0;
const TOAST_TIME: Duration = Duration::from_millis(2600);
/// From the bottom of the window to the last notification.
const TOAST_BOTTOM: f32 = 64.0;
const TOAST_HEIGHT: f32 = 34.0;
/// Fastest overlay refresh: on input, and for animations.
const INPUT_INTERVAL: Duration = Duration::from_millis(4);
const ANIMATION_INTERVAL: Duration = Duration::from_millis(16);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Main,
    Displays,
    Video,
}

/// What the overlay shows about the stream.
pub struct Status<'a> {
    pub stream: Option<&'a VideoStreamInfo>,
    pub history: &'a History,
    /// Shown instead of the video (waiting for the host, or an error).
    pub message: Option<&'a str>,
}

pub struct Overlay {
    ctx: egui::Context,
    painter: kessl_ui::Painter,
    shared: Arc<ViewerShared>,
    start: Instant,
    menu: Option<Page>,
    button: bool,
    metrics: bool,
    toasts: Vec<(String, Instant)>,
    bitrate_mbps: u32,
    labels: [String; 7],
    primitives: Vec<ClippedPrimitive>,
    delta: TexturesDelta,
    ppp: f32,
    size: (u32, u32),
    last_run: Option<Instant>,
    deadline: Option<Instant>,
    dirty: bool,
}

impl Overlay {
    pub fn new(device: &ID3D11Device, shared: Arc<ViewerShared>) -> Result<Self> {
        let ctx = egui::Context::default();
        style::apply(&ctx);
        let label = |h: Hotkey| h.label();
        let labels = [
            String::new(),
            label(Hotkey::Menu),
            label(Hotkey::Immersive),
            label(Hotkey::Fullscreen),
            label(Hotkey::CtrlAltDel),
            label(Hotkey::Disconnect),
            label(Hotkey::Release),
        ];
        let bitrate_mbps = shared.ui.bitrate_kbps.load(Relaxed) / 1000;
        // debug aid (with KESSL_DUMP_FRAME): start with the menu and the metrics open
        let debug = std::env::var("KESSL_OVERLAY_DEBUG").is_ok();
        Ok(Self {
            ctx,
            painter: kessl_ui::Painter::new(device)?,
            shared,
            start: Instant::now(),
            menu: debug.then_some(Page::Main),
            button: true,
            metrics: debug,
            toasts: Vec::new(),
            bitrate_mbps,
            labels,
            primitives: Vec::new(),
            delta: TexturesDelta::default(),
            ppp: 1.0,
            size: (0, 0),
            last_run: None,
            deadline: None,
            dirty: true,
        })
    }

    fn hotkey(&self, h: Hotkey) -> &str {
        &self.labels[h as usize]
    }

    pub fn toast(&mut self, text: String) {
        // "Immersive mode off" takes the place of "Immersive mode on"
        let subject = |t: &str| t.strip_suffix(" on").or(t.strip_suffix(" off")).unwrap_or(t).to_string();
        self.toasts.retain(|(t, _)| subject(t) != subject(&text));
        self.toasts.push((text, Instant::now()));
        if self.toasts.len() > 3 {
            self.toasts.remove(0);
        }
        self.dirty = true;
    }

    pub fn toggle_menu(&mut self) {
        self.menu = if self.menu.is_some() { None } else { Some(Page::Main) };
        self.dirty = true;
    }

    /// Something shown changed (stream, metrics).
    pub fn invalidate(&mut self) {
        self.dirty = true;
    }

    /// Metrics graphs are on screen (they change every second).
    pub fn shows_metrics(&self) -> bool {
        self.metrics || self.menu == Some(Page::Main)
    }

    /// When the overlay wants to run again.
    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// Runs egui when needed. Returns whether the overlay changed (a present is needed).
    pub fn update(&mut self, size: (u32, u32), status: &Status) -> bool {
        let now = Instant::now();
        let hwnd = self.shared.hwnd();
        let ppp = kessl_ui::input::pixels_per_point(hwnd);
        let events = std::mem::take(&mut self.shared.overlay.lock().events);
        let input = !events.is_empty();
        let due =
            self.dirty || input || size != self.size || ppp != self.ppp || self.deadline.is_some_and(|d| now >= d);
        if !due {
            return false;
        }
        let interval = if input || self.dirty { INPUT_INTERVAL } else { ANIMATION_INTERVAL };
        if let Some(last) = self.last_run
            && now < last + interval
            && size == self.size
        {
            if input {
                self.shared.overlay.lock().events.splice(0..0, events);
            }
            self.deadline = Some(last + interval);
            return false;
        }

        let raw = kessl_ui::input::raw_input(events, size, ppp, self.start.elapsed().as_secs_f64());
        let mut actions = Vec::new();
        let mut hits = Vec::new();
        let ctx = self.ctx.clone();
        let out = ctx.run_pass(raw, |ctx| self.build(ctx, status, &mut actions, &mut hits));
        self.delta.append(out.textures_delta);
        self.primitives = ctx.tessellate(out.shapes, out.pixels_per_point);
        self.ppp = out.pixels_per_point;
        self.size = size;
        self.dirty = false;
        self.last_run = Some(now);
        let delay = out.viewport_output.get(&ViewportId::ROOT).map_or(Duration::MAX, |v| v.repaint_delay);
        self.deadline = (delay < Duration::from_secs(3600)).then(|| now + delay);

        let modal = self.menu.is_some();
        let to_px = |r: &Rect| RECT {
            left: (r.left() * ppp).floor() as i32,
            top: (r.top() * ppp).floor() as i32,
            right: (r.right() * ppp).ceil() as i32,
            bottom: (r.bottom() * ppp).ceil() as i32,
        };
        let mode_changed = {
            let mut o = self.shared.overlay.lock();
            o.hit = hits.iter().map(to_px).collect();
            std::mem::replace(&mut o.modal, modal) != modal
        };
        if mode_changed {
            self.shared.refresh_mouse_mode();
        }
        for a in actions {
            self.shared.ui.act(self.shared.id, a);
        }
        true
    }

    /// Draws the overlay over `target` (the swapchain buffer about to be presented).
    pub fn paint(&mut self, target: &ID3D11Texture2D, size: (u32, u32)) -> Result<()> {
        let mut delta = std::mem::take(&mut self.delta);
        let painted = self.painter.paint(target, size, self.ppp, &self.primitives, &delta);
        // applied: egui checks (debug builds) that no texture change is dropped unhandled
        delta.clear();
        painted
    }

    fn build(&mut self, ctx: &egui::Context, status: &Status, actions: &mut Vec<Action>, hits: &mut Vec<Rect>) {
        let screen = ctx.content_rect();

        if let Some(message) = status.message {
            egui::Area::new(Id::unique("kessl-wait"))
                .order(Order::Background)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .interactable(false)
                .show(ctx, |ui| {
                    ui.label(RichText::new(message).size(17.0).color(style::MUTED));
                });
        }

        // the button (also while hidden if the menu is open)
        let mut button_rect = Rect::NOTHING;
        if self.button || self.menu.is_some() {
            let open = self.menu.is_some();
            let area = egui::Area::new(Id::unique("kessl-button"))
                .order(Order::Foreground)
                .default_pos(Pos2::new(screen.center().x - BUTTON_SIZE / 2.0, 8.0))
                .movable(true)
                .constrain(true)
                .show(ctx, |ui| {
                    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(BUTTON_SIZE), Sense::click());
                    let hover = ui.ctx().animate_bool_with_time(resp.id, resp.hovered() || open, 0.1);
                    let p = ui.painter();
                    let fill = if open { style::ACCENT } else { style::PANEL.gamma_multiply(0.75 + 0.25 * hover) };
                    p.rect_filled(rect, 8.0, fill);
                    p.rect_stroke(rect, 8.0, Stroke::new(1.0, Color32::from_white_alpha(28)), egui::StrokeKind::Inside);
                    let c = rect.center();
                    let color = Color32::from_white_alpha((170.0 + 85.0 * hover) as u8);
                    for dy in [-5.0, 0.0, 5.0] {
                        p.line_segment([Pos2::new(c.x - 7.0, c.y + dy), Pos2::new(c.x + 7.0, c.y + dy)], Stroke::new(1.6, color));
                    }
                    resp.on_hover_text(format!("Kessl menu ({})", self.hotkey(Hotkey::Menu)))
                });
            button_rect = area.response.rect;
            hits.push(button_rect);
            if area.inner.clicked() {
                self.toggle_menu();
            }
        }

        if let Some(page) = self.menu {
            let x = (button_rect.center().x - MENU_WIDTH / 2.0).clamp(6.0, (screen.width() - MENU_WIDTH - 22.0).max(6.0));
            let menu = egui::Area::new(Id::unique("kessl-menu"))
                .order(Order::Foreground)
                .fixed_pos(Pos2::new(x, button_rect.bottom() + 6.0))
                .show(ctx, |ui| {
                    egui::Frame::popup(ui.style()).fill(style::PANEL).inner_margin(8.0).corner_radius(10.0).show(ui, |ui| {
                        ui.set_width(MENU_WIDTH);
                        ui.spacing_mut().item_spacing.y = 2.0;
                        match page {
                            Page::Main => self.main_page(ui, status, actions),
                            Page::Displays => self.displays_page(ui, actions),
                            Page::Video => self.video_page(ui, status, actions),
                        }
                    })
                });
            let menu_rect = menu.response.rect;
            hits.push(menu_rect);
            // a press outside the menu closes it (and does not reach the host)
            let outside = ctx.input(|i| {
                i.pointer.any_pressed()
                    && i.pointer.press_origin().is_some_and(|p| !menu_rect.contains(p) && !button_rect.contains(p))
            });
            if outside {
                self.menu = None;
            }
        }

        if self.shared.recording.load(std::sync::atomic::Ordering::Relaxed) {
            // while recording, always: a red dot top right
            egui::Area::new(Id::unique("kessl-rec"))
                .order(Order::Middle)
                .anchor(Align2::RIGHT_TOP, Vec2::new(-10.0, 10.0))
                .interactable(false)
                .show(ctx, |ui| {
                    egui::Frame::popup(ui.style()).fill(style::BG.gamma_multiply(0.8)).inner_margin(6.0).corner_radius(6.0).show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let (rect, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
                            ui.painter().circle_filled(rect.center(), 5.0, style::DANGER);
                            ui.label(RichText::new("REC").size(12.0).strong().color(Color32::WHITE));
                        });
                    });
                });
        }

        if self.metrics {
            egui::Area::new(Id::unique("kessl-metrics"))
                .order(Order::Middle)
                .anchor(Align2::LEFT_TOP, Vec2::new(8.0, 8.0))
                .interactable(false)
                .show(ctx, |ui| {
                    egui::Frame::popup(ui.style())
                        .fill(style::BG.gamma_multiply(0.95))
                        .inner_margin(8.0)
                        .corner_radius(8.0)
                        .show(ui, |ui| {
                            ui.set_width(270.0);
                            metrics(ui, status.history);
                        });
                });
        }

        // notifications: always at the same place, one line each, the latest at the bottom
        let now = Instant::now();
        self.toasts.retain(|(_, at)| now.duration_since(*at) < TOAST_TIME);
        if !self.toasts.is_empty() {
            let p = ctx.layer_painter(egui::LayerId::new(Order::Tooltip, Id::unique("kessl-toasts")));
            for (i, (text, at)) in self.toasts.iter().rev().enumerate() {
                let left = TOAST_TIME.saturating_sub(now.duration_since(*at)).as_secs_f32();
                let alpha = (left / 0.4).min(1.0);
                let color = Color32::WHITE.gamma_multiply(alpha);
                let mut job = egui::text::LayoutJob::simple_singleline(text.clone(), FontId::proportional(14.0), color);
                job.wrap = egui::text::TextWrapping::truncate_at_width((screen.width() - 72.0).max(40.0));
                let galley = p.layout_job(job);
                let center = Pos2::new(
                    screen.center().x,
                    screen.bottom() - TOAST_BOTTOM - TOAST_HEIGHT / 2.0 - i as f32 * (TOAST_HEIGHT + 6.0),
                );
                let rect = Rect::from_center_size(center, Vec2::new(galley.size().x + 36.0, TOAST_HEIGHT));
                let round = TOAST_HEIGHT / 2.0;
                p.rect_filled(rect, round, style::BG.gamma_multiply(0.88 * alpha));
                p.rect_stroke(rect, round, Stroke::new(1.0, Color32::from_white_alpha((30.0 * alpha) as u8)), egui::StrokeKind::Inside);
                p.galley(rect.center() - galley.size() / 2.0, galley, color);
            }
            let next = self.toasts.iter().map(|(_, at)| TOAST_TIME.saturating_sub(now.duration_since(*at))).min();
            if let Some(next) = next {
                // fade out smoothly over the last 400 ms
                ctx.request_repaint_after(next.saturating_sub(Duration::from_millis(400)));
            }
        }
    }

    fn header(&self, ui: &mut egui::Ui, status: &Status) {
        let ui_state = &self.shared.ui;
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.add_space(10.0);
            ui.vertical(|ui| {
                ui.label(RichText::new(&ui_state.host_name).strong().size(15.0));
                let wanted = self.shared.wanted.load(Relaxed);
                let mut line = ui_state.display_name(wanted);
                if let Some(s) = status.stream {
                    line += &format!(" · {}×{} · {:?} · {} fps", s.width, s.height, s.codec, s.fps);
                }
                if ui_state.relayed {
                    line += " · relayed";
                }
                ui.label(RichText::new(line).size(12.0).color(style::MUTED));
            });
        });
        if let Some(s) = status.history.last() {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.add_space(10.0);
                ui.label(
                    RichText::new(format!(
                        "{:.0} fps · {:.1} Mbit/s · latency {:.1} ms",
                        s.fps,
                        s.mbps,
                        s.latency_ms()
                    ))
                    .size(12.0)
                    .color(style::MUTED),
                );
            });
        }
        ui.add_space(4.0);
        ui.separator();
    }

    fn main_page(&mut self, ui: &mut egui::Ui, status: &Status, actions: &mut Vec<Action>) {
        self.header(ui, status);
        let has_input = self.shared.ui.input.is_some();
        let displays = self.shared.ui.displays().len();
        let wanted = self.shared.wanted.load(Relaxed);
        let right = if displays > 1 { self.shared.ui.display_name(wanted) } else { String::new() };
        if row(ui, "Displays", &right, None, None, true).clicked() {
            self.menu = Some(Page::Displays);
        }
        let bitrate = bitrate_text(&self.shared.ui);
        if row(ui, "Video", &bitrate, None, None, true).clicked() {
            self.menu = Some(Page::Video);
        }
        ui.separator();
        let fullscreen = self.shared.fullscreen.load(Relaxed);
        if row(ui, "Fullscreen", self.hotkey(Hotkey::Fullscreen), Some(fullscreen), None, false).clicked() {
            actions.push(Action::ToggleFullscreen);
        }
        let control = self.shared.ui.control.lock().describe();
        if let Some(control) = control {
            row(ui, "Control", &control, None, None, false).on_hover_text(
                "Several guests may control this computer, one at a time: click or type to take control once \
                 whoever has it stops for 2 seconds",
            );
        }
        if let Some(input) = &self.shared.ui.input {
            let on = input.immersive.load(Relaxed);
            let r = row(ui, "Immersive mode", self.hotkey(Hotkey::Immersive), Some(on), None, false)
                .on_hover_text("Send Win, Alt+Tab, Ctrl+Esc, Ctrl+Shift+Esc… to the host");
            if r.clicked() {
                actions.push(Action::ToggleImmersive);
                self.dirty = true;
            }
        }
        if let Some(muted) = &self.shared.ui.muted {
            let r = row(ui, "Sound", "", Some(!muted.load(Relaxed)), None, false).on_hover_text("The host's sound, on this computer");
            if r.clicked() {
                actions.push(Action::ToggleMute);
            }
        }
        if row(ui, "Metrics", "", Some(self.metrics), None, false).clicked() {
            self.metrics = !self.metrics;
        }
        if row(ui, "Hide this button", "", None, None, false).clicked() {
            self.button = false;
            self.menu = None;
            let text = format!("{} opens the menu", self.hotkey(Hotkey::Menu));
            self.toast(text);
        }
        ui.separator();
        let recording = self.shared.recording.load(std::sync::atomic::Ordering::Relaxed);
        let label = if recording { "Stop recording" } else { "Record this window" };
        if row(ui, label, if recording { "" } else { "to Videos\\Kessl" }, None, recording.then_some(style::DANGER), false).clicked() {
            self.menu = None;
            actions.push(Action::ToggleRecording);
        }
        if self.shared.ui.files.lock().is_some() {
            ui.separator();
            if row(ui, "Send files…", "or drop them here", None, None, false).clicked() {
                self.menu = None;
                actions.push(Action::SendFiles(Vec::new()));
            }
            if row(ui, "Get files from the host…", "", None, None, false).clicked() {
                self.menu = None;
                actions.push(Action::GetFiles);
            }
        }
        if has_input {
            ui.separator();
            if row(ui, "Send Ctrl+Alt+Del", self.hotkey(Hotkey::CtrlAltDel), None, None, false).clicked() {
                actions.push(Action::CtrlAltDel);
            }
            if row(ui, "Release mouse & keyboard", self.hotkey(Hotkey::Release), None, None, false).clicked() {
                self.menu = None;
                actions.push(Action::ReleaseInput);
            }
        }
        ui.separator();
        if row(ui, "Disconnect", self.hotkey(Hotkey::Disconnect), None, Some(style::DANGER), false).clicked() {
            actions.push(Action::Disconnect);
        }
    }

    fn back(&mut self, ui: &mut egui::Ui, title: &str) {
        if row(ui, &format!("‹  {title}"), "", None, None, false).clicked() {
            self.menu = Some(Page::Main);
        }
        ui.separator();
    }

    fn displays_page(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        self.back(ui, "Displays");
        let ui_state = self.shared.ui.clone();
        let wanted = self.shared.wanted.load(Relaxed);
        let shown = ui_state.shown.lock().clone();
        let displays = ui_state.displays();
        for d in &displays {
            let here = d.id == wanted;
            let elsewhere = !here && shown.contains(&d.id);
            let name = format!(
                "{}  ·  {}×{}{}",
                ui_state.display_name(d.id),
                d.width,
                d.height,
                if d.primary { " (main)" } else { "" }
            );
            let note = if here {
                "shown here"
            } else if elsewhere {
                "other window"
            } else {
                ""
            };
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                let width = ui.available_width() - 32.0;
                let color = if here { Some(style::ACCENT) } else { None };
                let r = row_sized(ui, width, &name, note, None, color, false)
                    .on_hover_text(if elsewhere { "Bring its window to the front" } else { "Show this display here" });
                if r.clicked() && !here {
                    actions.push(Action::ShowDisplay(d.id));
                    self.menu = None;
                }
                let r = new_window_button(ui).on_hover_text("Open in a new window");
                if r.clicked() {
                    actions.push(Action::OpenDisplay(d.id));
                    self.menu = None;
                }
            });
        }
        if displays.len() > 1 && displays.iter().any(|d| !shown.contains(&d.id)) {
            ui.separator();
            if row(ui, "Open every display", "", None, None, false).clicked() {
                for d in &displays {
                    if !shown.contains(&d.id) {
                        actions.push(Action::OpenDisplay(d.id));
                    }
                }
                self.menu = None;
            }
        }
    }

    fn video_page(&mut self, ui: &mut egui::Ui, status: &Status, actions: &mut Vec<Action>) {
        self.back(ui, "Video");
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.add_space(10.0);
            ui.label("Bitrate (most)");
        });
        ui.horizontal(|ui| {
            ui.add_space(10.0);
            ui.spacing_mut().slider_width = MENU_WIDTH - 110.0;
            let r = ui.add(egui::Slider::new(&mut self.bitrate_mbps, 2..=100).suffix(" Mbit/s"));
            if r.drag_stopped() || (r.changed() && !r.dragged()) {
                actions.push(Action::SetBitrate(self.bitrate_mbps * 1000));
            }
        });
        let now = self.shared.ui.current_kbps.load(Relaxed);
        if now > 0 {
            ui.horizontal(|ui| {
                ui.add_space(10.0);
                let text = format!("Follows the network: {:.1} Mbit/s now", now as f32 / 1000.0);
                ui.label(RichText::new(text).size(12.0).color(style::MUTED));
            });
        }
        if let Some(s) = status.stream {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.add_space(10.0);
                ui.label(
                    RichText::new(format!("{:?} · {}×{} at up to {} fps", s.codec, s.width, s.height, s.fps))
                        .size(12.0)
                        .color(style::MUTED),
                );
            });
        }
        ui.add_space(4.0);
    }
}

/// A menu entry: text, optional shortcut, optional switch, optional submenu arrow.
fn row(
    ui: &mut egui::Ui,
    text: &str,
    shortcut: &str,
    toggle: Option<bool>,
    color: Option<Color32>,
    arrow: bool,
) -> egui::Response {
    let width = ui.available_width();
    row_sized(ui, width, text, shortcut, toggle, color, arrow)
}

fn row_sized(
    ui: &mut egui::Ui,
    width: f32,
    text: &str,
    shortcut: &str,
    toggle: Option<bool>,
    color: Option<Color32>,
    arrow: bool,
) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 28.0), Sense::click());
    let p = ui.painter();
    if resp.hovered() {
        p.rect_filled(rect, 6.0, Color32::from_white_alpha(16));
    }
    let text_color = color.unwrap_or(ui.visuals().strong_text_color());
    p.text(rect.left_center() + Vec2::new(10.0, 0.0), Align2::LEFT_CENTER, text, FontId::proportional(14.0), text_color);
    let mut right = rect.right() - 10.0;
    if let Some(on) = toggle {
        let t = ui.ctx().animate_bool_with_time(resp.id, on, 0.12);
        let sw = Rect::from_center_size(Pos2::new(right - 13.0, rect.center().y), Vec2::new(26.0, 14.0));
        let off = Color32::from_gray(70);
        p.rect_filled(sw, 7.0, off.lerp_to_gamma(style::ACCENT, t));
        p.circle_filled(Pos2::new(sw.left() + 7.0 + t * 12.0, sw.center().y), 5.0, Color32::WHITE);
        right = sw.left() - 10.0;
    }
    if arrow {
        p.text(Pos2::new(right, rect.center().y), Align2::RIGHT_CENTER, "›", FontId::proportional(18.0), style::MUTED);
        right -= 16.0;
    }
    if !shortcut.is_empty() {
        p.text(Pos2::new(right, rect.center().y), Align2::RIGHT_CENTER, shortcut, FontId::proportional(12.0), style::MUTED);
    }
    resp
}

/// Two overlapping window outlines.
fn new_window_button(ui: &mut egui::Ui) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(28.0), Sense::click());
    let p = ui.painter();
    if resp.hovered() {
        p.rect_filled(rect, 6.0, Color32::from_white_alpha(16));
    }
    let color = if resp.hovered() { Color32::WHITE } else { style::MUTED };
    let c = rect.center();
    let back = Rect::from_min_size(c + Vec2::new(-4.0, -7.0), Vec2::new(11.0, 9.0));
    let front = Rect::from_min_size(c + Vec2::new(-7.0, -3.0), Vec2::new(11.0, 9.0));
    p.rect_stroke(back, 1.5, Stroke::new(1.2, color), egui::StrokeKind::Inside);
    p.rect_filled(front, 1.5, style::PANEL);
    p.rect_stroke(front, 1.5, Stroke::new(1.2, color), egui::StrokeKind::Inside);
    resp
}

/// The bitrate row: the chosen one, and what the host sends now when it adapts.
fn bitrate_text(ui: &crate::controller::SessionUi) -> String {
    let max = ui.bitrate_kbps.load(Relaxed);
    let now = ui.current_kbps.load(Relaxed);
    if now > 0 && now < max {
        format!("{:.1} of {} Mbit/s", now as f32 / 1000.0, max / 1000)
    } else {
        format!("{} Mbit/s", max / 1000)
    }
}

/// Latest numbers and two graphs (latency, bitrate) over the last minute.
fn metrics(ui: &mut egui::Ui, history: &History) {
    let Some(last) = history.last() else {
        ui.label(RichText::new("Waiting for video…").size(12.0).color(style::MUTED));
        return;
    };
    let small = |s: String| RichText::new(s).size(12.0).color(style::MUTED);
    ui.label(RichText::new(format!("{:.0} fps · {:.1} Mbit/s · lost {}", last.fps, last.mbps, last.lost)).size(13.0));
    ui.label(small(format!(
        "latency {:.1} ms (encode {:.1} · network {:.1} · decode {:.1})",
        last.latency_ms(),
        last.encode_ms,
        last.rtt_ms / 2.0,
        last.decode_ms
    )));
    let latency: Vec<f32> = history.samples.iter().map(|s| s.latency_ms()).collect();
    graph(ui, &latency, style::ACCENT, "ms");
    ui.label(small("bitrate".into()));
    let mbps: Vec<f32> = history.samples.iter().map(|s| s.mbps).collect();
    graph(ui, &mbps, Color32::from_rgb(0x5f, 0xc9, 0x8f), "Mbit/s");
}

fn graph(ui: &mut egui::Ui, values: &[f32], color: Color32, unit: &str) {
    let (resp, p) = ui.allocate_painter(Vec2::new(ui.available_width(), 38.0), Sense::hover());
    let rect = resp.rect;
    p.rect_filled(rect, 4.0, Color32::from_white_alpha(8));
    let max = values.iter().copied().fold(1.0f32, f32::max) * 1.15;
    let n = History::LEN as f32 - 1.0;
    let start = History::LEN - values.len();
    let points: Vec<Pos2> = values
        .iter()
        .enumerate()
        .map(|(i, v)| {
            Pos2::new(
                rect.left() + rect.width() * (start + i) as f32 / n,
                rect.bottom() - 2.0 - (rect.height() - 4.0) * (v / max).clamp(0.0, 1.0),
            )
        })
        .collect();
    if points.len() > 1 {
        p.line(points, Stroke::new(1.5, color));
    }
    p.text(
        rect.right_top() + Vec2::new(-4.0, 2.0),
        Align2::RIGHT_TOP,
        format!("{max:.0} {unit}"),
        FontId::proportional(10.0),
        style::MUTED,
    );
}
