//! kessl look: dark, rounded, one accent color.

use egui::{Color32, CornerRadius, Stroke, Visuals};

pub const ACCENT: Color32 = Color32::from_rgb(0x4f, 0x8c, 0xff);
pub const DANGER: Color32 = Color32::from_rgb(0xf0, 0x5a, 0x5a);
pub const BG: Color32 = Color32::from_rgb(0x17, 0x18, 0x1c);
pub const PANEL: Color32 = Color32::from_rgb(0x1f, 0x21, 0x26);
pub const MUTED: Color32 = Color32::from_rgb(0x9a, 0x9e, 0xa8);
pub const OK: Color32 = Color32::from_rgb(0x5f, 0xc9, 0x8f);

pub fn apply(ctx: &egui::Context) {
    let mut v = Visuals::dark();
    v.panel_fill = BG;
    v.window_fill = PANEL;
    v.extreme_bg_color = Color32::from_rgb(0x12, 0x13, 0x16);
    v.faint_bg_color = Color32::from_rgb(0x24, 0x26, 0x2c);
    v.window_corner_radius = CornerRadius::same(10);
    v.menu_corner_radius = CornerRadius::same(8);
    v.window_stroke = Stroke::new(1.0, Color32::from_rgb(0x30, 0x33, 0x3a));
    v.selection.bg_fill = ACCENT.linear_multiply(0.6);
    v.selection.stroke = Stroke::new(1.0, ACCENT);
    v.hyperlink_color = ACCENT;
    for w in [&mut v.widgets.inactive, &mut v.widgets.hovered, &mut v.widgets.active, &mut v.widgets.open] {
        w.corner_radius = CornerRadius::same(6);
    }
    v.widgets.inactive.weak_bg_fill = Color32::from_rgb(0x2a, 0x2d, 0x34);
    v.widgets.hovered.weak_bg_fill = Color32::from_rgb(0x35, 0x39, 0x42);
    v.widgets.active.weak_bg_fill = ACCENT.linear_multiply(0.8);
    ctx.set_theme(egui::Theme::Dark);
    ctx.set_visuals_of(egui::Theme::Dark, v);
    ctx.all_styles_mut(|s| {
        s.spacing.button_padding = egui::vec2(10.0, 5.0);
        s.spacing.item_spacing = egui::vec2(8.0, 6.0);
        s.spacing.menu_margin = egui::Margin::same(6);
    });
}
