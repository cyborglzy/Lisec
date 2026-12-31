//! Light and dark colours, spacing and fonts.
use eframe::egui::{self, Color32, CornerRadius, FontFamily, FontId, TextStyle, Theme};
use crate::settings;
use std::sync::Arc;

const fn rgb(hex: u32) -> Color32 {
    Color32::from_rgb((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}

const ACCENT: Color32 = rgb(0x4F6BED);

/// Uses the Windows system font when present, so no font files are shipped.
fn fonts(ctx: &egui::Context) {
    let Ok(bytes) = std::fs::read("C:\\Windows\\Fonts\\segoeui.ttf") else { return };
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert("segoe".into(), Arc::new(egui::FontData::from_owned(bytes)));
    fonts.families.entry(FontFamily::Proportional).or_default().insert(0, "segoe".into());
    ctx.set_fonts(fonts);
}

pub fn setup(ctx: &egui::Context) {
    fonts(ctx);
    for (theme, page, card, line, text) in [
        (Theme::Light, 0xF6F7FB, 0xFFFFFF, 0xE3E6EF, 0x1F2433),
        (Theme::Dark, 0x000000, 0x0C0C0C, 0x262626, 0xE6E6E6),
    ] {
        ctx.style_mut_of(theme, |style| {
            let v = &mut style.visuals;
            v.panel_fill = rgb(page);
            v.window_fill = rgb(card);
            v.faint_bg_color = rgb(card);
            v.extreme_bg_color = rgb(card);
            v.override_text_color = Some(rgb(text));
            v.selection.bg_fill = ACCENT.gamma_multiply(0.35);
            v.widgets.noninteractive.bg_stroke.color = rgb(line);
            for w in [&mut v.widgets.inactive, &mut v.widgets.hovered, &mut v.widgets.active] {
                w.corner_radius = CornerRadius::same(8);
            }
            style.spacing.item_spacing = egui::vec2(10.0, 10.0);
            style.spacing.button_padding = egui::vec2(12.0, 6.0);
            for (kind, size) in [(TextStyle::Body, 15.0), (TextStyle::Button, 14.0), (TextStyle::Heading, 22.0)] {
                style.text_styles.insert(kind, FontId::proportional(size));
            }
        });
    }
    // Follow the last choice; otherwise egui follows Windows.
    match std::fs::read_to_string(saved()).as_deref() {
        Ok("light") => ctx.set_theme(Theme::Light),
        Ok("dark") => ctx.set_theme(Theme::Dark),
        _ => {}
    }
}

fn saved() -> std::path::PathBuf {
    settings::default_path().with_file_name("lisec.theme")
}

/// Theme button: a moon in light mode, a sun in dark mode.
pub fn switch(ui: &mut egui::Ui) {
    let dark = ui.ctx().theme() == Theme::Dark;
    let (area, response) = ui.allocate_exact_size(egui::vec2(32.0, 32.0), egui::Sense::click());
    let centre = area.center();
    let colour = if response.hovered() { ACCENT } else { ui.visuals().text_color() };
    let painter = ui.painter();
    if dark {
        painter.circle_filled(centre, 6.0, colour);
        for ray in 0..8_u8 {
            let turn = f32::from(ray) * std::f32::consts::TAU / 8.0_f32;
            let way = egui::vec2(turn.cos(), turn.sin());
            painter.line_segment([centre + way * 9.0, centre + way * 13.0], egui::Stroke::new(2.0_f32, colour));
        }
    } else {
        // A crescent: a full circle with part covered by the page colour.
        painter.circle_filled(centre, 10.0, colour);
        painter.circle_filled(centre + egui::vec2(5.0, -4.0), 8.5, ui.visuals().panel_fill);
    }
    let hint = if dark { "Light mode" } else { "Dark mode" };
    if response.on_hover_text(hint).clicked() {
        toggle(ui.ctx());
    }
}

fn toggle(ctx: &egui::Context) {
    let (next, name) = match ctx.theme() {
        Theme::Dark => (Theme::Light, "light"),
        Theme::Light => (Theme::Dark, "dark"),
    };
    ctx.set_theme(next);
    // Losing this choice is harmless, so a failed save is ignored.
    let _ = settings::write_private(&saved(), name);
}

pub fn card(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new()
        .fill(ui.visuals().faint_bg_color)
        .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
        .corner_radius(CornerRadius::same(12))
        .inner_margin(14)
        .show(ui, add);
}

/// A full-width button. `main` fills it with the accent colour.
pub fn wide_button(ui: &mut egui::Ui, enabled: bool, text: &str, main: bool) -> bool {
    let mut label = egui::RichText::new(text).size(16.0);
    if main {
        label = label.color(Color32::WHITE);
    }
    let mut button = egui::Button::new(label)
        .min_size(egui::vec2(ui.available_width(), 44.0))
        .corner_radius(CornerRadius::same(10));
    if main {
        button = button.fill(ACCENT);
    }
    ui.add_enabled(enabled, button).clicked()
}
