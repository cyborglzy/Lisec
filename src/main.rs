//! Lisec: connect to Wazuh, then save reports an AI can read.
#![cfg_attr(windows, windows_subsystem = "windows")]

mod app;
mod redact;
mod report;
mod settings;
mod siem;
mod theme;
mod wazuh;

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        // One fixed size, so the layout always looks the same.
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([520.0, 600.0])
            .with_resizable(false)
            .with_maximize_button(false),
        ..Default::default()
    };
    eframe::run_native("Lisec", options, Box::new(|cc| {
        theme::setup(&cc.egui_ctx);
        Ok(Box::new(app::App::new()))
    }))
}
