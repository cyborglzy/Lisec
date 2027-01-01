//! The window: a setup screen, then a reports screen.
use crate::settings::{self, Config, Endpoint, Siem};
use crate::wazuh::{client::Res, collect};
use crate::{report, siem, theme};
use eframe::egui::{self, RichText};
use std::sync::mpsc::{channel, Receiver};

#[derive(Clone, Copy)]
enum Screen {
    Setup,
    Reports,
}

/// Tests the logins and keeps them only if they work.
fn test_and_save(text: &str) -> Res<String> {
    let cfg: Config = toml::from_str(text).map_err(|e| e.to_string())?;
    if cfg.siem == Siem::Wazuh {
        settings::connect(&cfg)?;
    } else {
        siem::alerts(&cfg, 1)?;
    }
    settings::write_private(&settings::default_path(), text)?;
    Ok(format!("Connected to {}.", cfg.siem.name()))
}

fn make_reports() -> Res<String> {
    let cfg = settings::load(&settings::default_path())?;
    let folder = settings::default_path().with_file_name("lisec-report");
    if cfg.siem == Siem::Wazuh {
        let data = collect::run(&settings::connect(&cfg)?);
        report::save(&data, &folder)?;
        let gaps = data.gaps().len();
        let note = if gaps > 0 { format!("\n{gaps} item(s) could not be checked. Each report lists them.") } else { String::new() };
        return Ok(format!("Saved to {}{note}", folder.display()));
    }
    let docs = siem::alerts(&cfg, cfg.max_docs)?;
    report::save_alerts(cfg.siem.name(), &docs, cfg.max_docs, &folder)?;
    Ok(format!("Saved to {}\n{} records read.", folder.display(), docs.items.len()))
}

fn login_card(ui: &mut egui::Ui, name: &str, e: &mut Endpoint) {
    theme::card(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(RichText::new(name).strong());
        egui::Grid::new(name).num_columns(2).min_col_width(80.0).spacing([12.0, 10.0]).show(ui, |ui| {
            for (label, value, hidden) in [("Address", &mut e.url, false), ("Username", &mut e.username, false), ("Password", &mut e.password, true)] {
                ui.label(label);
                let field = egui::TextEdit::singleline(value).password(hidden).margin(egui::vec2(8.0, 5.0));
                ui.add(field.desired_width(ui.available_width()));
                ui.end_row();
            }
        });
    });
}

pub struct App {
    screen: Screen,
    form: Config,
    status: String,
    /// The running task and the screen to show if it succeeds.
    busy: Option<(Receiver<Res<String>>, Screen)>,
}

impl App {
    pub fn new() -> Self {
        let saved = settings::load(&settings::default_path());
        let screen = if saved.is_ok() { Screen::Reports } else { Screen::Setup };
        Self { screen, form: saved.unwrap_or_default(), status: String::new(), busy: None }
    }

    /// Runs slow work in the background so the window never freezes.
    fn start(&mut self, ctx: &egui::Context, message: &str, next: Screen, work: impl FnOnce() -> Res<String> + Send + 'static) {
        let (send, receive) = channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = send.send(work());
            ctx.request_repaint();
        });
        self.busy = Some((receive, next));
        self.status = message.into();
    }

    fn setup_screen(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            for kind in Siem::ALL {
                ui.selectable_value(&mut self.form.siem, kind, RichText::new(kind.name()).size(15.0));
            }
        });
        match self.form.siem {
            Siem::Wazuh => {
                login_card(ui, "Server API", &mut self.form.api);
                login_card(ui, "Indexer", &mut self.form.indexer);
            }
            Siem::Elastic => login_card(ui, "Elasticsearch", &mut self.form.elastic),
            Siem::Splunk => {
                login_card(ui, "Splunk management", &mut self.form.splunk);
                ui.label("Search (last 7 days)");
                ui.add(egui::TextEdit::singleline(&mut self.form.splunk_search).desired_width(f32::INFINITY));
            }
        }
        ui.add_space(6.0);
        let idle = self.busy.is_none();
        if theme::wide_button(ui, idle, "Connect", true) {
            // Self-signed certificates are accepted only on this computer.
            self.form.verify_tls = !self.form.addresses().into_iter().all(settings::is_local);
            match toml::to_string(&self.form) {
                Ok(text) => self.start(ui.ctx(), "Connecting...", Screen::Reports, move || test_and_save(&text)),
                Err(e) => self.status = e.to_string(),
            }
        }
        if settings::default_path().exists() && theme::wide_button(ui, idle, "Back", false) {
            self.screen = Screen::Reports;
            self.status.clear();
        }
    }

    fn reports_screen(&mut self, ui: &mut egui::Ui) {
        ui.add_space(80.0);
        theme::card(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.vertical_centered(|ui| {
                ui.label(format!("Save what {} found, ready for an AI.", self.form.siem.name()));
                ui.weak("Small, medium and full");
            });
            ui.add_space(10.0);
            let idle = self.busy.is_none();
            if theme::wide_button(ui, idle, "Make reports", true) {
                self.start(ui.ctx(), "Reading...", Screen::Reports, make_reports);
            }
            if theme::wide_button(ui, idle, "Change setup", false) {
                self.screen = Screen::Setup;
                self.status.clear();
            }
        });
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        if let Some((task, next)) = &self.busy {
            if let Ok(result) = task.try_recv() {
                if result.is_ok() {
                    self.screen = *next;
                }
                self.status = result.unwrap_or_else(|e| e);
                self.busy = None;
            }
        }
        let page = egui::Frame::central_panel(&ctx.style()).inner_margin(24);
        egui::CentralPanel::default().frame(page).show(ctx, |ui| {
            egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.heading(match self.screen {
                        Screen::Setup => "Connect a SIEM",
                        Screen::Reports => "Reports",
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), theme::switch);
                });
                ui.add_space(8.0);
                match self.screen {
                    Screen::Setup => self.setup_screen(ui),
                    Screen::Reports => self.reports_screen(ui),
                }
                ui.add_space(8.0);
                if self.busy.is_some() {
                    ui.vertical_centered(|ui| ui.spinner());
                }
                ui.vertical_centered(|ui| ui.label(&self.status));
            });
        });
        theme::fade(ctx);
    }
}
