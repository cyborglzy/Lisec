//! The window: a setup screen, then a reports screen.
use crate::settings::{self, Config, Endpoint};
use crate::wazuh::{client::Res, collect};
use crate::{report, theme};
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
    settings::connect(&cfg)?;
    settings::write_private(&settings::default_path(), text)?;
    Ok("Connected to Wazuh.".into())
}

fn make_reports() -> Res<String> {
    let cfg = settings::load(&settings::default_path())?;
    let data = collect::run(&settings::connect(&cfg)?);
    let folder = settings::default_path().with_file_name("lisec-report");
    report::save(&data, &folder)?;
    let gaps = data.gaps().len();
    let note = if gaps > 0 { format!("\n{gaps} item(s) could not be checked. Each report lists them.") } else { String::new() };
    Ok(format!("Saved to {}{note}", folder.display()))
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
        let endpoint = |url: &str, user: &str| Endpoint { url: url.into(), username: user.into(), password: String::new() };
        let saved = settings::load(&settings::default_path());
        let screen = if saved.is_ok() { Screen::Reports } else { Screen::Setup };
        let form = saved.unwrap_or_else(|_| Config {
            verify_tls: false,
            max_docs: 5000,
            api: endpoint("https://localhost:55000", "wazuh-wui"),
            indexer: endpoint("https://localhost:9200", "admin"),
        });
        Self { screen, form, status: String::new(), busy: None }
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
        for (name, e) in [("Server API", &mut self.form.api), ("Indexer", &mut self.form.indexer)] {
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
        ui.add_space(6.0);
        let idle = self.busy.is_none();
        if theme::wide_button(ui, idle, "Connect", true) {
            // Self-signed certificates are accepted only on this computer.
            self.form.verify_tls = ![&self.form.api.url, &self.form.indexer.url].iter().all(|u| settings::is_local(u));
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
                ui.label("Save what Wazuh found, ready for an AI.");
                ui.weak("Small, medium and full");
            });
            ui.add_space(10.0);
            let idle = self.busy.is_none();
            if theme::wide_button(ui, idle, "Make reports", true) {
                self.start(ui.ctx(), "Reading Wazuh...", Screen::Reports, make_reports);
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
                        Screen::Setup => "Connect to Wazuh",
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
    }
}
