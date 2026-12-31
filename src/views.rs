//! What each tab shows.
use crate::scan::{self, Finding};
use crate::{theme, App, Tab};
use eframe::egui::{self, RichText};
use lisec::config::{self, Config};
use lisec::setup;
use std::collections::HashSet;
use std::sync::mpsc::channel;

impl App {
    pub fn setup_tab(&mut self, ui: &mut egui::Ui) {
        ui.label("Your Wazuh addresses (change the ports if yours differ) and logins.");
        egui::Grid::new("setup").num_columns(2).show(ui, |ui| {
            for (name, e) in [("API", &mut self.form.api), ("Indexer", &mut self.form.indexer)] {
                for (label, value, hidden) in [("address", &mut e.url, false), ("username", &mut e.username, false), ("password", &mut e.password, true)] {
                    ui.label(format!("{name} {label}"));
                    ui.add(egui::TextEdit::singleline(value).password(hidden).desired_width(300.0));
                    ui.end_row();
                }
            }
        });
        if ui.button("Test and save").clicked() {
            // Self-signed certificates are accepted only on this computer.
            let local = [&self.form.api.url, &self.form.indexer.url].iter().all(|u| config::is_local(u));
            self.form.verify_tls = !local;
            self.test_and_save(ui.ctx());
        }
    }

    /// Runs in the background so the window never freezes.
    fn test_and_save(&mut self, ctx: &egui::Context) {
        let text = match toml::to_string(&self.form) {
            Ok(text) => text,
            Err(e) => return self.status = e.to_string(),
        };
        let (send, receive) = channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result = toml::from_str::<Config>(&text).map_err(|e| e.to_string()).and_then(|cfg| {
                setup::connect(&cfg)?;
                config::write_private(&config::default_path(), &text)
            });
            let _ = send.send(result);
            ctx.request_repaint();
        });
        self.saving = Some(receive);
        self.status = "Testing the connection...".into();
    }

    pub fn dashboard(&mut self, ui: &mut egui::Ui) {
        let Some(scan) = &self.scan else {
            ui.label(if self.waiting.is_some() { "Loading your data..." } else { "No data yet. Check Setup, then click Scan." });
            return;
        };
        let count = |level: &str| scan.findings.iter().filter(|f| f.severity == level).count();
        let exploited = scan.findings.iter().filter(|f| f.exploited).count();
        let mut open = None;
        ui.horizontal_wrapped(|ui| {
            for (label, n) in [("Exploited", exploited), ("Critical", count("Critical")), ("High", count("High")), ("Medium", count("Medium")), ("Low", count("Low"))] {
                theme::card(ui, |ui| {
                    ui.vertical(|ui| {
                        ui.set_min_width(96.0);
                        ui.label(RichText::new(n.to_string()).size(34.0).color(theme::severity(label)));
                        if ui.link(label).clicked() {
                            open = Some(label);
                        }
                    });
                });
            }
        });
        if !scan.warnings.is_empty() {
            theme::card(ui, |ui| {
                ui.strong("Not checked (this does not mean safe)");
                egui::ScrollArea::vertical().show(ui, |ui| scan.warnings.iter().for_each(|w| { ui.label(w); }));
            });
        }
        // Clicking a card shows that group in the list.
        if let Some(label) = open {
            self.search = label.to_string();
            self.tab = Tab::Vulnerabilities;
        }
    }

    pub fn vulnerabilities(&mut self, ui: &mut egui::Ui) {
        ui.add(egui::TextEdit::singleline(&mut self.search).hint_text("Search CVE, software or severity").desired_width(320.0));
        let Some(scan) = &self.scan else { return };
        let wanted = self.search.to_lowercase();
        let rows: Vec<&Finding> = scan.findings.iter()
            .filter(|f| {
                let tag = if f.exploited { "exploited" } else { "" };
                format!("{} {} {} {tag}", f.cve, f.package, f.severity).to_lowercase().contains(&wanted)
            })
            .collect();
        ui.label(format!("{} shown", rows.len()));
        egui::ScrollArea::vertical().auto_shrink(false).show_rows(ui, 66.0, rows.len(), |ui, range| {
            for f in &rows[range] {
                theme::card(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        let level = if f.exploited { "Exploited" } else { f.severity.as_str() };
                        ui.colored_label(theme::severity(level), RichText::new(level).strong());
                        ui.strong(&f.cve);
                        ui.add(egui::Label::new(&f.package).truncate());
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button("Copy AI prompt").clicked() {
                                ui.ctx().copy_text(scan::prompt(f));
                                self.status = format!("Copied the prompt for {}.", f.cve);
                            }
                            let odds = f.odds.map_or("unknown".into(), |o| format!("{:.1}%", o * 100.0));
                            ui.weak(format!("{}  |  attack chance {odds}", f.fix));
                        });
                    });
                });
            }
        });
    }

    pub fn latest(&self, ui: &mut egui::Ui) {
        ui.label("Newest bugs used in real attacks (source: CISA KEV).");
        let Some(scan) = &self.scan else { return };
        let mine: HashSet<&str> = scan.findings.iter().map(|f| f.cve.as_str()).collect();
        egui::ScrollArea::vertical().show(ui, |ui| {
            let mut list: Vec<_> = scan.latest.iter().take(100).collect();
            list.sort_by_key(|e| !mine.contains(e.cve.as_str()));
            for e in list {
                if mine.contains(e.cve.as_str()) {
                    ui.colored_label(theme::severity("Exploited"), "AFFECTS YOU");
                }
                ui.strong(format!("{}  {}  {}", e.added, e.cve, e.name));
                ui.label(&e.action);
                ui.separator();
            }
        });
    }
}
