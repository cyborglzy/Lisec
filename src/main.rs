//! Lisec: the desktop app. Wazuh work runs on a background thread.
#![cfg_attr(windows, windows_subsystem = "windows")]

use eframe::egui::{self, Color32, RichText};
use lisec::config::{self, Config, Endpoint};
use lisec::intel::{self, Exploited};
use lisec::{collect, report, setup};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver};

struct Finding {
    cve: String,
    severity: String,
    package: String,
    fix: String,
    exploited: bool,
    odds: f32,
}

struct Scan {
    findings: Vec<Finding>,
    latest: Vec<Exploited>,
    reports: Vec<(&'static str, String)>,
    warnings: Vec<String>,
}

fn scan() -> Result<Scan, String> {
    let cfg = config::load(&config::default_path())?;
    let wazuh = setup::connect(&cfg)?;
    let data = collect::run(&wazuh);
    let mut warnings = data.gaps();
    let latest = intel::exploited().unwrap_or_else(|e| {
        warnings.push(format!("Exploited-bug list unavailable: {e}"));
        vec![]
    });
    let known: HashSet<&str> = latest.iter().map(|e| e.cve.as_str()).collect();
    let text = |v: &serde_json::Value, path: &str| v.pointer(path).and_then(|x| x.as_str()).unwrap_or("?").to_string();
    let mut findings: Vec<Finding> = data.vulnerabilities.items.iter().map(|v| {
        let cve = text(v, "/vulnerability/id");
        Finding {
            exploited: known.contains(cve.as_str()),
            severity: text(v, "/vulnerability/severity"),
            package: format!("{} {}", text(v, "/package/name"), text(v, "/package/version")),
            fix: text(v, "/vulnerability/scanner/condition"),
            odds: 0.0,
            cve,
        }
    }).collect();
    match intel::odds(&findings.iter().map(|f| f.cve.clone()).collect::<Vec<_>>()) {
        Ok(odds) => findings.iter_mut().for_each(|f| f.odds = *odds.get(&f.cve).unwrap_or(&0.0)),
        Err(e) => warnings.push(format!("Exploit odds unavailable: {e}")),
    }
    let rank = |s: &str| ["Critical", "High", "Medium", "Low"].iter().position(|l| *l == s).unwrap_or(4);
    findings.sort_by(|a, b| {
        b.exploited.cmp(&a.exploited)
            .then(rank(&a.severity).cmp(&rank(&b.severity)))
            .then(b.odds.total_cmp(&a.odds))
    });
    let reports = report::Size::ALL.iter().map(|s| (s.file(), report::build(&data, *s))).collect();
    Ok(Scan { findings, latest, reports, warnings })
}

fn prompt(f: &Finding) -> String {
    format!(
        "Help me fix this vulnerability on my computer.\nCVE: {}\nSeverity: {}\nSoftware: {}\nFix: {}\n\
         Actively exploited: {}\nGive the steps and commands, how to verify, and how to undo. \
         Ask before anything destructive.",
        f.cve, f.severity, f.package, f.fix, if f.exploited { "yes" } else { "not on CISA's list" }
    )
}

#[derive(PartialEq, Clone, Copy)]
enum Tab { Dashboard, Vulnerabilities, Latest, Setup }

struct App {
    tab: Tab,
    scan: Option<Scan>,
    saving: Option<Receiver<Result<(), String>>>,
    waiting: Option<Receiver<Result<Scan, String>>>,
    status: String,
    search: String,
    form: Config,
}

impl App {
    fn new() -> Self {
        let endpoint = |url: &str, user: &str| Endpoint { url: url.into(), username: user.into(), password: String::new() };
        let saved = config::load(&config::default_path());
        let tab = if saved.is_ok() { Tab::Dashboard } else { Tab::Setup };
        let form = saved.unwrap_or_else(|_| Config {
            verify_tls: false,
            max_docs: 5000,
            api: endpoint("https://localhost:55000", "wazuh-wui"),
            indexer: endpoint("https://localhost:9200", "admin"),
        });
        Self { tab, scan: None, saving: None, waiting: None, status: String::new(), search: String::new(), form }
    }

    fn start_scan(&mut self, ctx: &egui::Context) {
        let (send, receive) = channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = send.send(scan());
            ctx.request_repaint();
        });
        self.waiting = Some(receive);
        self.status = "Scanning Wazuh data...".into();
    }

    fn save_reports(&mut self) {
        let Some(scan) = &self.scan else { return };
        let folder: PathBuf = config::default_path().with_file_name("lisec-report");
        let result = std::fs::create_dir_all(&folder).map_err(|e| e.to_string()).and_then(|()| {
            scan.reports.iter().try_for_each(|(name, text)| config::write_private(&folder.join(name), text))
        });
        self.status = match result {
            Ok(()) => format!("Saved to {}", folder.display()),
            Err(e) => e,
        };
    }

    fn setup_tab(&mut self, ui: &mut egui::Ui) {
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

    fn dashboard(&self, ui: &mut egui::Ui) {
        let Some(scan) = &self.scan else {
            ui.label("Click Scan to load your data.");
            return;
        };
        let count = |level: &str| scan.findings.iter().filter(|f| f.severity == level).count();
        ui.horizontal(|ui| {
            let exploited = scan.findings.iter().filter(|f| f.exploited).count();
            for (label, n, color) in [
                ("Actively exploited", exploited, Color32::RED),
                ("Critical", count("Critical"), Color32::LIGHT_RED),
                ("High", count("High"), Color32::from_rgb(230, 140, 0)),
                ("Medium", count("Medium"), Color32::from_rgb(200, 170, 0)),
                ("Low", count("Low"), Color32::GRAY),
            ] {
                ui.group(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new(n.to_string()).size(32.0).color(color));
                        ui.label(label);
                    });
                });
            }
        });
        if !scan.warnings.is_empty() {
            ui.heading("Unknown (not proof of safety)");
            egui::ScrollArea::vertical().show(ui, |ui| scan.warnings.iter().for_each(|w| { ui.label(w); }));
        }
    }

    fn vulnerabilities(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Search");
            ui.text_edit_singleline(&mut self.search);
        });
        let Some(scan) = &self.scan else { return };
        let wanted = self.search.to_lowercase();
        let rows: Vec<&Finding> = scan.findings.iter()
            .filter(|f| format!("{} {} {}", f.cve, f.package, f.severity).to_lowercase().contains(&wanted))
            .collect();
        egui::ScrollArea::vertical().show_rows(ui, 24.0, rows.len(), |ui, range| {
            for f in &rows[range] {
                ui.horizontal(|ui| {
                    if ui.button("Copy AI prompt").clicked() {
                        ui.ctx().copy_text(prompt(f));
                    }
                    if f.exploited {
                        ui.colored_label(Color32::RED, "EXPLOITED");
                    }
                    ui.label(format!("{}  {}  {:.1}%  {}  |  {}", f.cve, f.severity, f.odds * 100.0, f.package, f.fix));
                });
            }
        });
    }

    fn latest(&self, ui: &mut egui::Ui) {
        ui.label("Newest bugs used in real attacks (source: CISA KEV).");
        let Some(scan) = &self.scan else { return };
        let mine: HashSet<&str> = scan.findings.iter().map(|f| f.cve.as_str()).collect();
        egui::ScrollArea::vertical().show(ui, |ui| {
            for e in scan.latest.iter().take(100) {
                if mine.contains(e.cve.as_str()) {
                    ui.colored_label(Color32::RED, "AFFECTS YOU");
                }
                ui.strong(format!("{}  {}  {}", e.added, e.cve, e.name));
                ui.label(&e.action);
                ui.separator();
            }
        });
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        if let Some(result) = self.waiting.as_ref().and_then(|r| r.try_recv().ok()) {
            self.waiting = None;
            match result {
                Ok(scan) => {
                    self.status = format!("Done: {} vulnerabilities.", scan.findings.len());
                    self.scan = Some(scan);
                }
                Err(e) => self.status = e,
            }
        }
        if let Some(result) = self.saving.as_ref().and_then(|r| r.try_recv().ok()) {
            self.saving = None;
            self.status = result.map_or_else(|e| e, |()| "Connected and saved.".into());
        }
        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("Lisec");
                for (tab, name) in [(Tab::Dashboard, "Dashboard"), (Tab::Vulnerabilities, "Vulnerabilities"), (Tab::Latest, "Latest"), (Tab::Setup, "Setup")] {
                    ui.selectable_value(&mut self.tab, tab, name);
                }
                if ui.add_enabled(self.waiting.is_none(), egui::Button::new("Scan")).clicked() {
                    self.start_scan(ctx);
                }
                if ui.add_enabled(self.scan.is_some(), egui::Button::new("Save reports")).clicked() {
                    self.save_reports();
                }
                if ui.add_enabled(self.scan.is_some(), egui::Button::new("Copy full AI prompt")).clicked() {
                    if let Some(scan) = &self.scan {
                        ctx.copy_text(scan.reports[0].1.clone());
                        self.status = "Copied the small report.".into();
                    }
                }
            });
        });
        egui::TopBottomPanel::bottom("status").show(ctx, |ui| ui.label(&self.status));
        egui::CentralPanel::default().show(ctx, |ui| match self.tab {
            Tab::Dashboard => self.dashboard(ui),
            Tab::Vulnerabilities => self.vulnerabilities(ui),
            Tab::Latest => self.latest(ui),
            Tab::Setup => self.setup_tab(ui),
        });
    }
}

fn main() -> eframe::Result {
    eframe::run_native("Lisec", eframe::NativeOptions::default(), Box::new(|_| Ok(Box::new(App::new()))))
}
