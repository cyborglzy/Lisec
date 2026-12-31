//! Loads Wazuh data, adds public threat data and ranks it.
use lisec::intel::{self, Exploited};
use lisec::{collect, config, report, setup};
use std::collections::HashSet;

pub struct Finding {
    pub cve: String,
    pub severity: String,
    pub package: String,
    pub fix: String,
    pub exploited: bool,
    pub odds: Option<f32>,
}

pub struct Scan {
    pub findings: Vec<Finding>,
    pub latest: Vec<Exploited>,
    pub reports: Vec<(&'static str, String)>,
    pub warnings: Vec<String>,
}

pub fn run() -> Result<Scan, String> {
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
            odds: None,
            cve,
        }
    }).collect();
    match intel::odds(&findings.iter().map(|f| f.cve.clone()).collect::<Vec<_>>()) {
        Ok(odds) => findings.iter_mut().for_each(|f| f.odds = odds.get(&f.cve).copied()),
        Err(e) => warnings.push(format!("Exploit odds unavailable: {e}")),
    }
    let rank = |s: &str| ["Critical", "High", "Medium", "Low"].iter().position(|l| *l == s).unwrap_or(4);
    findings.sort_by(|a, b| {
        b.exploited.cmp(&a.exploited)
            .then(rank(&a.severity).cmp(&rank(&b.severity)))
            .then(b.odds.unwrap_or(0.0).total_cmp(&a.odds.unwrap_or(0.0)))
    });
    let reports = report::Size::ALL.iter().map(|s| (s.file(), report::build(&data, *s))).collect();
    Ok(Scan { findings, latest, reports, warnings })
}

pub fn prompt(f: &Finding) -> String {
    format!(
        "Help me fix this vulnerability on my computer.\nCVE: {}\nSeverity: {}\nSoftware: {}\nFix: {}\n\
         Actively exploited: {}\nGive the steps and commands, how to verify, and how to undo. \
         Ask before anything destructive.",
        f.cve, f.severity, f.package, f.fix, if f.exploited { "yes" } else { "not on CISA's list" }
    )
}
