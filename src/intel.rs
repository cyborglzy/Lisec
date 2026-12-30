//! Public threat data: CISA's exploited-bug list (KEV) and FIRST's exploit odds (EPSS).
use crate::client::Res;
use serde_json::Value;
use std::{collections::HashMap, time::Duration};

const KEV: &str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

#[derive(Clone)]
pub struct Exploited {
    pub cve: String,
    pub added: String,
    pub name: String,
    pub action: String,
}

fn get(url: &str) -> Res<Value> {
    reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent("lisec")
        .build()
        .and_then(|c| c.get(url).send()?.error_for_status()?.json())
        .map_err(|e| e.to_string())
}

/// Every bug known to be used in real attacks, newest first.
pub fn exploited() -> Res<Vec<Exploited>> {
    let data = get(KEV)?;
    let text = |v: &Value, key: &str| v[key].as_str().unwrap_or("").to_string();
    let mut list: Vec<Exploited> = data["vulnerabilities"].as_array().ok_or("unexpected KEV format")?
        .iter()
        .map(|v| Exploited {
            cve: text(v, "cveID"),
            added: text(v, "dateAdded"),
            name: text(v, "vulnerabilityName"),
            action: text(v, "requiredAction"),
        })
        .collect();
    list.sort_by(|a, b| b.added.cmp(&a.added));
    Ok(list)
}

/// Chance (0 to 1) that each CVE is exploited in the next 30 days.
pub fn odds(cves: &[String]) -> Res<HashMap<String, f32>> {
    let mut found = HashMap::new();
    for group in cves.chunks(80) {
        let data = get(&format!("https://api.first.org/data/v1/epss?cve={}", group.join(",")))?;
        for row in data["data"].as_array().into_iter().flatten() {
            if let (Some(cve), Some(score)) = (row["cve"].as_str(), row["epss"].as_str()) {
                found.insert(cve.to_string(), score.parse().unwrap_or(0.0));
            }
        }
    }
    Ok(found)
}
