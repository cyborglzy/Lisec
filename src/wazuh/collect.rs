//! Reads everything from Wazuh once. The reports are built from this.
use crate::wazuh::client::{Docs, Wazuh};
use serde_json::Value;

/// (title, index pattern). The order is the order in the reports.
const SOURCES: &[(&str, &str)] = &[
    ("File integrity", "wazuh-states-fim-files*"),
    ("Windows registry", "wazuh-states-fim-registry*"),
    ("Operating system", "wazuh-states-inventory-system*"),
    ("Hardware", "wazuh-states-inventory-hardware*"),
    ("Open ports", "wazuh-states-inventory-ports*"),
    ("Users", "wazuh-states-inventory-users*"),
    ("Groups", "wazuh-states-inventory-groups*"),
    ("Services", "wazuh-states-inventory-services*"),
    ("Processes", "wazuh-states-inventory-processes*"),
    ("Packages", "wazuh-states-inventory-packages*"),
    ("Hotfixes", "wazuh-states-inventory-hotfixes*"),
    ("Browser extensions", "wazuh-states-inventory-browser-extensions*"),
    ("Network interfaces", "wazuh-states-inventory-interfaces*"),
    ("IP addresses", "wazuh-states-inventory-networks*"),
    ("Routes", "wazuh-states-inventory-protocols*"),
    ("Log data", "wazuh-events-v5-*"),
];

pub struct Data {
    pub vulnerabilities: Docs,
    pub alerts: Docs,
    pub checks: Docs,
    pub sources: Vec<(&'static str, Docs)>,
    /// Server API answers: (title, answer or error).
    pub server: Vec<(String, Result<Value, String>)>,
}

pub fn run(w: &Wazuh) -> Data {
    // Server API first: its login token expires, and the searches can take long.
    let get = |title: &str, path: &str| (title.to_string(), w.api(path).map(|v| v["data"].clone()));
    let mut server = vec![
        get("Agent status", "/agents?limit=10000"),
        get("Manager health", "/cluster/healthcheck"),
    ];
    let nodes = get("Manager nodes", "/cluster/nodes");
    match nodes.1.as_ref().ok().and_then(|v| v["affected_items"].as_array()) {
        Some(list) => {
            for node in list.iter().filter_map(|n| n["name"].as_str()) {
                server.push(get("Manager logs", &format!("/cluster/{node}/logs?limit=50")));
                server.push(get("Configuration", &format!("/cluster/{node}/configuration")));
            }
        }
        None => server.push(nodes),
    }
    let max = w.max_docs();
    let vulnerabilities = w.search("wazuh-states-vulnerabilities*", usize::MAX);
    let alerts = w.search("wazuh-findings-v5-*", max);
    let checks = w.search("wazuh-states-sca*", usize::MAX);
    let sources = SOURCES.iter().map(|(title, pattern)| (*title, w.search(pattern, max))).collect();

    Data { vulnerabilities, alerts, checks, sources, server }
}

impl Data {
    /// Names of everything that is unknown, so no AI reads a gap as "safe".
    pub fn gaps(&self) -> Vec<String> {
        let main = [("Vulnerabilities", &self.vulnerabilities), ("Alerts", &self.alerts), ("Checks", &self.checks)];
        let mut gaps: Vec<String> = main.into_iter()
            .chain(self.sources.iter().map(|(t, d)| (*t, d)))
            .filter_map(|(title, d)| {
                if d.error.is_some() {
                    Some(format!("{title}: collection failed"))
                } else if d.missing {
                    Some(format!("{title}: no data source"))
                } else if (d.items.len() as u64) < d.total {
                    Some(format!("{title}: only {} of {} read", d.items.len(), d.total))
                } else {
                    None
                }
            })
            .collect();
        gaps.extend(self.server.iter().filter(|(_, r)| r.is_err()).map(|(t, _)| format!("{t}: collection failed")));
        gaps
    }
}
