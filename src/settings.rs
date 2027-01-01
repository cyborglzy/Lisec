//! The saved SIEM logins (in the home folder) and private file writing.
use crate::wazuh::client::{Res, Wazuh};
use serde::{Deserialize, Serialize};
use std::{env, fs, io::Write, path::PathBuf};

#[derive(Serialize, Deserialize)]
pub struct Endpoint {
    pub url: String,
    pub username: String,
    pub password: String,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Default)]
pub enum Siem {
    #[default]
    Wazuh,
    Elastic,
    Splunk,
}

impl Siem {
    pub const ALL: [Siem; 3] = [Siem::Wazuh, Siem::Elastic, Siem::Splunk];

    pub fn name(self) -> &'static str {
        match self {
            Siem::Wazuh => "Wazuh",
            Siem::Elastic => "Elastic",
            Siem::Splunk => "Splunk",
        }
    }
}

fn endpoint(url: &str, username: &str) -> Endpoint {
    Endpoint { url: url.into(), username: username.into(), password: String::new() }
}

fn elastic() -> Endpoint { endpoint("https://localhost:9200", "elastic") }
fn splunk() -> Endpoint { endpoint("https://localhost:8089", "admin") }
fn splunk_search() -> String { "index=main (error OR failed OR denied)".into() }

impl Default for Config {
    fn default() -> Self {
        Config {
            siem: Siem::Wazuh,
            verify_tls: false,
            max_docs: 5000,
            splunk_search: splunk_search(),
            api: endpoint("https://localhost:55000", "wazuh-wui"),
            indexer: endpoint("https://localhost:9200", "admin"),
            elastic: elastic(),
            splunk: splunk(),
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct Config {
    /// Which product the reports come from.
    #[serde(default)]
    pub siem: Siem,
    /// false accepts a self-signed certificate. Setup uses false only for this computer.
    pub verify_tls: bool,
    /// Newest alerts and logs to read. Vulnerabilities and checks are always read in full.
    pub max_docs: usize,
    #[serde(default = "splunk_search")]
    pub splunk_search: String,
    pub api: Endpoint,
    pub indexer: Endpoint,
    #[serde(default = "elastic")]
    pub elastic: Endpoint,
    #[serde(default = "splunk")]
    pub splunk: Endpoint,
}

pub fn default_path() -> PathBuf {
    let home = env::var_os("USERPROFILE").or_else(|| env::var_os("HOME"));
    PathBuf::from(home.unwrap_or_default()).join("lisec.toml")
}

pub fn load(path: &PathBuf) -> Res<Config> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    toml::from_str(&text).map_err(|e| format!("{}: {}", path.display(), e.message()))
}

/// Writes a file that only the owner can read (on Unix).
pub fn write_private(path: &PathBuf, text: &str) -> Res<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .map_err(|e| format!("{}: {e}", path.display()))
}

impl Config {
    /// The addresses the chosen product uses.
    pub fn addresses(&self) -> Vec<&str> {
        match self.siem {
            Siem::Wazuh => vec![&self.api.url, &self.indexer.url],
            Siem::Elastic => vec![&self.elastic.url],
            Siem::Splunk => vec![&self.splunk.url],
        }
    }
}

/// True if an address stays on this computer.
pub fn is_local(url: &str) -> bool {
    let rest = url.trim_start_matches("https://");
    let host = rest.split(['/', ':']).next().unwrap_or_default();
    matches!(host, "localhost" | "127.0.0.1")
}

/// Logs in to both Wazuh services, with a hint if one fails.
pub fn connect(cfg: &Config) -> Res<Wazuh<'_>> {
    let mut wazuh = Wazuh::new(cfg)?;
    wazuh.login().map_err(|e| format!("Wazuh API failed. Is Wazuh running? Is the password right?\n{e}"))?;
    wazuh.ping_indexer().map_err(|e| format!("Wazuh indexer failed. Check the password and port 9200.\n{e}"))?;
    Ok(wazuh)
}

#[cfg(test)]
mod tests {
    use super::is_local;

    #[test]
    fn only_this_computer_is_local() {
        assert!(is_local("https://localhost:55000"));
        assert!(!is_local("https://localhost.example.com:55000"));
        assert!(!is_local("https://192.168.1.5:9200"));
    }
}
