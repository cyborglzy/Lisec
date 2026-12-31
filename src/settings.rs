//! The saved Wazuh logins (in the home folder) and private file writing.
use crate::wazuh::client::{Res, Wazuh};
use serde::{Deserialize, Serialize};
use std::{env, fs, io::Write, path::PathBuf};

#[derive(Serialize, Deserialize)]
pub struct Endpoint {
    pub url: String,
    pub username: String,
    pub password: String,
}

#[derive(Serialize, Deserialize)]
pub struct Config {
    /// false accepts a self-signed certificate. Setup uses false only for this computer.
    pub verify_tls: bool,
    /// Newest alerts and logs to read. Vulnerabilities and checks are always read in full.
    pub max_docs: usize,
    pub api: Endpoint,
    pub indexer: Endpoint,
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
