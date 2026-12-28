use serde::Deserialize;

#[derive(Deserialize)]
pub struct Endpoint {
    pub url: String,
    pub username: String,
    pub password: String,
}

#[derive(Deserialize)]
pub struct Config {
    pub api: Endpoint,
    pub indexer: Endpoint,
    #[serde(default)]
    pub verify_tls: bool,
    #[serde(default = "max_docs")]
    pub max_docs: usize,
}

fn max_docs() -> usize { 5000 }

pub const EXAMPLE: &str = r#"# Keep this file private. It holds passwords.
# false accepts self-signed certificates. Use only on localhost or a trusted network.
verify_tls = false
max_docs = 5000          # newest records read per data source

[api]                    # Wazuh server API
url = "https://localhost:55000"
username = "wazuh-wui"
password = "CHANGE_ME"

[indexer]                # Wazuh indexer
url = "https://localhost:9200"
username = "admin"
password = "CHANGE_ME"
"#;
