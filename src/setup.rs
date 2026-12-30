//! Asks for the logins and checks that they work.
use crate::client::{Res, Wazuh};
use crate::config::{write_private, Config, Endpoint};
use std::{io::Write, path::PathBuf};

fn is_local(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
}

fn ask(label: &str, default: &str) -> Res<String> {
    print!("{label} [{default}]: ");
    std::io::stdout().flush().map_err(|e| e.to_string())?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).map_err(|e| e.to_string())?;
    let line = line.trim();
    Ok(if line.is_empty() { default } else { line }.to_string())
}

fn endpoint(name: &str, url: &str, user: &str) -> Res<Endpoint> {
    Ok(Endpoint {
        url: url.to_string(),
        username: ask(&format!("{name} username"), user)?,
        password: rpassword::prompt_password(format!("{name} password (hidden): ")).map_err(|e| e.to_string())?,
    })
}

/// Logs in to both Wazuh services, with a hint if one fails.
pub fn connect(cfg: &Config) -> Res<Wazuh<'_>> {
    let mut wazuh = Wazuh::new(cfg)?;
    wazuh.login()
        .map_err(|e| format!("Wazuh API: {e}\nIs Wazuh running? Wrong password? Run: lzuh setup"))?;
    wazuh.ping_indexer().map_err(|e| {
        format!("Wazuh indexer: {e}\nWrong password? Run: lzuh setup\nPort closed? Add \"127.0.0.1:9200:9200\" under wazuh.indexer ports.")
    })?;
    Ok(wazuh)
}

/// Asks for the logins and saves them only if they work.
pub fn run(path: &PathBuf) -> Res<()> {
    println!("Setup. Press Enter to keep the value in [brackets].\n");
    let host = ask("Wazuh computer", "localhost")?;
    let cfg = Config {
        // Passwords must not go to another computer without a certificate check.
        verify_tls: !is_local(&host),
        max_docs: 5000,
        api: endpoint("Wazuh API", &format!("https://{host}:55000"), "wazuh-wui")?,
        indexer: endpoint("Wazuh indexer", &format!("https://{host}:9200"), "admin")?,
    };
    connect(&cfg)?;
    write_private(path, &toml::to_string(&cfg).map_err(|e| e.to_string())?)?;
    println!("Connected. Saved {}\n", path.display());
    Ok(())
}
