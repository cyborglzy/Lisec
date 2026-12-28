mod client;
mod config;
mod report;

use client::{Res, Wazuh};
use std::{env, fs, io::Write, time::{SystemTime, UNIX_EPOCH}};

const HELP: &str = "wazuh-report <command> [options]

  init      create wazuh-report.toml
  check     test both connections
  collect   write the report

  -c <file>  config file (default wazuh-report.toml)
  -o <file>  report file (default wazuh-report.md)";

fn new_private_file(path: &str, new_only: bool) -> Res<fs::File> {
    let mut o = fs::OpenOptions::new();
    o.write(true).create(true).truncate(true).create_new(new_only);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path).map_err(|e| format!("{path}: {e}"))
}

fn run() -> Res<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    let opt = |flag: &str, default: &str| {
        args.iter().position(|a| a == flag)
            .and_then(|i| args.get(i + 1).cloned())
            .unwrap_or_else(|| default.into())
    };
    let cfg_path = opt("-c", "wazuh-report.toml");
    let command = args.first().map(String::as_str).unwrap_or("");

    if command == "init" {
        new_private_file(&cfg_path, true)?.write_all(config::EXAMPLE.as_bytes()).map_err(|e| e.to_string())?;
        println!("Created {cfg_path}. Put your passwords in it.");
        return Ok(());
    }
    if command != "check" && command != "collect" {
        println!("{HELP}");
        return Ok(());
    }

    let text = fs::read_to_string(&cfg_path).map_err(|e| format!("{cfg_path}: {e}. Run: wazuh-report init"))?;
    let cfg: config::Config = toml::from_str(&text).map_err(|e| format!("{cfg_path}: {}", e.message()))?;
    let mut w = Wazuh::new(&cfg)?;
    w.login().map_err(|e| format!("server API: {e}"))?;
    w.ping_indexer().map_err(|e| format!("indexer: {e}"))?;
    println!("Connected to server API and indexer.");

    if command == "collect" {
        let stamp = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let out = opt("-o", "wazuh-report.md");
        let text = report::build(&w, stamp);
        new_private_file(&out, false)?.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
        println!("Report written to {out}");
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
