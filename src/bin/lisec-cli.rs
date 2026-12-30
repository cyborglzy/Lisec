//! lisec-cli: turns Wazuh data into one report an AI can read.

use lisec::{client, collect, config, report, setup};
use client::Res;
use std::{env, path::PathBuf};

const HELP: &str = "lisec-cli         make the reports (first run also sets up)
lisec-cli setup   change logins
lisec-cli help    show this";

const FOLDER: &str = "lisec-report";

fn reports() -> Res<()> {
    let settings = config::default_path();
    if !settings.exists() {
        setup::run(&settings)?;
    }
    let cfg = config::load(&settings)?;
    let wazuh = setup::connect(&cfg)?;
    println!("Collecting...");
    let data = collect::run(&wazuh);

    std::fs::create_dir_all(FOLDER).map_err(|e| format!("{FOLDER}: {e}"))?;
    for size in report::Size::ALL {
        let text = report::build(&data, size);
        let path = PathBuf::from(FOLDER).join(size.file());
        config::write_private(&path, &text)?;
        println!("  {}  ({} KB)", path.display(), text.len().div_ceil(1000));
    }
    let gaps = data.gaps().len();
    if gaps > 0 {
        println!("Note: {gaps} data gap(s). They are listed at the top of each report.");
    }
    println!("Give an AI small.md first. Use medium.md or full.md if it can read more.");
    Ok(())
}

fn run() -> Res<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => reports(),
        ["setup"] => setup::run(&config::default_path()),
        ["help" | "-h" | "--help"] => {
            println!("{HELP}");
            Ok(())
        }
        _ => Err(format!("unknown command\n\n{HELP}")),
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
