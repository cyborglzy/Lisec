# Lisec 1.0.1

Desktop app for Windows: see your Wazuh vulnerabilities ranked by real-world risk, save AI-ready reports and copy fix prompts.

Download `lisec.exe` from Releases, or build it:

```sh
cargo install --git https://github.com/cyborglzy/wazuh-siem-lab --bin lisec
```

To get exploit odds, Lisec sends your CVE numbers to FIRST (api.first.org).

## Command line: lzuh 1.0.1

One command that turns Wazuh 5.0 data into reports an AI can read. It only reads; it changes nothing in Wazuh.

## Before you start

In Wazuh's `docker-compose.yml`, under `wazuh.indexer`, add this, then run `docker compose up -d`:

```yaml
ports:
  - "127.0.0.1:9200:9200"
```

## Install

Needs [Rust](https://rustup.rs) and a C compiler (Windows: "Desktop development with C++").

```sh
cargo install --git https://github.com/cyborglzy/wazuh-siem-lab
```

## Use

```sh
lzuh
```

The first run asks for your Wazuh logins. Every run writes three files to `lzuh-report/`:

| File | For |
|---|---|
| `small.md` | chat AIs, up to 30 KB |
| `medium.md` | longer chats, up to 150 KB |
| `full.md` | AI tools that can search files |

`lzuh setup` changes your logins. `lzuh help` shows the commands.

## Stay safe

Your logins are stored in `lzuh.toml` in your home folder. Reports describe your computers. Never upload either to GitHub, and read a report before sharing it: secret masking is not perfect.
