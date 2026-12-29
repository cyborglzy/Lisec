# wazuh-report

A read-only command-line tool that collects data from **Wazuh 5.0** into a single Markdown report, structured so an AI assistant can help you fix the findings.

Written in Rust, with a small C module that masks secrets.

> **Status:** early version. Tested against a mock server only, not yet against a live Wazuh deployment or on Windows.

## What the report contains

- Instructions for the AI on fix order and safety
- Alerts, severity counts, and log data
- Vulnerabilities, configuration checks, file integrity, and Windows registry
- System inventory: OS, hardware, packages, processes, services, users, ports, network
- Rules, decoders, agent status, manager health, logs, and configuration
- Topic sections (MITRE ATT&CK, authentication, Sysmon, firewall, cloud and more), matched by keyword

Sections that could not be collected are marked, so missing data is not mistaken for a clean result.

## Requirements

- Wazuh 5.0 (server API and indexer)
- [Rust](https://rustup.rs) 1.85 or newer
- A C compiler. On Windows, install the "Desktop development with C++" build tools.

## Setup

### 1. Expose the indexer locally

The single-node Docker setup does not publish port 9200 by default. In `docker-compose.yml`, add this under `wazuh.indexer`:

```yaml
ports:
  - "127.0.0.1:9200:9200"
```

Then apply it:

```sh
docker compose up -d
```

### 2. Install

```sh
git clone https://github.com/cyborglzy/wazuh-siem-lab
cd wazuh-siem-lab
cargo install --path .
```

### 3. Configure

```sh
wazuh-report init
```

This creates `wazuh-report.toml`. Fill in your details:

| Setting | Meaning | Default |
|---|---|---|
| `[api] url`, `username`, `password` | Wazuh server API | `https://localhost:55000` |
| `[indexer] url`, `username`, `password` | Wazuh indexer | `https://localhost:9200` |
| `verify_tls` | Check TLS certificates | `false` |
| `max_docs` | Newest records read per data source | `5000` |

## Usage

```sh
wazuh-report check      # test both connections
wazuh-report collect    # write wazuh-report.md
```

| Option | Meaning |
|---|---|
| `-c <file>` | Use a different config file |
| `-o <file>` | Use a different report file name |

## Security

- The tool does not start scans or change anything in Wazuh.
- `wazuh-report.toml` holds passwords. Never commit it.
- `verify_tls = false` accepts self-signed certificates. Use it only on localhost or a trusted network.
- The report describes your machines in detail. Secret masking is best-effort, so review the report before sharing it.
- Log data is untrusted. Review any command an AI suggests before running it.

## Limitations

- Each data source is capped at `max_docs` records.
- Topic sections are keyword matches and show the first 100 results.
- Some data source names may differ between installations. Those sections are marked in the report.
