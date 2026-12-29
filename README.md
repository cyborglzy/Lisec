# lzuh 1.0.1

Turns Wazuh 5.0 data into one small report that an AI can read. Read-only.

## Setup

In Wazuh `docker-compose.yml`, under `wazuh.indexer`, add this and run `docker compose up -d`:

```yaml
ports:
  - "127.0.0.1:9200:9200"
```

Install [Rust](https://rustup.rs) and a C compiler (Windows: "Desktop development with C++"). Then:

```sh
git clone https://github.com/cyborglzy/wazuh-siem-lab
cd wazuh-siem-lab
cargo install --path .
```

## Use

```sh
lzuh init      # make lzuh.toml, then add your passwords
lzuh check     # test link
lzuh collect   # make wazuh_reports.md
```

| Flag | Does |
|---|---|
| `-o <file>` | report name |
| `-c <file>` | config file |

## Note

Never upload `lzuh.toml` or reports. Secret masking is not perfect, so check a report before sharing it.
