# wazuh-report

Read-only CLI that collects Wazuh 5.0 data into one Markdown file for AI-assisted fixing.

## 1. Open the indexer to this computer only
In your Wazuh `docker-compose.yml`, under `wazuh.indexer`, add:

    ports:
      - "127.0.0.1:9200:9200"

Then run `docker compose up -d`.

## 2. Install
Needs [Rust](https://rustup.rs). On Windows also install the "Desktop development with C++" build tools.

    git clone https://github.com/YOUR_NAME/wazuh-report
    cd wazuh-report
    cargo install --path .

## 3. Use

    wazuh-report init       # then edit wazuh-report.toml
    wazuh-report check
    wazuh-report collect

The report holds sensitive data about your machines. Passwords and tokens are masked on a
best-effort basis only, so read it before sharing it with an online AI.
