# Lisec 1.0.1

Save what Wazuh found on your computer as reports an AI can read and help you fix. Lisec only reads; it changes nothing in Wazuh.

## Supported

- **Wazuh 5.0:** full reports, including vulnerabilities and configuration checks.
- **Elastic Security:** alerts only.
- **Splunk:** results of your search from the last 7 days.

## You need (for Wazuh)

- Windows with [Docker Desktop](https://www.docker.com/products/docker-desktop/) running Wazuh 5.0
- A Wazuh agent installed on the computer you want to check

## Set up

1. In Wazuh's `docker-compose.yml`, under `wazuh.indexer`, add:

   ```yaml
   ports:
     - "127.0.0.1:9200:9200"
   ```

2. Run `docker compose up -d`.
3. Download `lisec.exe` from [Releases](https://github.com/cyborglzy/Lisec/releases) and open it.
4. Enter your Wazuh logins and click **Connect**.
5. Click **Make reports**. The files appear in `lisec-report` in your home folder.

Give an AI `small.md` first; use `medium.md` or `full.md` if it can read more.

## Build it yourself

Needs [Git](https://git-scm.com), [Rust](https://rustup.rs) and Visual Studio's "Desktop development with C++".

```sh
cargo install --git https://github.com/cyborglzy/Lisec
```

## Privacy

- Your logins are saved as plain text in `lisec.toml` in your home folder. Never share it.
- Reports describe your computer. Read one before sharing it.
