# Lisec 1.0.1

See the security problems Wazuh found on your computer, the most dangerous first, and get help from an AI to fix them. Lisec only reads; it changes nothing in Wazuh.

## You need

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
4. On the **Setup** tab, enter your Wazuh logins and click **Test and save**.
5. Click **Scan**.

## What you can do

| Button or tab | What you get |
|---|---|
| Dashboard | how many problems, by how serious |
| Vulnerabilities | the list, with **Copy AI prompt** on each |
| Latest | newest bugs used in real attacks |
| Save reports | three files for an AI, in `lisec-report` in your home folder |
| Copy full AI prompt | paste it into ChatGPT or another AI |

## Build it yourself

Needs [Git](https://git-scm.com), [Rust](https://rustup.rs) and Visual Studio's "Desktop development with C++".

```sh
cargo install --git https://github.com/cyborglzy/Lisec
```

This installs `lisec` (the app) and `lisec-cli` (the same reports from a terminal).

## Privacy

- Your logins are saved as plain text in `lisec.toml` in your home folder. Never share it.
- To rank bugs, Lisec sends their CVE numbers to [FIRST](https://www.first.org/epss/).
- Reports describe your computer. Read one before sharing it.
