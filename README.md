# wazuh-siem-lab

Hands-on Wazuh SIEM lab for threat detection, custom rules and incident response.

> **Status:** work in progress. The first detection has not been verified yet.

## Architecture

```mermaid
flowchart LR
  T[Test machine] -->|failed SSH logins| A[Linux VM + Wazuh agent]
  A -->|1514/tcp| M[Wazuh manager]
  M --> I[Wazuh indexer]
  I --> D[Wazuh dashboard]
```

## Contents

| Path | What it holds |
|---|---|
| [docs/setup.md](docs/setup.md) | Install steps |
| [docs/troubleshooting.md](docs/troubleshooting.md) | Common errors |
| [rules/](rules/) | Custom detection rules |
| [configs/](configs/) | Sanitized config snippets |
| [detections/](detections/) | One write-up per detection |
| [screenshots/](screenshots/) | Evidence |

## Detections

| # | Detection | MITRE ATT&CK | Status |
|---|---|---|---|
| 01 | [SSH brute force](detections/01-ssh-bruteforce.md) | T1110 | Not verified |

## Roadmap

- [ ] Verify SSH brute force detection
- [ ] Add active response
- [ ] Ingest AWS CloudTrail
- [ ] Record setup video

## Disclaimer

Run the attack steps only against systems you own.
