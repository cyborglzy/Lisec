# Setup

Wazuh single-node on Docker, version 4.14.12.

## Requirements

- 4 CPU cores, 8 GB RAM, 50 GB disk
- Docker Engine, Docker Compose v2, Git
- A separate Linux VM (Ubuntu) to monitor

## 1. Kernel setting (Linux Docker host)

```bash
sudo sysctl -w vm.max_map_count=262144
echo "vm.max_map_count=262144" | sudo tee /etc/sysctl.d/99-wazuh.conf
```

## 2. Start Wazuh

Clone outside this repository.

```bash
git clone https://github.com/wazuh/wazuh-docker.git -b v4.14.12
cd wazuh-docker/single-node
docker compose -f generate-indexer-certs.yml run --rm generator
docker compose up -d
docker compose ps
```

Open `https://<docker-host-ip>`. A certificate warning is expected (self-signed).

## 3. Change default passwords

Do this before anyone else can reach the lab. Follow the official guide:
https://documentation.wazuh.com/current/deployment-options/docker/changing-default-password.html

Never expose ports 443, 9200 or 55000 to the internet.

## 4. Add the agent

In the dashboard, use **Deploy new agent**, run the generated commands on the Linux VM and confirm it shows **Active**. The VM needs to reach the manager on ports 1514 and 1515.

## 5. Load the custom rule

Set `REPO` to where you cloned this repository, then run from `wazuh-docker/single-node`:

```bash
REPO=~/wazuh-siem-lab
docker compose cp "$REPO/rules/local_ssh_rules.xml" wazuh.manager:/var/ossec/etc/rules/
docker compose exec wazuh.manager chown wazuh:wazuh /var/ossec/etc/rules/local_ssh_rules.xml
docker compose restart wazuh.manager
```
