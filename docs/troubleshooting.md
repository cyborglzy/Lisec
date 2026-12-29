# Troubleshooting

| Symptom | Check |
|---|---|
| Indexer keeps restarting | `sysctl vm.max_map_count` is at least 262144; free RAM and disk |
| Dashboard not ready | Wait a few minutes, then `docker compose logs wazuh.indexer` |
| Agent not Active | Ports 1514 and 1515; `sudo tail /var/ossec/logs/ossec.log` on the VM |
| No SSH alerts | SSH server installed on the VM; see `configs/` |
| Custom rule not firing | `docker compose logs wazuh.manager` for rule errors |

## Errors I hit

<!-- Add the error, the cause and the fix as you go. -->
