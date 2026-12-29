# 01: SSH brute force

**MITRE ATT&CK:** T1110 (Brute Force)
**Status:** not verified
**Rule:** [100100](../rules/local_ssh_rules.xml)

## Goal

Alert when one source IP repeatedly fails to log in over SSH.

## Simulate

Your own lab only. The VM needs an SSH server with password login enabled. Run from another machine and type a wrong password at each prompt:

```bash
for i in $(seq 1 10); do
  ssh -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 fakeuser@<vm-ip>
done
```

Finish within 120 seconds.

## Verify

In the dashboard, open Threat Hunting and search `rule.id:100100`. Also check built-in SSH rules such as 5710, 5712 and 5763, which may match the same events.

## Results

- Log sample (sanitized):
- Alerts seen (rule IDs):
- Screenshot:

## Response

1. Check whether any login from that IP succeeded.
2. Block the source IP.
3. Use SSH keys and disable password login.

## False positives

A user or script retrying an old password. Notes on tuning:
