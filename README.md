# RemMap Wazuh Detection Pack & MISP Threat-Intelligence Galaxy

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

High-signal, zero-padding **Wazuh SIEM custom rules & decoders** paired with a **MISP Galaxy 2.0 TTP pack** covering modern AI agent/MCP, CI/CD supply chain, container/Kubernetes, and DNS/BGP/router security.

## Contents

### Wazuh Custom Rules (`rules/`, Custom IDs `100500`–`100567`)
- `rules/0950-remmap-ai-agent-mcp.xml` (10 rules, `100500`–`100509`): MCP pipe-to-shell, credential store access, prompt injection/approval bypass, base64 shell payloads, outbound exfiltration, path traversal, unpinned `npx -y`, unauthorized tool calls, and `0.0.0.0` wildcard binding.
- `rules/0951-remmap-cicd-supply-chain.xml` (9 rules, `100520`–`100528`): CI runner pipe-to-shell, secret exfiltration, unpinned `@main`/`@master` actions, `pull_request_target` fork head checkout, suspicious `preinstall`/`postinstall` hooks, runner registration, forced workflow edits, unsigned image pushes, and webhook exfiltration sinks.
- `rules/0952-remmap-container-k8s.xml` (9 rules, `100540`–`100548`): Privileged containers, Docker/containerd socket mounts, `nsenter`/`chroot /host` escapes, Kubernetes service account token reads, interactive `kubectl exec`, `cluster-admin` RBAC bindings, high-risk Linux capabilities, `:latest` image pulls, and host `/` mounts.
- `rules/0953-remmap-network-dns-bgp.xml` (8 rules, `100560`–`100567`): DNSSEC validation failures, DNS tunneling, unauthorized AXFR/IXFR zone transfers, BGP RPKI ROV invalid prefixes, BGP NOTIFICATION/max-prefix resets, OSPF adjacency drops/auth mismatches, router config commits, and cleartext Telnet/SNMPv1/v2c.

### Wazuh Custom Decoders (`decoders/`)
- `decoders/0950-remmap-mcp-decoder.xml`: Structured JSON MCP & AI agent audit log decoder (`JSON_Decoder`).
- `decoders/0951-remmap-mcp-syslog-decoder.xml`: Syslog-formatted MCP audit log decoder.

### MISP Galaxy 2.0 Pack (`misp/`)
- `misp/remmap-ai-security-galaxy.json`
- `misp/remmap-ai-security-cluster.json` (12 MITRE ATT&CK-mapped TTP/pattern clusters, zero fabricated IOCs)

## Installation

### Wazuh Manager
```bash
sudo cp decoders/*.xml /var/ossec/etc/decoders/
sudo cp rules/*.xml /var/ossec/etc/rules/
sudo chown root:wazuh /var/ossec/etc/decoders/095*.xml /var/ossec/etc/rules/095*.xml
sudo chmod 640 /var/ossec/etc/decoders/095*.xml /var/ossec/etc/rules/095*.xml
sudo systemctl restart wazuh-manager
```

### MISP Galaxy
Copy `misp/remmap-ai-security-galaxy.json` to `app/files/misp-galaxy/galaxies/` and `misp/remmap-ai-security-cluster.json` to `app/files/misp-galaxy/clusters/`, then run MISP's galaxy update command.

## Local Validation & Testing

```bash
python3 scripts/validate_pack.py
python3 -m unittest discover -s tests -v
```

## Links

- Website & Tool Catalog: [https://remmap.com/tools](https://remmap.com/tools)
- Contact: [contact@remmap.com](mailto:contact@remmap.com)
- License: [MIT](LICENSE)
