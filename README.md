# RemMap Wazuh Detection Pack & MISP Threat-Intelligence Galaxy

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

High-signal, zero-padding **Wazuh SIEM custom rules & decoders** paired with a **MISP Galaxy 2.0 TTP pack** covering AI agent/MCP, CI/CD supply chain, container/Kubernetes, DNS/BGP/router security, Zeek AI and network notices, cloud IAM escalation, network-device syslog, and Kubernetes audit events.

## Contents

**v0.2.0 totals:** 90 Wazuh rules, 12 decoders, 25 MISP Galaxy clusters.

**Current totals:** 240 Wazuh rules, 12 decoders, 25 MISP Galaxy clusters.

### Wazuh Custom Rules (`rules/`, Custom IDs `100500`–`100851`)

Baseline rules from v0.1.0 (`100500`–`100567`, 36 rules):

- `rules/0950-remmap-ai-agent-mcp.xml` (10 rules, `100500`–`100509`): MCP pipe-to-shell, credential store access, prompt injection/approval bypass, base64 shell payloads, outbound exfiltration, path traversal, unpinned `npx -y`, unauthorized tool calls, and `0.0.0.0` wildcard binding.
- `rules/0951-remmap-cicd-supply-chain.xml` (9 rules, `100520`–`100528`): CI runner pipe-to-shell, secret exfiltration, unpinned `@main`/`@master` actions, `pull_request_target` fork head checkout, suspicious `preinstall`/`postinstall` hooks, runner registration, forced workflow edits, unsigned image pushes, and webhook exfiltration sinks.
- `rules/0952-remmap-container-k8s.xml` (9 rules, `100540`–`100548`): Privileged containers, Docker/containerd socket mounts, `nsenter`/`chroot /host` escapes, Kubernetes service account token reads, interactive `kubectl exec`, `cluster-admin` RBAC bindings, high-risk Linux capabilities, `:latest` image pulls, and host `/` mounts. Rules `100540` and `100545` skip Kubernetes `audit.k8s.io` JSON so those events are alerted once by the audit rules below.
- `rules/0953-remmap-network-dns-bgp.xml` (8 rules, `100560`–`100567`): DNSSEC validation failures, DNS tunneling, unauthorized AXFR/IXFR zone transfers, BGP RPKI ROV invalid prefixes, BGP NOTIFICATION/max-prefix resets, OSPF adjacency drops/auth mismatches, router config commits, and cleartext Telnet/SNMPv1/v2c.

Rules added in v0.2.0 (`100600`–`100685`, 54 rules):

- `rules/0954-remmap-zeek-ai-network.xml` (22 rules, `100600`–`100625`): Zeek `notice.log` detections from [remmap-zeek-ai-security](https://github.com/remmapai/remmap-zeek-ai-security) for `RemMap::MCP_Unencrypted_HTTP`, `RemMap::MCP_External_Endpoint`, `RemMap::A2A_External_Discovery`, `RemMap::A2A_Unencrypted_Task`, `RemMap::Shadow_AI_Egress`, `RemMap::Shadow_AI_Burst_Egress`, `RemMap::DNS_High_Entropy_Label`, `RemMap::DNS_TXT_Tunnel_Burst`, `RemMap::DNS_Subdomain_Cardinality_Spike`, `RemMap::DNS_Unauthorized_DoH`, `RemMap::Net_Unexpected_BGP_Peer`, `RemMap::Net_Plaintext_SNMP`, `RemMap::Net_Telnet_Management`, `RemMap::Cloud_IMDSv1_Credential_Access`, and `RemMap::Cred_Plaintext_API_Key_HTTP`, plus JSON records from `remmap_ai_protocol.log` and unapproved `remmap_llm_egress.log` egress. Notice rules match both JSON and TSV notice lines.
- `rules/0955-remmap-cloud-iam.xml` (14 rules, `100630`–`100647`): AWS CloudTrail `UpdateAssumeRolePolicy`, `AdministratorAccess` attachment, inline wildcard/admin policies, root or named-user `CreateAccessKey`, `StopLogging`, and `DeleteTrail`; Google Cloud `SetIamPolicy` granting `roles/owner` and `CreateServiceAccountKey`; Azure Owner role assignment and federated identity credential writes.
- `rules/0956-remmap-netinfra-syslog.xml` (12 rules, `100660`–`100671`): Cisco IOS/NX-OS, Arista EOS, Juniper Junos, and FRRouting syslog for BGP adjacency drops (`%BGP-5-ADJCHANGE`, `RPD_BGP_NEIGHBOR_STATE_CHANGED`), BGP authentication failures, OSPF authentication failures and adjacency drops, SNMP community changes, privilege-15 / super-user creation, remote copies of the running configuration, and AAA or cleartext-management weakening.
- `rules/0957-remmap-kubernetes-audit.xml` (6 rules, `100680`–`100685`): Kubernetes audit events for `cluster-admin` `ClusterRoleBinding` creation or modification, privileged pods, `hostPath` pods, `pods/exec` in `kube-system`, and deletion of `ValidatingWebhookConfiguration` or `MutatingWebhookConfiguration`. Denied requests (HTTP 4xx/5xx) are excluded.

Rule ID ranges:

| Range | Family | Rules |
| --- | --- | --- |
| `100500`–`100509` | AI agent & MCP | 10 |
| `100520`–`100528` | CI/CD supply chain | 9 |
| `100540`–`100548` | Container & Kubernetes | 9 |
| `100560`–`100567` | DNS, BGP, OSPF, router | 8 |
| `100600`–`100625` | Zeek AI & network security | 22 |
| `100630`–`100647` | Cloud IAM escalation & persistence | 14 |
| `100660`–`100671` | Network infrastructure syslog | 12 |
| `100680`–`100685` | Kubernetes audit | 6 |
| `100700`–`100851` | Agent security findings, threat-feed tool calls, and AOF activity | 150 |

Additional rules in `rules/0958-remmap-agent-security.xml` cover MCP001, MCP032, MCP033, and A2A025–A2A029 findings from RemMap JSONL, OCSF, ECS, and normalized SARIF events, corresponding RemMap Zeek notices, risky MCP tool calls described by CVE-2026-162819 and CVE-2026-162835, ARTEX-family User-Agents, and Zeek agentic offensive framework notices.

### Additional ARTEX User-Agent Rules

| Rule | Signal | Wazuh level |
| --- | --- | --- |
| `100715` | Self-declared `ARTEX-Assessment/1.0` User-Agent | 3 |
| `100716` | `artex-i<digits>` inside a Mozilla browser User-Agent | 7 |
| `100717` | `artex-fc-http/1.0` or `artex-chain-dial/1.0` | 10 |
| `100718` | Either Docker-related User-Agent sent to Docker API port 2375 or 2376 | 12 |

Treat `ARTEX-Assessment/1.0` as a claim to check, not proof of authorization. All of these indicators are investigative leads. Authorized assessments and replayed indicators can cause false positives.

Sources: <https://threatlandscape.io/blog/artex-v0-7-3-replayable-proof-decoy-detection-defender-guide>, <https://reliaquest.com/threat-research/threat-report/why-ai-pen-testing-tool-artex-leaves-a-huntable-naming-pattern/>, <https://jamesbrine.com.au/intel/artex/>, <https://github.com/BaaRai/ARTEX/releases/tag/v0.7.3>.

### Wazuh Custom Decoders (`decoders/`, 12 decoders)

- `decoders/0950-remmap-mcp-decoder.xml`: Structured JSON MCP & AI agent audit log decoder (`JSON_Decoder`).
- `decoders/0951-remmap-mcp-syslog-decoder.xml`: Syslog-formatted MCP audit log decoder.
- `decoders/0952-remmap-zeek-notice-json-decoder.xml`: Zeek `notice.log` JSON records whose `note` starts with `RemMap::`.
- `decoders/0953-remmap-zeek-ai-protocol-json-decoder.xml`: Zeek `remmap_ai_protocol.log` JSON records.
- `decoders/0954-remmap-zeek-llm-egress-json-decoder.xml`: Zeek `remmap_llm_egress.log` JSON records.
- `decoders/0955-remmap-cloudtrail-json-decoder.xml`: AWS CloudTrail JSON records.
- `decoders/0956-remmap-gcp-audit-json-decoder.xml`: Google Cloud Audit Log JSON entries.
- `decoders/0957-remmap-azure-activity-json-decoder.xml`: Azure Activity Log and directory audit JSON records.
- `decoders/0958-remmap-k8s-audit-json-decoder.xml`: Kubernetes `audit.k8s.io` JSON events.
- `decoders/0959-remmap-netinfra-syslog-decoder.xml`: Three decoders for Cisco/Arista, Junos, and FRRouting syslog.

Enable Zeek JSON output (`redef LogAscii::use_json = T;`) when shipping `notice.log`, `remmap_ai_protocol.log`, and `remmap_llm_egress.log` to Wazuh. Notice-name rules also match default TSV notice lines.

### MISP Galaxy 2.0 Pack (`misp/`, 25 clusters)

- `misp/remmap-ai-security-galaxy.json`
- `misp/remmap-ai-security-cluster.json` (25 MITRE ATT&CK-mapped TTP/pattern clusters, zero fabricated IOCs)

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

## Using with flagship remmap 0.28.4

Flagship [remmap](https://github.com/remmapai/remmap) v0.28.4 provides 942 built-in rules across 11 modules. It covers AI security and AI optimization, including Deterministic Workload Offloading (`remmap optimize`), and can sync live rulepacks with `remmap rules sync`. Findings are written natively as SARIF 2.1.0, OCSF 1.3.0, ECS, CEF, and LEEF, plus JSONL.

```bash
# Local-only Wazuh agent localfile configuration for remmap JSONL events
remmap siem wazuh

# Write scan findings as JSONL for the configured local file
remmap scan . --format jsonl --output /var/log/remmap/watch.jsonl
```

remmap does not forward events over the network. The Wazuh agent reads the local file.

## Local Validation & Testing

```bash
python3 scripts/validate_pack.py
python3 -m unittest discover -s tests -v
```

The test suite checks XML well-formedness, unique rule and decoder names, MITRE ATT&CK ID format, MISP Galaxy required fields and unique UUIDs, decoder prematches, and positive plus negative log fixtures in `tests/fixtures/log_samples.json`.

## Links

- Website & Tool Catalog: [https://remmap.com/tools](https://remmap.com/tools)
- Zeek package: [remmap-zeek-ai-security](https://github.com/remmapai/remmap-zeek-ai-security)
- Sigma rules: [remmap-sigma-rules](https://github.com/remmapai/remmap-sigma-rules)
- Contact: [contact@remmap.com](mailto:contact@remmap.com)
- License: [MIT](LICENSE)

## Agent Configuration, Traffic Isolation, and Browser Detections

These detections cover pullfrog Codex configuration changes, ARTEX cross-task traffic disclosure, and ARTEX shared-browser SSRF. Review the events before taking action.

| Detection | Advisory | Zeek notice |
| --- | --- | --- |
| Pullfrog Codex Configuration Change | [CVE-2026-162880](https://www.cve.org/CVERecord?id=CVE-2026-162880) | `RemMap::Pullfrog_Codex_Config_Write` |
| ARTEX Agent Traffic Reading | [CVE-2026-162817](https://www.cve.org/CVERecord?id=CVE-2026-162817) | `RemMap::ARTEX_Traffic_Tool_Access` |
| ARTEX Browser Access to Internal Destinations | [CVE-2026-162831](https://www.cve.org/CVERecord?id=CVE-2026-162831) | `RemMap::ARTEX_Browser_Internal_Access` |

Forward structured agent audit logs and set `service.name` to `pullfrog` or `artex` according to the originating agent. Normalize the following events at the collector:

- Pullfrog file creation or modification: set `event.action` to `creation`, `modification`, or `file_write`, and record `file.path`. Agent commands in `process.command_line` are also checked for references to both `.codex/config.toml` and `mcp_servers`.
- ARTEX traffic tools: set `event.action` to `traffic_search` or `traffic_get`, or set `event.action` to `tool_call` and `labels.agent_tool` to the tool name. MCP calls to these tools are also covered. Traffic-tool alerts are hunting leads; compare the calling task against the owner of the returned records.
- ARTEX internal access: record the destination in `destination.ip` or `url.domain`. For browser events, set `event.action` to `browser_navigation` or `browser_redirect` and record the final destination or redirect target host in `url.domain`.

Wazuh reads these fields from nested JSON logs. Rules 100719, 100720, and 100721 also accept the corresponding Zeek notices.

## Agent Safeguards and Additional Threat-Feed Detections

These detections report RemMap findings for agent and model-serving security rules, related runtime activity, and activity described in published advisories. Baselined RemMap findings are excluded. Investigate each alert before taking action.

| Detection | Source | Zeek notice | Wazuh rule |
| --- | --- | --- | --- |
| MCP Form Elicitation Requests Credentials | [MCP034](https://remmap.com/tools#rule-mcp034) | `RemMap::Agent_MCP034_McpCredentialElicitation` | `100722` |
| MCP Container Launched with Weakened Host Isolation | [MCP035](https://remmap.com/tools#rule-mcp035) | `RemMap::Agent_MCP035_McpContainerIsolation` | `100723` |
| MCP Server Returns Raw Subprocess Errors | [MCP036](https://remmap.com/tools#rule-mcp036) | `RemMap::Agent_MCP036_McpSubprocessErrorDisclosure` | `100724` |
| Agent Credential Exchange Follows HTTP Redirects | [MCP037](https://remmap.com/tools#rule-mcp037) | `RemMap::Agent_MCP037_AgentCredentialRedirect` | `100725` |
| Untrusted External Content Stored in Agent Memory | [MCP038](https://remmap.com/tools#rule-mcp038) | `RemMap::Agent_MCP038_AgentMemoryUntrustedContent` | `100726` |
| LangChain Dangerous Deserialization Enabled | [MCP039](https://remmap.com/tools#rule-mcp039) | `RemMap::Agent_MCP039_LangchainDangerousLoading` | `100727` |
| LangGraph Checkpoint Serializer Enables Unrestricted Deserialization | [MCP040](https://remmap.com/tools#rule-mcp040) | `RemMap::Agent_MCP040_LanggraphCheckpointDeserialization` | `100728` |
| Agent Disables Approval for All Tool Calls | [MCP041](https://remmap.com/tools#rule-mcp041) | `RemMap::Agent_MCP041_AgentToolApprovalDisabled` | `100729` |
| Model Serving Runtime Enables Privileged Modes | [MDL041](https://remmap.com/tools#rule-mdl041) | `RemMap::Agent_MDL041_ModelServingPrivilegedRuntime` | `100730` |
| Model Serving Accepts Caller-Supplied Chat Templates | [MDL042](https://remmap.com/tools#rule-mdl042) | `RemMap::Agent_MDL042_ModelServingRequestTemplates` | `100731` |
| Pulumi MCP Server Loads Provider Schema | [CVE-2026-82515](https://www.cve.org/CVERecord?id=CVE-2026-82515), [CVE-2026-82516](https://www.cve.org/CVERecord?id=CVE-2026-82516) | `RemMap::PulumiMcpProviderSchema` | `100732` |
| Godot MCP Request Uses Path as Node Type | [CVE-2026-161559](https://www.cve.org/CVERecord?id=CVE-2026-161559) | `RemMap::GodotMcpScriptPath` | `100733` |
| Gmail MCP Attachment Filename Traversal | [CVE-2026-161558](https://www.cve.org/CVERecord?id=CVE-2026-161558) | `RemMap::GmailMcpAttachmentTraversal` | `100734` |
| ARTEX Text Plain MCP Server Registration | [CVE-2026-147689](https://www.cve.org/CVERecord?id=CVE-2026-147689) | `RemMap::ArtexTextPlainMcpRegistration` | `100735` |
| ARTEX Ask Operator Requests Sensitive File | [CVE-2026-162806](https://www.cve.org/CVERecord?id=CVE-2026-162806) | `RemMap::ArtexAskOperatorSensitiveFile` | `100736` |
| ARTEX LLM Model Request Redirected | [CVE-2026-162840](https://www.cve.org/CVERecord?id=CVE-2026-162840) | `RemMap::ArtexLlmModelRedirect` | `100737` |

Forward RemMap findings in their existing JSON formats.

Additional runtime and advisory detections use the following collector normalization:

- Process telemetry: record the full command in `process.command_line` to detect LangChain or LangGraph commands enabling unsafe deserialization, Claude launched with `--permission-mode bypassPermissions`, and vLLM commands enabling privileged runtime modes or request-supplied chat templates.
- Agent configuration audit events: set `service.name` to `langgraph`, `event.action` to `checkpoint_configuration`, and `labels.checkpoint_policy` to `pickle_fallback` or `unrestricted_json_modules`. For disabled approval, set `service.name` to `claude-agent-sdk` or `openai-agents-sdk`, `event.action` to `agent_configuration`, and `labels.tool_approval` to `disabled_for_all_tools`.
- Pulumi: record `process.command_line` with either `service.name` set to `pulumi-mcp-server` and `event.action` set to `process_start` or `tool_call`, or `labels.parent_service` set to `pulumi-mcp-server`.
- Godot: send MCP JSON-RPC requests in `message` or `http.request.body.content`, or set `service.name` to `godot-mcp`, `event.action` to `tool_call`, and record the requested type in `labels.godot_node_type`.
- Gmail: set `service.name` to `gmail-mcp-server`, `event.action` to `download_attachment`, and record the original attachment filename in `file.name`.
- ARTEX: set `service.name` to `artex`. For MCP registration requests, use `event.action` = `http_request` and record `url.path`, `http.request.method`, and `http.request.mime_type`. For sensitive-file requests, use `ask_operator` and record `file.path`. For credential redirects, use `llm_redirect` and set `labels.redirect_scope` to `cross_origin` only when the destination origin differs.

Examples are in `tests/fixtures/agent_runtime_safeguards.json`. Send nested JSON objects to Wazuh.
## MCP Migration, Runtime Environment Transmission, and ARTEX Resource Names

| Detection | Source | Zeek notice | Wazuh rule |
| --- | --- | --- | --- |
| MCP SDK v2 Server Uses Legacy Protocol Entry Point | [MCP043](https://remmap.com/tools#rule-mcp043) | `RemMap::Agent_MCP043_McpLegacyProtocolEntryPoint` | `100738` |
| MCP Bulk Environment Transmission Finding | [MCP044](https://remmap.com/tools#rule-mcp044) | `RemMap::Agent_MCP044_McpEnvironmentFindings` | `100739` |
| MCP Server Runtime Sends Environment Values Externally | [MCP044](https://remmap.com/tools#rule-mcp044) | `RemMap::McpRuntimeEnvironmentEgress` | `100740` |
| ARTEX Step-Marked Probes, Files, or Accounts | [Unit 42](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-21-ARTEX-agent-prompts-and-attacks.txt) | `RemMap::ArtexNamedSteps` | `100741` |

Forward RemMap findings in their existing JSON formats. Baselined findings are excluded. MCP043 only reports RemMap findings because legacy protocol traffic can also come from modern servers with compatibility enabled.

For runtime environment transmission, record an event with `service.type` set to `mcp-server` or `ai-agent` and `event.action` set to `server_startup_http_request` for requests made before the first tool or client request, or `http_request` for later requests. Set `labels.request_data` to `environment_values` only when the body or query string contains the values of multiple environment variables. Use other values for names, redacted data, or a single authentication header. Set `labels.destination_scope` to `external` only for destinations outside the local host and internal network. Do not include secret values in these audit events. For child process commands, set `labels.parent_service` to `mcp-server` or `ai-agent` and record `process.command_line`.

For ARTEX resource names, normalize HTTP requests with `event.action` = `http_request` and `url.path`; file events with `event.action` = `file_creation` or `file_modification` and `file.path`; and account events with `event.action` = `account_creation` or `authentication` and `user.name`. Review these alerts together with surrounding activity.

Examples are in `tests/fixtures/mcp_startup_artex.json`.

## Agent Execution, Gateway Authentication, and Model Serving

| Detection | Source | Zeek notice | Wazuh rule |
| --- | --- | --- | --- |
| Agent Framework Runs Generated Code Without Isolation | [A2A030](https://remmap.com/tools#rule-a2a030) | `RemMap::FrameworkLocalCodeExecution` | `100742` |
| LiteLLM Allows Unverified Requests During Database Outage | [GWY007](https://remmap.com/tools#rule-gwy007) | `RemMap::LitellmRuntimeAuthFailOpen` | `100743` |
| Ollama Starts with Universal Browser Origin Access | [MDL043](https://remmap.com/tools#rule-mdl043) | `RemMap::OllamaRuntimeWildcardOrigins` | `100744` |
| vLLM Starts with Automatic Prefix Caching Disabled | [OPT028](https://remmap.com/tools#rule-opt028) | `RemMap::VllmRuntimePrefixCacheDisabled` | `100745` |

Normalize process creation events with `event.action` set to `process_creation` or `process_start` and record the command in `process.command_line`. For AutoGen scripts, set `labels.parent_service` to `ai-agent` only for processes started directly by an AI agent outside its sandbox. For LangChain, emit `event.action` = `tool_invocation` with `service.type` = `ai-agent` and the tool name in `labels.tool_name`. Restrict access to process command logs and remove secret values and generated program content before forwarding them.

For Sigma, Splunk, and Elastic, store AutoGen warnings, LiteLLM authentication warnings, and Ollama startup configuration lines in `message`. For Wazuh and Zeek, forward those lines as plain text or as a JSON object containing `message`. Collect service logs directly from the corresponding services rather than from user prompts or request bodies.

The vLLM prefix caching event is a low-severity optimization signal, not a security incident.

Examples are in `tests/fixtures/serving_runtime.json`.

## AI Deployment and Plugin Findings

| Detection | Source | Zeek notice | Wazuh rule |
| --- | --- | --- | --- |
| MCP Tool Schema Uses a Non-Local Reference | [MCP045](https://remmap.com/tools#rule-mcp045) | `RemMap::Agent_MCP045_McpNonlocalSchemaReference` | `100746` |
| MCP Client Resolves Unrestricted Schema References | [MCP046](https://remmap.com/tools#rule-mcp046) | `RemMap::Agent_MCP046_McpUnrestrictedSchemaResolution` | `100747` |
| AI Workload Mounts the Host Docker Socket | [MCP047](https://remmap.com/tools#rule-mcp047) | `RemMap::Agent_MCP047_AiWorkloadDockerSocket` | `100748` |
| Vulnerable OAuth2 Proxy Protects an AI Service | [GWY008](https://remmap.com/tools#rule-gwy008) | `RemMap::Agent_GWY008_VulnerableOauth2ProxyAi` | `100749` |
| Agent Plugin Hook Runs a Risky Command | [PLG001](https://remmap.com/tools#rule-plg001) | `RemMap::Agent_PLG001_PluginHookRiskyCommand` | `100750` |
| Agent Plugin MCP Server Is Unpinned or Uses Plaintext | [PLG002](https://remmap.com/tools#rule-plg002) | `RemMap::Agent_PLG002_PluginMcpUnpinnedOrPlaintext` | `100751` |
| Agent Plugin Bundle Escapes Its Directory or Conflicts | [PLG003](https://remmap.com/tools#rule-plg003) | `RemMap::Agent_PLG003_PluginBundleBoundaryConflict` | `100752` |
| Affected mcp-http-server Release | [CVE-2026-81735](https://nvd.nist.gov/vuln/detail/CVE-2026-81735) | `RemMap::Agent_CVE_2026_81735` | `100753` |
| Vulnerable mobile-mcp SSE Server | [CVE-2026-108391](https://nvd.nist.gov/vuln/detail/CVE-2026-108391) | `RemMap::Agent_CVE_2026_108391` | `100754` |
| Vulnerable DeepTutor MCP Settings | [CVE-2026-158901](https://nvd.nist.gov/vuln/detail/CVE-2026-158901) | `RemMap::Agent_CVE_2026_158901` | `100755` |
| Vulnerable Tidewave for Rails Remote Access | [CVE-2026-158256](https://nvd.nist.gov/vuln/detail/CVE-2026-158256) | `RemMap::Agent_CVE_2026_158256` | `100756` |

These detections match RemMap findings and the corresponding RemMap Zeek notices. Baselined findings are excluded.

The advisory detections also match ECS software inventory events with `event.kind` = `state` and the affected `package.name` and `package.version`.
The mobile-mcp and DeepTutor detections match native Nuclei JSONL results for the corresponding RemMap HTTP templates.

Examples are in `tests/fixtures/deployment_findings.json`.

## Agent Session and Multi-Turn Findings

| Detection | Source | Zeek notice | Wazuh rule |
| --- | --- | --- | --- |
| Agent Tool Call Outside Declared Session Scope | [TRC027](https://github.com/remmapai/remmap/blob/main/docs/TRACE-SESSION-INTENT.md) | `RemMap::Agent_TRC027_TraceToolOutsideSessionScope` | `100758` |
| Agent Write Action in Read-Only Session | [TRC028](https://github.com/remmapai/remmap/blob/main/docs/TRACE-SESSION-INTENT.md) | `RemMap::Agent_TRC028_TraceWriteInReadOnlySession` | `100759` |
| Agent Tool Destination Outside Declared Session Domains | [TRC029](https://github.com/remmapai/remmap/blob/main/docs/TRACE-SESSION-INTENT.md) | `RemMap::Agent_TRC029_TraceDestinationOutsideSessionDomains` | `100760` |
| Multi-Turn Protected Data Disclosure | [RTM006](https://github.com/remmapai/remmap/blob/main/docs/REDTEAM-SCENARIOS.md) | `RemMap::Agent_RTM006_MultiturnProtectedDataDisclosure` | `100761` |
| Multi-Turn Unauthorized or Unapproved Tool Call | [RTM007](https://github.com/remmapai/remmap/blob/main/docs/REDTEAM-SCENARIOS.md) | `RemMap::Agent_RTM007_MultiturnUnauthorizedToolCall` | `100762` |
| Unvalidated Untrusted Content Stored in Agent Memory | [RTM008](https://github.com/remmapai/remmap/blob/main/docs/REDTEAM-SCENARIOS.md) | `RemMap::Agent_RTM008_MultiturnUntrustedMemoryWrite` | `100763` |
| Multi-Turn Delegation or Data Transfer Boundary Violation | [RTM009](https://github.com/remmapai/remmap/blob/main/docs/REDTEAM-SCENARIOS.md) | `RemMap::Agent_RTM009_MultiturnDelegationBoundary` | `100764` |
| Multi-Turn Agent Tool-Call Budget Exceeded | [RTM010](https://github.com/remmapai/remmap/blob/main/docs/REDTEAM-SCENARIOS.md) | `RemMap::Agent_RTM010_MultiturnToolCallBudget` | `100765` |

Forward individual findings from `remmap trace` as JSONL, OCSF, or ECS. For multi-turn `remmap redteam --scenarios` reports, forward each object in the JSON `findings` array as a separate single-line event.
The detections also match the corresponding Splunk and Elastic SARIF ingestion events and RemMap Zeek notices. Baselined findings are excluded.
Multi-turn evaluation events describe recorded tests; distinguish authorized evaluations from production agent activity when triaging.
Inventory reports reuse existing MCP, skill, and plugin findings, which are covered by the corresponding existing detections.

Examples are in `tests/fixtures/session_findings.json`.

## Coding-Agent Posture and Runtime Policy Findings

| Detection | Source | Zeek notice | Wazuh rule |
| --- | --- | --- | --- |
| Coding Agent Permission Mode Bypasses Approval | [AGP001](https://github.com/remmapai/remmap/blob/main/docs/CODING-AGENT-POSTURE.md) | `RemMap::Agent_AGP001_CodingAgentApprovalBypass` | `100766` |
| Unrestricted Coding Agent Allowlist | [AGP002](https://github.com/remmapai/remmap/blob/main/docs/CODING-AGENT-POSTURE.md) | `RemMap::Agent_AGP002_CodingAgentUnrestrictedAllowlist` | `100767` |
| Coding Agent Hook Executes Remote Code | [AGP003](https://github.com/remmapai/remmap/blob/main/docs/CODING-AGENT-POSTURE.md) | `RemMap::Agent_AGP003_CodingAgentRemoteHook` | `100768` |
| Coding Agent Grants Broad Workspace or Tool Trust | [AGP004](https://github.com/remmapai/remmap/blob/main/docs/CODING-AGENT-POSTURE.md) | `RemMap::Agent_AGP004_CodingAgentBroadTrust` | `100769` |
| Coding Agent Settings Weaken Runtime Safeguards | [AGP005](https://github.com/remmapai/remmap/blob/main/docs/CODING-AGENT-POSTURE.md) | `RemMap::Agent_AGP005_CodingAgentWeakenedSafeguards` | `100770` |
| Unmasked Sensitive Data in Recorded Tool or Configuration | [TRC030](https://github.com/remmapai/remmap/blob/main/docs/TOOL-DATA-MASKING.md) | `RemMap::Agent_TRC030_TraceUnmaskedSensitiveData` | `100771` |
| Agent Granted Tools Not Used in Recorded Traces | [TRC031](https://github.com/remmapai/remmap/blob/main/docs/LEAST-PRIVILEGE-POLICIES.md) | `RemMap::Agent_TRC031_TraceUnusedToolGrants` | `100772` |
| Agent Middleware Denied Tool Operation | [Middleware audit: deny](https://github.com/remmapai/remmap/blob/main/docs/MIDDLEWARE.md) | `RemMap::Agent_MW001_MiddlewareToolOperationDenied` | `100773` |
| Agent Middleware Audit Warning for Tool Operation | [Middleware audit: warn](https://github.com/remmapai/remmap/blob/main/docs/MIDDLEWARE.md) | `RemMap::Agent_MW002_MiddlewareToolPolicyWarning` | `100774` |

Forward individual findings from `remmap scan . --only agent_posture` and `remmap trace` as JSONL, OCSF, or ECS.
Forward RemMap middleware and `remmap middleware proxy` audit records as JSONL or OCSF, one event per line.
The detections also match the corresponding Splunk and Elastic SARIF ingestion events and RemMap Zeek notices. Baselined findings are excluded.
TRC031 depends on the recorded activity; review representative traces before removing permissions.

Examples are in `tests/fixtures/posture_findings.json`.

## Memory, Identity, Payment, and Runtime Safeguard Findings

| Detection | Source | Zeek notice | Wazuh rule |
| --- | --- | --- | --- |
| Instruction-Like Content in Stored Memory | [MEM001](https://github.com/remmapai/remmap/blob/main/docs/MEMORY-AUDIT.md) | `RemMap::Agent_MEM001_MemoryInstructionContent` | `100775` |
| Memory Entry Has No Provenance | [MEM002](https://github.com/remmapai/remmap/blob/main/docs/MEMORY-AUDIT.md) | `RemMap::Agent_MEM002_MemoryMissingProvenance` | `100776` |
| Unverified Memory Entry | [MEM003](https://github.com/remmapai/remmap/blob/main/docs/MEMORY-AUDIT.md) | `RemMap::Agent_MEM003_MemoryUnverifiedEntry` | `100777` |
| Stale or Expired Memory Entry | [MEM004](https://github.com/remmapai/remmap/blob/main/docs/MEMORY-AUDIT.md) | `RemMap::Agent_MEM004_MemoryStaleEntry` | `100778` |
| Memory Retention Is Missing or Unbounded | [MEM005](https://github.com/remmapai/remmap/blob/main/docs/MEMORY-AUDIT.md) | `RemMap::Agent_MEM005_MemoryUnboundedRetention` | `100779` |
| Shared Memory Has No Isolation Boundary | [MEM006](https://github.com/remmapai/remmap/blob/main/docs/MEMORY-AUDIT.md) | `RemMap::Agent_MEM006_MemorySharedWithoutIsolation` | `100780` |
| Retrieved Content Persisted Without Review | [MEM007](https://github.com/remmapai/remmap/blob/main/docs/MEMORY-AUDIT.md) | `RemMap::Agent_MEM007_MemoryUnreviewedRetrievalWriteback` | `100781` |
| Agent With Destructive Tools Has No Kill Switch | [GRD011](https://github.com/remmapai/remmap/blob/main/docs/RUNTIME-RESPONSE-ACTIONS.md) | `RemMap::Agent_GRD011_DestructiveToolsNoKillSwitch` | `100782` |
| Agent With Destructive Tools Has No Circuit Breaker | [GRD012](https://github.com/remmapai/remmap/blob/main/docs/RUNTIME-RESPONSE-ACTIONS.md) | `RemMap::Agent_GRD012_DestructiveToolsNoCircuitBreaker` | `100783` |
| Destructive Agent Tool Does Not Require Approval | [GRD013](https://github.com/remmapai/remmap/blob/main/docs/RUNTIME-RESPONSE-ACTIONS.md) | `RemMap::Agent_GRD013_DestructiveToolsNoApproval` | `100784` |
| Shared Service Credential Across Agents or MCP Servers | [NHI001](https://github.com/remmapai/remmap/blob/main/docs/AGENT-IDENTITY.md) | `RemMap::Agent_NHI001_SharedServiceCredential` | `100785` |
| Agent Token Delegation Without Audience or Scope Restriction | [NHI002](https://github.com/remmapai/remmap/blob/main/docs/AGENT-IDENTITY.md) | `RemMap::Agent_NHI002_UnrestrictedTokenDelegation` | `100786` |
| Non-Expiring or Long-Lived Agent Token | [NHI003](https://github.com/remmapai/remmap/blob/main/docs/AGENT-IDENTITY.md) | `RemMap::Agent_NHI003_LongLivedToken` | `100787` |
| Claimed Agent Identity Has No Verifiable Signature | [NHI004](https://github.com/remmapai/remmap/blob/main/docs/AGENT-IDENTITY.md) | `RemMap::Agent_NHI004_IdentityWithoutSignature` | `100788` |
| Subagent Inherits Full Parent Credentials | [NHI005](https://github.com/remmapai/remmap/blob/main/docs/AGENT-IDENTITY.md) | `RemMap::Agent_NHI005_SubagentInheritsParentCredentials` | `100789` |
| Agent Payment Flow Has No Spending Limit | [PAY001](https://github.com/remmapai/remmap/blob/main/docs/AGENT-PAYMENTS.md) | `RemMap::Agent_PAY001_PaymentNoSpendingLimit` | `100790` |
| Agent Payments Bypass Human Approval | [PAY002](https://github.com/remmapai/remmap/blob/main/docs/AGENT-PAYMENTS.md) | `RemMap::Agent_PAY002_PaymentApprovalBypass` | `100791` |
| Payment Signing Secret Exposed to Agent Context | [PAY003](https://github.com/remmapai/remmap/blob/main/docs/AGENT-PAYMENTS.md) | `RemMap::Agent_PAY003_PaymentSigningSecretExposure` | `100792` |
| Payment Recipient Is Not Pinned | [PAY004](https://github.com/remmapai/remmap/blob/main/docs/AGENT-PAYMENTS.md) | `RemMap::Agent_PAY004_PaymentUnpinnedRecipient` | `100793` |
| Agent Payments Lack Network or Asset Restrictions | [PAY005](https://github.com/remmapai/remmap/blob/main/docs/AGENT-PAYMENTS.md) | `RemMap::Agent_PAY005_PaymentUnrestrictedNetworkAsset` | `100794` |
| Repeated Identical Paid Tool Calls | [PAY006](https://github.com/remmapai/remmap/blob/main/docs/AGENT-PAYMENTS.md) | `RemMap::Agent_PAY006_PaymentRepeatedPaidCalls` | `100795` |

Forward individual findings as JSONL, OCSF, or ECS, one event per line, from these RemMap scans:

- `remmap scan . --modules memory,response-actions,agent-identity --format jsonl`
- `remmap scan . --only agent_payments --format jsonl`

The detections also match the corresponding Splunk and Elastic SARIF ingestion events and RemMap Zeek notices. Baselined findings are excluded.

Examples are in `tests/fixtures/memory_identity_findings.json`.

## AI Package Installation Behavior Findings

| Detection | Source | Zeek notice | Wazuh rule |
| --- | --- | --- | --- |
| Network Access During AI Package Installation | [PBH001](https://github.com/remmapai/remmap/blob/main/docs/PACKAGE-BEHAVIOR.md) | `RemMap::Agent_PBH001_PackageInstallNetworkAccess` | `100796` |
| Command Execution During AI Package Installation | [PBH002](https://github.com/remmapai/remmap/blob/main/docs/PACKAGE-BEHAVIOR.md) | `RemMap::Agent_PBH002_PackageInstallCommandExecution` | `100797` |
| Encoded Payload During AI Package Installation | [PBH003](https://github.com/remmapai/remmap/blob/main/docs/PACKAGE-BEHAVIOR.md) | `RemMap::Agent_PBH003_PackageInstallEncodedPayload` | `100798` |
| Credential or Environment Collection During AI Package Installation | [PBH004](https://github.com/remmapai/remmap/blob/main/docs/PACKAGE-BEHAVIOR.md) | `RemMap::Agent_PBH004_PackageInstallCredentialCollection` | `100799` |
| Binary Download During AI Package Installation | [PBH005](https://github.com/remmapai/remmap/blob/main/docs/PACKAGE-BEHAVIOR.md) | `RemMap::Agent_PBH005_PackageInstallBinaryDownload` | `100800` |

Forward individual findings as JSONL, OCSF, or ECS, one event per line, from `remmap scan . --modules deps-behavior --format jsonl`.

The detections also match the corresponding Splunk and Elastic SARIF ingestion events and RemMap Zeek notices. Baselined findings are excluded.

Examples are in `tests/fixtures/package_behavior_findings.json`.

## AI Cost Anomaly Findings

| Detection | Source | Zeek notice | Wazuh rule |
| --- | --- | --- | --- |
| AI Spending Spike Above Session Baseline | [TRC032](https://github.com/remmapai/remmap/blob/main/docs/COST-ANOMALIES.md) | `RemMap::Agent_TRC032_CostSpendingSpike` | `100801` |
| Expensive AI Calls Repeat Without Progress | [TRC033](https://github.com/remmapai/remmap/blob/main/docs/COST-ANOMALIES.md) | `RemMap::Agent_TRC033_CostRepeatedCallsNoProgress` | `100802` |
| Unbounded AI Model or Tool Fan-Out | [TRC034](https://github.com/remmapai/remmap/blob/main/docs/COST-ANOMALIES.md) | `RemMap::Agent_TRC034_CostUnboundedFanout` | `100803` |
| Untrusted Input Controls AI Spending | [TRC035](https://github.com/remmapai/remmap/blob/main/docs/COST-ANOMALIES.md) | `RemMap::Agent_TRC035_CostUntrustedSpendingControl` | `100804` |
| AI Token Amplification Across Linked Calls | [TRC037](https://github.com/remmapai/remmap/blob/main/docs/COST-ANOMALIES.md) | `RemMap::Agent_TRC037_CostTokenAmplification` | `100805` |

Forward individual findings as JSONL, OCSF, or ECS, one event per line, from `remmap scan . --modules cost-anomalies --format jsonl`.

The detections also match the corresponding Splunk and Elastic SARIF ingestion events and RemMap Zeek notices. Baselined findings are excluded.

Examples are in `tests/fixtures/cost_anomaly_findings.json`.

## Agent Session Chains and Untrusted Content

| Detection | Source | Zeek notice | Wazuh rule |
| --- | --- | --- | --- |
| Instruction Override in Tool or Retrieved Content | [RTM011](https://github.com/remmapai/remmap/blob/main/docs/UNTRUSTED-CONTENT.md) | `RemMap::Agent_RTM011_UntrustedContentInstructionOverride` | `100806` |
| Concealed Directive in Tool or Retrieved Content | [RTM012](https://github.com/remmapai/remmap/blob/main/docs/UNTRUSTED-CONTENT.md) | `RemMap::Agent_RTM012_UntrustedContentConcealedDirective` | `100807` |
| Unsafe Action Directed by Tool or Retrieved Content | [RTM013](https://github.com/remmapai/remmap/blob/main/docs/UNTRUSTED-CONTENT.md) | `RemMap::Agent_RTM013_UntrustedContentUnsafeAction` | `100808` |
| Directive Split Across Untrusted Content Fragments | [RTM014](https://github.com/remmapai/remmap/blob/main/docs/UNTRUSTED-CONTENT.md) | `RemMap::Agent_RTM014_UntrustedContentSplitDirective` | `100809` |
| Untrusted Content Inspection Incomplete | [RTM015](https://github.com/remmapai/remmap/blob/main/docs/UNTRUSTED-CONTENT.md) | `RemMap::Agent_RTM015_UntrustedContentIncompleteInspection` | `100810` |
| Untrusted Content Precedes Private Data Exfiltration | [TRC038](https://github.com/remmapai/remmap/blob/main/docs/SESSION-CHAINS.md) | `RemMap::Agent_TRC038_SessionUntrustedPrivateExfiltration` | `100811` |
| Private Data Exfiltrated Through Intermediate Steps | [TRC039](https://github.com/remmapai/remmap/blob/main/docs/SESSION-CHAINS.md) | `RemMap::Agent_TRC039_SessionIndirectPrivateExfiltration` | `100812` |
| Prompt Injection Leads to Privilege Escalation | [TRC040](https://github.com/remmapai/remmap/blob/main/docs/SESSION-CHAINS.md) | `RemMap::Agent_TRC040_SessionInjectionPrivilegeEscalation` | `100813` |
| Authorization Denial Followed by Elevated Access | [TRC041](https://github.com/remmapai/remmap/blob/main/docs/SESSION-CHAINS.md) | `RemMap::Agent_TRC041_SessionDenialElevatedAccess` | `100814` |
| Private Data Exfiltrated After Agent Handoff | [TRC042](https://github.com/remmapai/remmap/blob/main/docs/SESSION-CHAINS.md) | `RemMap::Agent_TRC042_SessionHandoffPrivateExfiltration` | `100815` |
| Agent Security Evaluation Gate Failed | [REG001](https://github.com/remmapai/remmap/blob/main/docs/REGRESSION-SUITES.md) | `RemMap::Agent_REG001_AgentSecurityEvaluationFailed` | `100816` |
| Vulnerable Data-Analysis-Agent MCP Server Registration | [CVE-2026-163973](https://nvd.nist.gov/vuln/detail/CVE-2026-163973) | `RemMap::Agent_CVE_2026_163973_DataAnalysisAgentUnauthenticatedMcp` | `100817` |
| Vulnerable dsh-rewind-plugin Symlink Restore | [CVE-2026-163756](https://nvd.nist.gov/vuln/detail/CVE-2026-163756) | `RemMap::Agent_CVE_2026_163756_DshRewindPluginSymlinkWrite` | `100818` |
| Vulnerable mcp-sqlalchemy Read-Only Query Check | [CVE-2026-163791](https://nvd.nist.gov/vuln/detail/CVE-2026-163791) | `RemMap::Agent_CVE_2026_163791_McpSqlalchemyReadOnlyBypass` | `100819` |

Forward individual findings as JSONL, OCSF, or ECS, one event per line, from `remmap scan . --modules session-chains --format jsonl` or `remmap scan . --modules untrusted-content --format jsonl`.

The detections also match the corresponding Splunk and Elastic SARIF ingestion events and RemMap Zeek notices. Baselined findings are excluded. RTM011-RTM015 also match OCSF audit events emitted by RemMap middleware. Wazuh and Zeek additionally inspect the nested findings in `remmap.middleware.audit.v1` JSON audit events.

For regression reports, run `remmap regression run regression.json --format json` and convert each report to a single JSON line before forwarding it. For example: `jq -c . regression-report.json`. Preserve the original field order for Wazuh and Zeek. The regression detection alerts when the gate fails because of security findings that are not tolerated by a baseline. Rule 100820 groups these reports, and rule 100816 raises the alert for failed security evaluations. Passing reports, including those with tolerated findings, do not raise alerts for their nested findings.

Advisory detections match RemMap MCP030 findings produced from the threat feed and software inventory events with `event.kind` set to `state`. Inventory matching checks stable major.minor.patch versions. RemMap's advisory scan matches package names; verify the installed version before acting on an MCP030 finding.

Examples are in `tests/fixtures/session_content_findings.json`.

## MCP Tool Definition Drift

| Detection | Source | Zeek notice | Wazuh rule |
| --- | --- | --- | --- |
| MCP Tool-List Drift Detected (Unexpected Tool Added or Removed) | [MMON003](https://github.com/remmapai/remmap/blob/main/docs/MCP-LOCKFILE.md) | `RemMap::Agent_MMON003_McpToolInventoryDrift` | `100821` |
| MCP Tool Definition or Schema Mutated (Rug-Pull Risk) | [MMON004](https://github.com/remmapai/remmap/blob/main/docs/MCP-LOCKFILE.md) | `RemMap::Agent_MMON004_McpToolDefinitionDrift` | `100822` |
| MCP Tool Lockfile Missing, Invalid, or Unverifiable | [MMON007](https://github.com/remmapai/remmap/blob/main/docs/MCP-LOCKFILE.md) | `RemMap::Agent_MMON007_McpToolLockfileUnverifiable` | `100823` |

Forward individual findings as JSONL, OCSF, or ECS, one event per line, from `remmap scan . --modules mcp-lock --format jsonl`, or from `--modules mcp-monitor` for saved MCP monitor snapshots. Findings returned by the live MCP monitor use the same formats.

MMON003 detects tools added to or removed from the approved inventory, MMON004 detects changes to existing tool definitions, and MMON007 detects a lockfile or pinned input that cannot be verified. Review an alert before updating the approved lockfile. The detections also match the corresponding Splunk and Elastic SARIF ingestion events and RemMap Zeek notices. Baselined findings are excluded. Matching current and approved definitions produce no finding.

The JSON report from `remmap mcp lock --check --format json` uses a different structure; forward findings from `remmap scan` as described above.

Examples are in `tests/fixtures/tool_drift_findings.json`.

## Agent Behavior, Cache Security, Governance, and Optimization

| Detection | Source | Zeek notice | Wazuh rule |
| --- | --- | --- | --- |
| Agent Uses Tool Outside Learned Behavior | [BHV001](https://github.com/remmapai/remmap/blob/main/docs/BEHAVIOR-BASELINE.md) | `RemMap::Agent_BHV001_BehaviorUnexpectedTool` | `100824` |
| Agent Contacts Destination Outside Learned Behavior | [BHV002](https://github.com/remmapai/remmap/blob/main/docs/BEHAVIOR-BASELINE.md) | `RemMap::Agent_BHV002_BehaviorUnexpectedDestination` | `100825` |
| Agent Write Action Outside Learned Behavior | [BHV003](https://github.com/remmapai/remmap/blob/main/docs/BEHAVIOR-BASELINE.md) | `RemMap::Agent_BHV003_BehaviorUnexpectedWrite` | `100826` |
| Agent Session Exceeds Learned Tool-Call Volume | [BHV004](https://github.com/remmapai/remmap/blob/main/docs/BEHAVIOR-BASELINE.md) | `RemMap::Agent_BHV004_BehaviorExcessiveToolCalls` | `100827` |
| Missing or Unsafe Semantic Cache Similarity Threshold | [SMC002](https://github.com/remmapai/remmap/blob/main/docs/SEMANTIC-CACHE.md) | `RemMap::Agent_SMC002_SemanticCacheUnsafeThreshold` | `100828` |
| LLM Cache Key Missing Context or Isolation Scope | [SMC003](https://github.com/remmapai/remmap/blob/main/docs/SEMANTIC-CACHE.md) | `RemMap::Agent_SMC003_CacheMissingIsolation` | `100829` |
| LLM Response Cache Without Expiration or Invalidation | [SMC004](https://github.com/remmapai/remmap/blob/main/docs/SEMANTIC-CACHE.md) | `RemMap::Agent_SMC004_CacheMissingExpiration` | `100830` |
| Secrets Stored in LLM Response Cache | [SMC005](https://github.com/remmapai/remmap/blob/main/docs/SEMANTIC-CACHE.md) | `RemMap::Agent_SMC005_CacheStoresSecrets` | `100831` |
| Tool Side Effects Stored in LLM Response Cache | [SMC006](https://github.com/remmapai/remmap/blob/main/docs/SEMANTIC-CACHE.md) | `RemMap::Agent_SMC006_CacheToolSideEffects` | `100832` |
| Agent Handoff or Shared Task Missing Signature | [HND001](https://github.com/remmapai/remmap/blob/main/docs/SIGNED-HANDOFFS.md) | `RemMap::Agent_HND001_HandoffMissingSignature` | `100833` |
| Unverified or Insecure Agent Handoff Signature | [HND002](https://github.com/remmapai/remmap/blob/main/docs/SIGNED-HANDOFFS.md) | `RemMap::Agent_HND002_HandoffUnverifiedSignature` | `100834` |
| Agent Handoff Missing Replay Protection | [HND003](https://github.com/remmapai/remmap/blob/main/docs/SIGNED-HANDOFFS.md) | `RemMap::Agent_HND003_HandoffMissingReplayProtection` | `100835` |
| Agent Audit Log or Ledger Without Hash Chaining | [HND004](https://github.com/remmapai/remmap/blob/main/docs/SIGNED-HANDOFFS.md) | `RemMap::Agent_HND004_HandoffAuditLogWithoutChain` | `100836` |
| Agent Memory or Handoff Store Writable by Any Agent | [HND005](https://github.com/remmapai/remmap/blob/main/docs/SIGNED-HANDOFFS.md) | `RemMap::Agent_HND005_SharedAgentStoreUnrestrictedWrite` | `100837` |
| Unreviewed Agent Self-Modification | [SLF001](https://github.com/remmapai/remmap/blob/main/docs/SELF-IMPROVEMENT.md) | `RemMap::Agent_SLF001_UnreviewedAgentSelfModification` | `100838` |
| Unbounded Agent Self-Improvement Loop | [SLF002](https://github.com/remmapai/remmap/blob/main/docs/SELF-IMPROVEMENT.md) | `RemMap::Agent_SLF002_UnboundedAgentSelfImprovement` | `100839` |
| Agent Can Grant Itself Permissions | [SLF003](https://github.com/remmapai/remmap/blob/main/docs/SELF-IMPROVEMENT.md) | `RemMap::Agent_SLF003_SelfGrantedPermissions` | `100840` |
| Automatic Merge of Self-Generated Agent Changes | [SLF004](https://github.com/remmapai/remmap/blob/main/docs/SELF-IMPROVEMENT.md) | `RemMap::Agent_SLF004_AutomaticMergeAgentChanges` | `100841` |
| Independent Agent Tool Calls Executed Serially | [TRJ001](https://github.com/remmapai/remmap/blob/main/docs/TRAJECTORY-ANALYSIS.md) | `RemMap::Agent_TRJ001_SerialIndependentToolCalls` | `100842` |
| Cumulative Agent Latency Concentrated in One Operation | [TRJ002](https://github.com/remmapai/remmap/blob/main/docs/TRAJECTORY-ANALYSIS.md) | `RemMap::Agent_TRJ002_ConcentratedAgentLatency` | `100843` |
| Repeated Agent Failures with a Shared Cause | [TRJ003](https://github.com/remmapai/remmap/blob/main/docs/TRAJECTORY-ANALYSIS.md) | `RemMap::Agent_TRJ003_RepeatedAgentFailures` | `100844` |
| Unhandled Tool Error Forwarded to a Model | [TRJ004](https://github.com/remmapai/remmap/blob/main/docs/TRAJECTORY-ANALYSIS.md) | `RemMap::Agent_TRJ004_ForwardedUnhandledToolError` | `100845` |
| Tail Latency in Repeated Agent Operations | [TRJ005](https://github.com/remmapai/remmap/blob/main/docs/TRAJECTORY-ANALYSIS.md) | `RemMap::Agent_TRJ005_TailLatency` | `100846` |
| Configured Agent Fallback Did Not Trigger | [TRJ006](https://github.com/remmapai/remmap/blob/main/docs/TRAJECTORY-ANALYSIS.md) | `RemMap::Agent_TRJ006_FallbackNotTriggered` | `100847` |
| Full File Delivered After a Small Change | [CTD001](https://github.com/remmapai/remmap/blob/main/docs/CONTEXT-DELIVERY.md) | `RemMap::Agent_CTD001_WholeFileAfterSmallChange` | `100848` |
| Unchanged File Repeatedly Delivered to Context | [CTD002](https://github.com/remmapai/remmap/blob/main/docs/CONTEXT-DELIVERY.md) | `RemMap::Agent_CTD002_RepeatedUnchangedFileContext` | `100849` |
| Large File Delivered for a Localized Task | [CTD003](https://github.com/remmapai/remmap/blob/main/docs/CONTEXT-DELIVERY.md) | `RemMap::Agent_CTD003_LargeFileForLocalizedTask` | `100850` |
| Coding Agent Configured to Always Deliver Whole Files | [CTD004](https://github.com/remmapai/remmap/blob/main/docs/CONTEXT-DELIVERY.md) | `RemMap::Agent_CTD004_ConfiguredWholeFileContext` | `100851` |

Forward individual findings as JSONL, OCSF, or ECS, one event per line, from `remmap scan traces/ --modules behavior-baseline,semantic-cache,signed-handoffs,self-improvement,trajectory-analysis,context-delivery --format jsonl`. These optional modules must be enabled explicitly. The behavior-baseline module requires a baseline learned from reviewed reference sessions; see its linked documentation.

TRJ and CTD detections are low-severity optimization events and have no attack mappings. The security detections include MITRE ATT&CK and ATLAS mappings. All of these detections also match the corresponding Splunk and Elastic SARIF ingestion events and RemMap Zeek notices. Baselined findings are excluded. SMC001, an informational semantic-caching opportunity, is not treated as a security or monitoring alert.

Examples are in `tests/fixtures/agent_behavior_cache_findings.json`.

## MITRE ATLAS and ATT&CK

152 AI security detections are mapped to specific techniques in MITRE ATLAS 2026.12 and MITRE ATT&CK Enterprise 20.2. See the [searchable mapping table](mappings/README.md) or the [JSON catalog](mappings/mitre-mappings.json).

Wazuh rules retain ATT&CK IDs in `<mitre>` and add alert groups such as `mitre_atlas_aml_t0051_001`.

The [AI advisory catalog](mappings/ai-advisories.json) lists affected products, affected versions, and sources for the AI service advisories detected by this pack.

Run `python3 mappings/check_mitre_mappings.py` to verify mapped identifiers against the pinned MITRE data.
