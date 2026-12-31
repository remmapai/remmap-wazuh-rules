# Changelog

## [Unreleased]

### Added

- Added runtime detections for agent framework code execution without isolation (A2A030), LiteLLM authentication fail-open events (GWY007), Ollama wildcard browser origins (MDL043), and disabled vLLM prefix caching (OPT028). Included positive and negative fixtures.

## [0.3.1] - 2026-12-31

### Added

- Added detections for RemMap MCP043 and MCP044 findings, MCP and AI agent runtime transmission of environment values (including at server startup), and ARTEX step-marked probes, files, and accounts. Included positive and negative fixtures.

## [0.3.0] - 2026-12-31

### Added

- Added detections and positive and negative fixtures for RemMap MCP034–MCP041, MDL041, and MDL042, including LangGraph checkpoint deserialization and disabled agent tool approval, and for Pulumi, Godot, Gmail MCP, and ARTEX advisories (CVE-2026-82515, CVE-2026-82516, CVE-2026-161559, CVE-2026-161558, CVE-2026-147689, CVE-2026-162806, and CVE-2026-162840).

- Added detections and positive and negative fixtures for pullfrog Codex configuration changes (CVE-2026-162880), ARTEX agent traffic access (CVE-2026-162817), and ARTEX browser access to internal destinations (CVE-2026-162831).

- Added Wazuh rules 100715–100718 for ARTEX self-declared assessment User-Agents, run markers in browser User-Agents, and Docker-related User-Agents, including higher-severity alerts for Docker API ports 2375 and 2376. Included positive and negative log fixtures. Total rules: 103 → 107.
