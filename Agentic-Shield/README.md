# Agentic-Chef — Modular Defensive Tool Suite for Agentic SOCs

Standalone, zero-credential, PBAC-ready defensive microservices designed to plug directly into **VaultSOC Tool Vault Gateway**, **MCP servers**, **SOAR playbooks**, or standalone analyst workflows.

Each subfolder is an independent containerized tool with a consistent security contract: non-root execution, strict resource caps, zero `eval`/shell, and `untrusted_output: true` taint handling.

## Tools

| Folder | Tool | Gateway Name | Default Port | Purpose |
| --- | --- | --- | :---: | --- |
| [`chef/`](chef/) | **Agentic-Chef Decoder** | `decode.auto_chef` | `8030` | Hybrid neuro-symbolic CyberChef-style decoder (18 deterministic transforms + beam search + optional whitelisted AI recipe planner + CyberChef JSON export + defanged `PROVISIONAL` IOCs + `IPI`/`INC` taint scan). |
| [`phishtool/`](phishtool/) | **PhishTool Analyzer** *(copy)* | `phish.analyze_payload` | `8010` | Deterministic email/EML parser (no HTML rendering), DNS/WHOIS, SSRF-guarded redirect probes, and phishing risk scoring. *(Original remains live at `triage-agent-workflow/phishtool/` so running experiments are undisturbed.)* |

## Planned Tool Slots
- `cmd-analyzer/` — Extract `triage-agent-workflow/tool-gateway/cmd_analyzer.py` as a standalone LOLBin/GTFOBin CLI analyser microservice.
- `agentic-tempo/` — Extract machine-speed autonomous-attack burst/tempo analyser (`PB-012`) as a standalone microservice.
