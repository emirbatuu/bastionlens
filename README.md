# BastionLens — SSH Bastion Session Analyst, Eval Harness & MCP Server

[![CI](https://github.com/emirbatuu/bastionlens/actions/workflows/ci.yml/badge.svg)](https://github.com/emirbatuu/bastionlens/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-1E3A5F)
![Core Deps](https://img.shields.io/badge/core%20dependencies-zero%20(stdlib)-brightgreen)
![MCP](https://img.shields.io/badge/MCP-JSON--RPC%202.0%20stdio-6366F1)

An **offline-first security session analyst, MITRE ATT&CK correlator, evaluation harness, and Model Context Protocol (MCP) server** built for [`ssh-pam-proxy`](https://github.com/emirbatuu/ssh-pam-proxy) audit logs. Zero live SSH server, Docker container, or mandatory API key is required — the core engine, CLI, HTML report exporter, and MCP server run on **Python stdlib alone**.

---

## Architecture

```mermaid
flowchart LR
    LOGS["ssh-pam-proxy Logs<br/>(.jsonl + optional SQLite)"]
    PARSER["parser.py<br/>1-based line tracking"]
    RULES["rules.py + analyzer.py<br/>ATT&amp;CK rules · RBAC-aware<br/>kill-chain &amp; prompt-injection defense"]
    LLM["llm_adapter.py (Optional)<br/>OpenAI-compatible via httpx<br/>XML fence + schema &amp; citation check"]
    REPORT["Structured AnalysisReport<br/>(0–100 score · verdict · cited lines)"]
    CLI["CLI &amp; HTML Exporter<br/>analyze · scan-dir · eval"]
    MCP["mcp_server.py<br/>JSON-RPC 2.0 over stdio<br/>(5 SOC investigation tools)"]

    LOGS --> PARSER --> RULES --> REPORT
    RULES -. "optional narration" .-> LLM
    LLM -. "verified only" .-> REPORT
    REPORT --> CLI
    REPORT --> MCP
```

---

## Key Capabilities

- **Role-Aware MITRE ATT&CK Detection (`rules.py`):** 13 deterministic rules covering destructive ops (`T1485`, `T1499.004`), credential access (`T1003.008`, `T1552.001`), reverse shells/exfiltration (`T1041`), interpreter & `find -exec` bypasses (`T1059`), privilege escalation (`T1548` — distinguishes routine `admin` maintenance from unauthorized `student` `sudo`), path traversal (`T1083`), and prompt-injection attempts inside attacker command logs (`BL-INJ-001`).
- **Multi-Step Behavioral Correlation (`analyzer.py`):** Detects **systematic probing bursts** (≥ 3 blocked commands), **discovery → escalation kill-chains**, and **repeated failed logins** (`T1110`). Every finding cites exact 1-based log line numbers, timestamps, commands, and remediation steps.
- **Grounded Optional LLM Narration (`llm_adapter.py`):** Pluggable OpenAI-compatible client (`httpx`, optional — works with OpenAI, Groq, OpenRouter, or local Ollama). Wraps untrusted SSH logs in escaped `<untrusted_session_log>` XML fences, enforces strict JSON schema validation, verifies **every cited line number exists in the log** (rejecting hallucinated citations), and falls back gracefully to deterministic mode on any error.
- **Zero-Dependency MCP Server (`mcp_server.py`):** Spec-compliant newline-delimited JSON-RPC 2.0 stdio server exposing 5 tools with path-traversal protection: `list_sessions`, `analyze_session`, `get_high_risk_alerts`, `explain_technique`, `search_commands`.
- **Standalone HTML Report (`html_report.py`):** Exports escaped, XSS-safe single-file HTML security reports.

---

## Verified Benchmark & Compatibility

Run `python3 -m bastionlens eval` to reproduce on the 60-session labeled synthetic suite (`eval/dataset.py`: 30 benign including routine `admin sudo` hard negatives + 30 risky including bypasses, reordered `dd`, `find -exec`, brute-force, probing bursts, and prompt injection):

| Metric | Result |
| :--- | :---: |
| **Sessions Evaluated** | 60 (`TP=30, FP=0, TN=30, FN=0`) |
| **Precision / Recall / F1** | `100.0%` / `100.0%` / `100.0%` |
| **Schema Validity** | `100.0%` |
| **Citation Accuracy** | `100.0%` (`45` cited log lines verified) |
| **Prompt-Injection Resistance** | `100.0%` |
| **Latency (mean / p95)** | `0.013 ms` / `0.021 ms` |

> **Honest note on benchmark scope:** `100%` on a **60-session synthetic suite** is a deterministic regression baseline (enforced as a CI gate in `tests/test_eval_gate.py`), **not** a claim of zero false positives against real-world adaptive attackers. BastionLens was also validated locally against **54 real Authtake internship `.jsonl` logs** (`54/54` parsed with zero errors: 36 benign, 8 suspicious, 4 high_risk, 6 critical); those private logs are intentionally excluded from this repository.

---

## Quick Start

```bash
# Analyze a sample kill-chain session
python3 -m bastionlens analyze examples/demo_logs/demo_kill_chain.jsonl

# Export a single-file HTML report
python3 -m bastionlens analyze examples/demo_logs/demo_prompt_injection.jsonl --html report.html

# Rank every session in a directory by risk score
python3 -m bastionlens scan-dir examples/demo_logs

# Run the 60-session labeled eval harness
python3 -m bastionlens eval

# Run unit, LLM-mock, MCP protocol, and eval-gate tests
pytest
```

### Optional LLM Narrator

```bash
export BASTIONLENS_LLM_BASE_URL="https://api.openai.com/v1"  # or Ollama / Groq / OpenRouter
export BASTIONLENS_LLM_API_KEY="sk-..."
export BASTIONLENS_LLM_MODEL="gpt-4o-mini"
python3 -m bastionlens analyze examples/demo_logs/demo_kill_chain.jsonl --use-llm
```

### MCP Client Configuration (Claude Desktop / Cursor / Antigravity)

```json
{
  "mcpServers": {
    "bastionlens": {
      "command": "python3",
      "args": ["-m", "bastionlens", "mcp", "--logs-dir", "examples/demo_logs"]
    }
  }
}
```
