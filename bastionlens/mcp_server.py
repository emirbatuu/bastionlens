"""Zero-dependency Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio.

Exposes 5 SOC investigation tools backed by BastionLens:
  - list_sessions
  - analyze_session
  - get_high_risk_alerts
  - explain_technique
  - search_commands
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from .analyzer import analyze_session
from .parser import parse_jsonl_file
from .rules import TECHNIQUE_CATALOG

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "bastionlens-mcp", "version": "0.1.0"}

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "list_sessions",
        "description": "List available ssh-pam-proxy .jsonl session logs with basic risk scores.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 25},
            },
        },
    },
    {
        "name": "analyze_session",
        "description": "Analyze one SSH bastion session (.jsonl) with MITRE ATT&CK findings and cited lines.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_file": {
                    "type": "string",
                    "description": "Filename inside logs_dir (e.g. demo_attack.jsonl). Path traversal is blocked.",
                },
            },
            "required": ["session_file"],
        },
    },
    {
        "name": "get_high_risk_alerts",
        "description": "Return sessions scoring at or above min_score across logs_dir.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "min_score": {"type": "integer", "minimum": 0, "maximum": 100, "default": 50},
            },
        },
    },
    {
        "name": "explain_technique",
        "description": "Return metadata for a MITRE ATT&CK technique ID (e.g. T1003.008, T1548).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "technique_id": {"type": "string"},
            },
            "required": ["technique_id"],
        },
    },
    {
        "name": "search_commands",
        "description": "Search commands across .jsonl sessions by case-insensitive substring.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
            },
            "required": ["query"],
        },
    },
]


def _resolve_safe_log(logs_dir: Path, filename: str) -> Path:
    """Resolve a session filename strictly inside logs_dir (prevents path traversal)."""
    if not filename or "/" in filename or "\\" in filename or ".." in filename:
        raise ValueError("Invalid session_file name (must be a bare filename inside logs_dir).")
    root = logs_dir.resolve()
    candidate = (root / filename).resolve()
    if candidate.parent != root or candidate.suffix != ".jsonl" or not candidate.is_file():
        raise FileNotFoundError(f"Session log not found: {filename}")
    return candidate


def _json_text_result(payload: Any, *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=False)}],
        "isError": is_error,
    }


def _call_tool(logs_dir: Path, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if not logs_dir.is_dir():
        return _json_text_result({"error": f"logs_dir does not exist: {logs_dir}"}, is_error=True)

    if name == "list_sessions":
        limit = int(arguments.get("limit", 25))
        limit = max(1, min(limit, 200))
        files = sorted(logs_dir.glob("*.jsonl"))
        rows = []
        for fp in files[:limit]:
            session = parse_jsonl_file(fp)
            report = analyze_session(session)
            rows.append(
                {
                    "session_file": fp.name,
                    "username": report.username,
                    "role": report.role,
                    "risk_score": report.risk_score,
                    "verdict": report.verdict,
                    "total_commands": report.total_commands,
                    "blocked_commands": report.blocked_commands,
                    "mitre_techniques": list(report.mitre_techniques),
                }
            )
        rows.sort(key=lambda r: r["risk_score"], reverse=True)
        return _json_text_result({"count": len(rows), "sessions": rows})

    if name == "analyze_session":
        filename = str(arguments.get("session_file", ""))
        try:
            fp = _resolve_safe_log(logs_dir, filename)
        except (ValueError, FileNotFoundError) as exc:
            return _json_text_result({"error": str(exc)}, is_error=True)
        report = analyze_session(parse_jsonl_file(fp))
        return _json_text_result(report.to_dict())

    if name == "get_high_risk_alerts":
        min_score = max(0, min(100, int(arguments.get("min_score", 50))))
        alerts = []
        for fp in sorted(logs_dir.glob("*.jsonl")):
            report = analyze_session(parse_jsonl_file(fp))
            if report.risk_score >= min_score:
                alerts.append(
                    {
                        "session_file": fp.name,
                        "username": report.username,
                        "role": report.role,
                        "risk_score": report.risk_score,
                        "verdict": report.verdict,
                        "summary": report.summary,
                        "mitre_techniques": list(report.mitre_techniques),
                    }
                )
        alerts.sort(key=lambda r: r["risk_score"], reverse=True)
        return _json_text_result({"min_score": min_score, "count": len(alerts), "alerts": alerts})

    if name == "explain_technique":
        tid = str(arguments.get("technique_id", "")).strip().upper()
        info = TECHNIQUE_CATALOG.get(tid)
        if not info:
            return _json_text_result(
                {"error": f"Unknown technique_id: {tid}", "available": sorted(TECHNIQUE_CATALOG)},
                is_error=True,
            )
        return _json_text_result({"technique_id": tid, **info})

    if name == "search_commands":
        query = str(arguments.get("query", "")).strip().lower()
        if not query:
            return _json_text_result({"error": "query must be non-empty"}, is_error=True)
        limit = max(1, min(100, int(arguments.get("limit", 20))))
        matches = []
        for fp in sorted(logs_dir.glob("*.jsonl")):
            session = parse_jsonl_file(fp)
            for ev in session.events:
                if ev.event == "command" and ev.command and query in ev.command.lower():
                    matches.append(
                        {
                            "session_file": fp.name,
                            "line_number": ev.line_number,
                            "timestamp": ev.timestamp,
                            "username": session.username,
                            "role": session.role,
                            "status": ev.status,
                            "command": ev.command,
                        }
                    )
                    if len(matches) >= limit:
                        return _json_text_result({"query": query, "count": len(matches), "matches": matches})
        return _json_text_result({"query": query, "count": len(matches), "matches": matches})

    return _json_text_result({"error": f"Unknown tool: {name}"}, is_error=True)


def handle_jsonrpc_request(request: dict[str, Any], logs_dir: Path) -> dict[str, Any] | None:
    """Process one JSON-RPC 2.0 MCP message; returns None for notifications."""
    req_id = request.get("id")
    method = request.get("method")
    params = request.get("params") or {}

    if not isinstance(params, dict):
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32602, "message": "Invalid params (expected object)"},
        }

    # Notifications do not receive a response
    if req_id is None and isinstance(method, str) and method.startswith("notifications/"):
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_DEFINITIONS}}

    if method == "tools/call":
        name = params.get("name")
        arguments = params.get("arguments") or {}
        if not isinstance(name, str) or not isinstance(arguments, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "tools/call requires string name and object arguments"},
            }
        return {"jsonrpc": "2.0", "id": req_id, "result": _call_tool(logs_dir, name, arguments)}

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio(logs_dir: str | Path, *, stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> None:
    """Run newline-delimited JSON-RPC 2.0 MCP server loop on stdio."""
    root = Path(logs_dir)
    for line in stdin:
        stripped = line.strip()
        if not stripped:
            continue
        try:
            req = json.loads(stripped)
            if not isinstance(req, dict):
                raise ValueError("JSON-RPC message must be an object")
        except (json.JSONDecodeError, ValueError) as exc:
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            stdout.write(json.dumps(err) + "\n")
            stdout.flush()
            continue

        resp = handle_jsonrpc_request(req, root)
        if resp is not None:
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()
