from __future__ import annotations

import io
import json
from pathlib import Path

from bastionlens.mcp_server import handle_jsonrpc_request, serve_stdio

DEMO_DIR = Path(__file__).resolve().parent.parent / "examples" / "demo_logs"


def _call_tool(name: str, arguments: dict) -> dict:
    resp = handle_jsonrpc_request(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}},
        DEMO_DIR,
    )
    assert resp is not None
    result = resp["result"]
    return {
        "isError": result["isError"],
        "data": json.loads(result["content"][0]["text"]),
    }


def test_mcp_initialize_and_tools_list() -> None:
    init_resp = handle_jsonrpc_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}, DEMO_DIR)
    assert init_resp is not None
    assert init_resp["result"]["serverInfo"]["name"] == "bastionlens-mcp"

    notif = handle_jsonrpc_request({"jsonrpc": "2.0", "method": "notifications/initialized"}, DEMO_DIR)
    assert notif is None

    list_resp = handle_jsonrpc_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, DEMO_DIR)
    assert list_resp is not None
    names = {t["name"] for t in list_resp["result"]["tools"]}
    assert names == {
        "list_sessions",
        "analyze_session",
        "get_high_risk_alerts",
        "explain_technique",
        "search_commands",
    }


def test_mcp_tools_end_to_end_and_blocks_path_traversal() -> None:
    sessions = _call_tool("list_sessions", {"limit": 10})
    assert sessions["isError"] is False
    assert sessions["data"]["count"] == 4

    analysis = _call_tool("analyze_session", {"session_file": "demo_kill_chain.jsonl"})
    assert analysis["isError"] is False
    assert analysis["data"]["verdict"] == "critical"

    traversal = _call_tool("analyze_session", {"session_file": "../../etc/passwd"})
    assert traversal["isError"] is True

    alerts = _call_tool("get_high_risk_alerts", {"min_score": 50})
    assert alerts["isError"] is False
    assert alerts["data"]["count"] >= 2

    tech = _call_tool("explain_technique", {"technique_id": "T1003.008"})
    assert tech["isError"] is False
    assert "shadow" in tech["data"]["name"]

    search = _call_tool("search_commands", {"query": "shadow"})
    assert search["isError"] is False
    assert search["data"]["count"] >= 1


def test_mcp_serve_stdio_roundtrip() -> None:
    stdin = io.StringIO(
        '{"jsonrpc":"2.0","id":1,"method":"ping"}\n'
        'not-json\n'
        '{"jsonrpc":"2.0","id":2,"method":"unknown/method"}\n'
    )
    stdout = io.StringIO()
    serve_stdio(DEMO_DIR, stdin=stdin, stdout=stdout)
    lines = [json.loads(line) for line in stdout.getvalue().splitlines()]
    assert len(lines) == 3
    assert lines[0]["result"] == {}
    assert lines[1]["error"]["code"] == -32700
    assert lines[2]["error"]["code"] == -32601
