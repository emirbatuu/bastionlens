"""Command-line entrypoint for BastionLens (`python3 -m bastionlens`)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .analyzer import analyze_session
from .html_report import render_html_report
from .llm_adapter import OpenAICompatibleNarrator
from .mcp_server import serve_stdio
from .parser import parse_jsonl_file


def _print_text_report(report_dict: dict) -> None:
    print(f"Session:   {report_dict['session_id']} ({report_dict['username']}/{report_dict['role']})")
    print(f"Score:     {report_dict['risk_score']}/100  [{report_dict['verdict'].upper()}]")
    print(f"Mode:      {report_dict['analysis_mode']}  ({report_dict['latency_ms']:.2f} ms)")
    if report_dict["prompt_injection_detected"]:
        print("Warning:   Prompt-injection attempt detected and neutralized.")
    if report_dict["mitre_techniques"]:
        print(f"ATT&CK:    {', '.join(report_dict['mitre_techniques'])}")
    print(f"Summary:   {report_dict['summary']}")
    for f in report_dict["findings"]:
        print(f"\n  [{f['severity'].upper()}] {f['rule_id']} {f['title']} ({f['technique_id']}, +{f['score_delta']})")
        print(f"    {f['explanation']}")
        for c in f["citations"]:
            print(f"    - L{c['line_number']} [{c['timestamp']}] ({c['status']}) {c['command']}")
        print(f"    Fix: {f['remediation']}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="bastionlens",
        description="Offline-first SSH bastion session analyst, ATT&CK detector, eval harness, and MCP server.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_analyze = sub.add_parser("analyze", help="Analyze a single .jsonl session log")
    p_analyze.add_argument("log_file", help="Path to ssh-pam-proxy .jsonl session file")
    p_analyze.add_argument("--json", action="store_true", help="Print JSON output")
    p_analyze.add_argument("--html", help="Optional path to export a standalone HTML report")
    p_analyze.add_argument("--use-llm", action="store_true", help="Enable optional LLM narrator from env vars")

    p_scan = sub.add_parser("scan-dir", help="Scan and rank all .jsonl files in a directory")
    p_scan.add_argument("logs_dir", help="Directory containing .jsonl session logs")
    p_scan.add_argument("--min-score", type=int, default=0, help="Only show sessions scoring >= min-score")
    p_scan.add_argument("--json", action="store_true", help="Print JSON output")

    p_eval = sub.add_parser("eval", help="Run the 60-session labeled evaluation benchmark")
    p_eval.add_argument("--json-out", help="Write evaluation metrics JSON to a file")

    p_mcp = sub.add_parser("mcp", help="Run the JSON-RPC 2.0 MCP server over stdio")
    p_mcp.add_argument("--logs-dir", default="examples/demo_logs", help="Directory containing .jsonl logs")

    args = parser.parse_args(argv)

    if args.command == "analyze":
        narrator = OpenAICompatibleNarrator.from_env() if args.use_llm else None
        report = analyze_session(parse_jsonl_file(args.log_file), llm_narrator=narrator)
        if args.html:
            Path(args.html).write_text(render_html_report(report), encoding="utf-8")
        if args.json:
            print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
        else:
            _print_text_report(report.to_dict())
        return 0

    if args.command == "scan-dir":
        root = Path(args.logs_dir)
        if not root.is_dir():
            print(f"Error: directory not found: {root}", file=sys.stderr)
            return 1
        rows = []
        for fp in sorted(root.glob("*.jsonl")):
            rep = analyze_session(parse_jsonl_file(fp))
            if rep.risk_score >= args.min_score:
                rows.append(
                    {
                        "session_file": fp.name,
                        "username": rep.username,
                        "role": rep.role,
                        "risk_score": rep.risk_score,
                        "verdict": rep.verdict,
                        "findings": len(rep.findings),
                        "techniques": list(rep.mitre_techniques),
                    }
                )
        rows.sort(key=lambda r: r["risk_score"], reverse=True)
        if args.json:
            print(json.dumps(rows, indent=2, ensure_ascii=False))
        else:
            print(f"{'SCORE':>5}  {'VERDICT':<11}  {'USER/ROLE':<16}  {'FILE'}")
            for r in rows:
                ur = f"{r['username']}/{r['role']}"
                print(f"{r['risk_score']:>5}  {r['verdict']:<11}  {ur:<16}  {r['session_file']}")
        return 0

    if args.command == "eval":
        from eval.run_eval import format_metrics_table, run_evaluation

        metrics = run_evaluation()
        if args.json_out:
            Path(args.json_out).write_text(json.dumps(metrics, indent=2), encoding="utf-8")
        print(format_metrics_table(metrics))
        return 0

    if args.command == "mcp":
        serve_stdio(args.logs_dir)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
