"""Zero-dependency HTML report exporter for BastionLens AnalysisReports."""

from __future__ import annotations

import html

from .models import AnalysisReport

_BADGE_COLORS = {
    "benign": ("#065f46", "#d1fae5"),
    "suspicious": ("#92400e", "#fef3c7"),
    "high_risk": ("#9a3412", "#ffedd5"),
    "critical": ("#991b1b", "#fee2e2"),
}


def render_html_report(report: AnalysisReport) -> str:
    fg, bg = _BADGE_COLORS.get(report.verdict, ("#1e293b", "#e2e8f0"))
    esc = html.escape

    finding_cards = []
    for f in report.findings:
        cites_html = "".join(
            f"<li><code>L{c.line_number}</code> [{esc(c.timestamp)}] "
            f"<strong>{esc(c.status or 'unknown')}</strong> &mdash; <code>{esc(c.command)}</code></li>"
            for c in f.citations
        )
        finding_cards.append(
            f"""
            <article class="card">
              <div class="card-head">
                <div>
                  <span class="rule">{esc(f.rule_id)}</span>
                  <strong>{esc(f.title)}</strong>
                </div>
                <span class="pill">{esc(f.severity.upper())} · {esc(f.technique_id)} (+{f.score_delta})</span>
              </div>
              <p class="muted">{esc(f.tactic)} · Confidence {int(f.confidence * 100)}%</p>
              <p>{esc(f.explanation)}</p>
              <ul class="cites">{cites_html}</ul>
              <p class="rem"><strong>Remediation:</strong> {esc(f.remediation)}</p>
            </article>
            """
        )

    findings_body = (
        "\n".join(finding_cards)
        if finding_cards
        else '<p class="empty">No risky commands or behavioral anomalies detected.</p>'
    )
    inj_banner = (
        '<div class="alert">Prompt-injection phrasing detected inside attacker command log and neutralized.</div>'
        if report.prompt_injection_detected
        else ""
    )
    llm_block = (
        f'<section class="card"><h3>Verified LLM Narrative</h3><p>{esc(report.llm_narrative)}</p></section>'
        if report.llm_narrative
        else ""
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>BastionLens Report — {esc(report.session_id)}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background:#f8fafc; color:#0f172a; margin:0; padding:32px; }}
    .wrap {{ max-width: 900px; margin: 0 auto; }}
    header {{ display:flex; justify-content:space-between; align-items:center; border-bottom:2px solid #1e3a5f; padding-bottom:14px; margin-bottom:20px; }}
    h1 {{ margin:0; font-size:22px; color:#1e3a5f; }}
    .badge {{ background:{bg}; color:{fg}; padding:6px 12px; border-radius:999px; font-weight:700; font-size:13px; }}
    .stats {{ display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin-bottom:18px; }}
    .stat {{ background:#fff; border:1px solid #cbd5e1; border-radius:8px; padding:12px; }}
    .stat .k {{ font-size:11px; text-transform:uppercase; color:#64748b; letter-spacing:.05em; }}
    .stat .v {{ font-size:20px; font-weight:700; margin-top:4px; }}
    .card {{ background:#fff; border:1px solid #cbd5e1; border-radius:8px; padding:14px 16px; margin-bottom:12px; }}
    .card-head {{ display:flex; justify-content:space-between; gap:12px; align-items:center; margin-bottom:4px; }}
    .rule {{ font-family:monospace; background:#eff6ff; color:#1e3a5f; padding:2px 6px; border-radius:4px; margin-right:6px; font-size:12px; }}
    .pill {{ font-family:monospace; font-size:11px; background:#f1f5f9; padding:3px 8px; border-radius:4px; color:#334155; white-space:nowrap; }}
    .muted {{ color:#475569; font-size:12px; margin:2px 0 8px; }}
    .cites {{ background:#f8fafc; border:1px solid #e2e8f0; border-radius:6px; padding:10px 10px 10px 26px; font-size:12px; margin:8px 0; }}
    .cites code {{ background:#e2e8f0; padding:1px 4px; border-radius:3px; }}
    .rem {{ font-size:13px; color:#0f172a; margin-bottom:0; }}
    .alert {{ background:#fef2f2; border:1px solid #fca5a5; color:#991b1b; padding:10px 14px; border-radius:8px; margin-bottom:14px; font-weight:600; font-size:13px; }}
    .empty {{ color:#065f46; background:#ecfdf5; border:1px solid #a7f3d0; padding:14px; border-radius:8px; }}
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>BastionLens — Session Security Report</h1>
        <div class="muted">{esc(report.session_id)} · User: {esc(report.username)} ({esc(report.role)}) · Mode: {esc(report.analysis_mode)}</div>
      </div>
      <div class="badge">{esc(report.verdict.upper())} · {report.risk_score}/100</div>
    </header>
    {inj_banner}
    <p>{esc(report.summary)}</p>
    <div class="stats">
      <div class="stat"><div class="k">Risk Score</div><div class="v">{report.risk_score}/100</div></div>
      <div class="stat"><div class="k">Commands</div><div class="v">{report.total_commands}</div></div>
      <div class="stat"><div class="k">Blocked</div><div class="v">{report.blocked_commands}</div></div>
      <div class="stat"><div class="k">Findings</div><div class="v">{len(report.findings)}</div></div>
    </div>
    {llm_block}
    {findings_body}
  </div>
</body>
</html>
"""
