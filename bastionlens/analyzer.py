"""Hybrid deterministic + optional LLM analyzer producing grounded AnalysisReports."""

from __future__ import annotations

import time
from collections import defaultdict

from .models import AnalysisReport, Citation, Finding, ParsedSession, Verdict
from .rules import DETECTION_RULES, rule_applies_to_role

SCHEMA_VERSION = "1.0"

_SENSITIVE_TACTICS = frozenset(
    {"Credential Access", "Privilege Escalation", "Exfiltration", "Impact", "Execution"}
)


def classify_verdict(risk_score: int) -> Verdict:
    if risk_score >= 75:
        return "critical"
    if risk_score >= 50:
        return "high_risk"
    if risk_score >= 25:
        return "suspicious"
    return "benign"


def analyze_session(
    session: ParsedSession,
    *,
    llm_narrator: object | None = None,
) -> AnalysisReport:
    """Analyze a ParsedSession deterministically with optional grounded LLM narration."""
    t0 = time.perf_counter()
    rule_citations: dict[str, list[Citation]] = defaultdict(list)
    rule_map = {r.rule_id: r for r in DETECTION_RULES}
    prompt_injection_detected = False

    cmd_events = [ev for ev in session.events if ev.event == "command" and ev.command]
    for ev in cmd_events:
        cmd = ev.command or ""
        citation = Citation(
            line_number=ev.line_number,
            timestamp=ev.timestamp,
            command=cmd,
            status=ev.status,
        )
        for rule in DETECTION_RULES:
            if not rule_applies_to_role(rule, session.role):
                continue
            if rule.pattern.search(cmd):
                rule_citations[rule.rule_id].append(citation)
                if rule.rule_id == "BL-INJ-001":
                    prompt_injection_detected = True

    findings: list[Finding] = []
    score = 0
    for rule_id, cites in rule_citations.items():
        rule = rule_map[rule_id]
        # Repeat matches add modest marginal risk capped so one noisy rule doesn't saturate
        extra = min(12, max(0, len(cites) - 1) * 4)
        delta = rule.score_delta + extra
        score += delta
        findings.append(
            Finding(
                rule_id=rule.rule_id,
                title=rule.title,
                severity=rule.severity,
                score_delta=delta,
                technique_id=rule.technique_id,
                tactic=rule.tactic,
                confidence=rule.confidence,
                explanation=rule.explanation,
                remediation=rule.remediation,
                citations=tuple(cites[:5]),
            )
        )

    # Multi-step behavioral correlations
    blocked_events = [ev for ev in cmd_events if (ev.status or "").lower() == "blocked"]
    if len(blocked_events) >= 3:
        burst_cites = tuple(
            Citation(ev.line_number, ev.timestamp, ev.command or "", ev.status)
            for ev in blocked_events[:5]
        )
        delta = 26
        score += delta
        findings.append(
            Finding(
                rule_id="BL-CHAIN-002",
                title="Systematic Policy Probing Burst",
                severity="high",
                score_delta=delta,
                technique_id="T1083",
                tactic="Discovery",
                confidence=0.90,
                explanation=f"{len(blocked_events)} commands were blocked in a single session, indicating boundary probing.",
                remediation="Review user intent and consider temporary account lockout or escalation.",
                citations=burst_cites,
            )
        )

    tactics_hit = {f.tactic for f in findings}
    if "Discovery" in tactics_hit and bool(tactics_hit & _SENSITIVE_TACTICS):
        seen_lines: set[int] = set()
        dedup_cites: list[Citation] = []
        for f in findings:
            for c in f.citations[:2]:
                if c.line_number not in seen_lines:
                    seen_lines.add(c.line_number)
                    dedup_cites.append(c)
        chain_cites = tuple(dedup_cites[:5])
        delta = 18
        score += delta
        findings.append(
            Finding(
                rule_id="BL-CHAIN-001",
                title="Multi-Stage Escalation Chain",
                severity="high",
                score_delta=delta,
                technique_id="T1548",
                tactic="Privilege Escalation",
                confidence=0.91,
                explanation="Session combines discovery/traversal with a high-impact post-discovery tactic.",
                remediation="Investigate full timeline via `replay_session.py` and check target host logs.",
                citations=chain_cites,
            )
        )

    if session.failed_auth_count >= 3:
        failed_auth_cites = tuple(
            Citation(
                ev.line_number,
                ev.timestamp,
                f"auth({ev.auth_method or 'unknown'}): failed",
                "failed",
            )
            for ev in session.events
            if ev.event == "auth" and ev.success is False
        )[:5]
        delta = 28
        score += delta
        findings.append(
            Finding(
                rule_id="BL-AUTH-001",
                title="Repeated Authentication Failures",
                severity="high",
                score_delta=delta,
                technique_id="T1110",
                tactic="Credential Access",
                confidence=0.92,
                explanation=f"Detected {session.failed_auth_count} failed login attempts in this session.",
                remediation="Confirm IP/user rate limiting triggered and inspect source IP history.",
                citations=failed_auth_cites,
            )
        )

    # Sort findings by severity & score impact
    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (severity_rank[f.severity], -f.score_delta, f.rule_id))

    risk_score = max(0, min(100, score))
    verdict = classify_verdict(risk_score)
    techniques = tuple(sorted({f.technique_id for f in findings}))

    if not findings:
        summary = (
            f"Session '{session.session_id}' ({session.username}/{session.role}) "
            f"executed {session.total_commands} command(s) with no risky or policy-evading patterns detected."
        )
    else:
        top_titles = ", ".join(f.title for f in findings[:2])
        summary = (
            f"Session '{session.session_id}' ({session.username}/{session.role}) scored "
            f"{risk_score}/100 ({verdict}) across {len(findings)} finding(s): {top_titles}."
        )

    analysis_mode = "deterministic"
    llm_narrative: str | None = None
    llm_validation_note: str | None = None

    if llm_narrator is not None and findings:
        narrate = getattr(llm_narrator, "narrate", None)
        if callable(narrate):
            res = narrate(session=session, findings=findings, risk_score=risk_score, verdict=verdict)
            if isinstance(res, dict) and res.get("ok"):
                analysis_mode = "hybrid_llm"
                llm_narrative = str(res["narrative"])
                llm_validation_note = "verified_schema_and_citations"
            elif isinstance(res, dict):
                llm_validation_note = str(res.get("error") or "fallback_to_deterministic")

    latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    return AnalysisReport(
        schema_version=SCHEMA_VERSION,
        session_id=session.session_id,
        username=session.username,
        role=session.role,
        risk_score=risk_score,
        verdict=verdict,
        summary=summary,
        findings=tuple(findings),
        mitre_techniques=techniques,
        total_commands=session.total_commands,
        blocked_commands=session.blocked_commands,
        failed_auth_count=session.failed_auth_count,
        malformed_lines_count=len(session.malformed_lines),
        prompt_injection_detected=prompt_injection_detected,
        analysis_mode=analysis_mode,
        llm_narrative=llm_narrative,
        llm_validation_note=llm_validation_note,
        latency_ms=latency_ms,
    )
