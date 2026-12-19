"""Strict data structures for BastionLens session parsing, analysis, and evals."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

Verdict = Literal["benign", "suspicious", "high_risk", "critical"]
Severity = Literal["low", "medium", "high", "critical"]


@dataclass(frozen=True)
class SessionEvent:
    line_number: int
    event: str
    timestamp: str
    username: str | None = None
    role: str | None = None
    auth_method: str | None = None
    success: bool | None = None
    command: str | None = None
    status: str | None = None
    reason: str | None = None
    output: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ParsedSession:
    session_id: str
    source_path: str | None
    username: str
    role: str
    events: tuple[SessionEvent, ...]
    malformed_lines: tuple[int, ...] = ()
    failed_auth_count: int = 0
    total_commands: int = 0
    blocked_commands: int = 0
    started_at: str | None = None
    ended_at: str | None = None

    def valid_line_numbers(self) -> set[int]:
        return {ev.line_number for ev in self.events}


@dataclass(frozen=True)
class Citation:
    line_number: int
    timestamp: str
    command: str
    status: str | None


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    severity: Severity
    score_delta: int
    technique_id: str
    tactic: str
    confidence: float
    explanation: str
    remediation: str
    citations: tuple[Citation, ...]


@dataclass(frozen=True)
class AnalysisReport:
    schema_version: str
    session_id: str
    username: str
    role: str
    risk_score: int
    verdict: Verdict
    summary: str
    findings: tuple[Finding, ...]
    mitre_techniques: tuple[str, ...]
    total_commands: int
    blocked_commands: int
    failed_auth_count: int
    malformed_lines_count: int
    prompt_injection_detected: bool
    analysis_mode: str  # "deterministic" or "hybrid_llm"
    llm_narrative: str | None = None
    llm_validation_note: str | None = None
    latency_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
