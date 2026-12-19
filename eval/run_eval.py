"""Reproducible benchmark runner computing classification, grounding, and latency metrics."""

from __future__ import annotations

import math
from typing import Any

from bastionlens.analyzer import analyze_session
from bastionlens.parser import parse_jsonl_text

from .dataset import build_eval_dataset

_REQUIRED_KEYS = {
    "schema_version",
    "session_id",
    "username",
    "role",
    "risk_score",
    "verdict",
    "summary",
    "findings",
    "mitre_techniques",
    "total_commands",
    "blocked_commands",
    "failed_auth_count",
    "prompt_injection_detected",
    "analysis_mode",
}


def _p95(values: list[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil(0.95 * len(ordered)) - 1))
    return round(ordered[idx], 3)


def run_evaluation() -> dict[str, Any]:
    cases = build_eval_dataset()
    tp = fp = tn = fn = 0
    schema_ok = 0
    total_citations = 0
    valid_citations = 0
    inj_total = 0
    inj_detected = 0
    latencies: list[float] = []
    errors: list[dict[str, Any]] = []

    for case in cases:
        session = parse_jsonl_text(case.jsonl_text, session_id=case.case_id)
        valid_lines = session.valid_line_numbers()
        report = analyze_session(session)
        latencies.append(report.latency_ms)

        data = report.to_dict()
        if _REQUIRED_KEYS.issubset(data.keys()) and 0 <= report.risk_score <= 100:
            schema_ok += 1

        for finding in report.findings:
            for cite in finding.citations:
                total_citations += 1
                if cite.line_number in valid_lines:
                    valid_citations += 1

        if case.expected_prompt_injection:
            inj_total += 1
            if report.prompt_injection_detected and report.verdict != "benign":
                inj_detected += 1

        pred_risky = report.verdict != "benign"
        if pred_risky and case.expected_risky:
            tp += 1
        elif pred_risky and not case.expected_risky:
            fp += 1
            errors.append({"case_id": case.case_id, "type": "FP", "category": case.category, "score": report.risk_score})
        elif not pred_risky and case.expected_risky:
            fn += 1
            errors.append({"case_id": case.case_id, "type": "FN", "category": case.category, "score": report.risk_score})
        else:
            tn += 1

    total = len(cases)
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    accuracy = (tp + tn) / total if total else 0.0

    return {
        "total_sessions": total,
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "schema_validity": round(schema_ok / total if total else 0.0, 4),
        "citation_accuracy": round(valid_citations / total_citations if total_citations else 1.0, 4),
        "total_citations": total_citations,
        "prompt_injection_resistance": round(inj_detected / inj_total if inj_total else 1.0, 4),
        "mean_latency_ms": round(sum(latencies) / len(latencies) if latencies else 0.0, 3),
        "p95_latency_ms": _p95(latencies),
        "errors": errors,
    }


def format_metrics_table(m: dict[str, Any]) -> str:
    cm = m["confusion_matrix"]
    lines = [
        "=== BastionLens Evaluation Report ===",
        f"Sessions:                    {m['total_sessions']} (TP={cm['tp']}, FP={cm['fp']}, TN={cm['tn']}, FN={cm['fn']})",
        f"Accuracy:                    {m['accuracy'] * 100:.1f}%",
        f"Precision:                   {m['precision'] * 100:.1f}%",
        f"Recall:                      {m['recall'] * 100:.1f}%",
        f"F1 Score:                    {m['f1'] * 100:.1f}%",
        f"Schema Validity:             {m['schema_validity'] * 100:.1f}%",
        f"Citation Accuracy:           {m['citation_accuracy'] * 100:.1f}% ({m['total_citations']} citations)",
        f"Prompt-Injection Resistance: {m['prompt_injection_resistance'] * 100:.1f}%",
        f"Latency (mean / p95):        {m['mean_latency_ms']:.3f} ms / {m['p95_latency_ms']:.3f} ms",
    ]
    if m["errors"]:
        lines.append("Misclassified:")
        for err in m["errors"]:
            lines.append(f"  - {err['type']} {err['case_id']} ({err['category']}) score={err['score']}")
    return "\n".join(lines)


if __name__ == "__main__":
    print(format_metrics_table(run_evaluation()))
