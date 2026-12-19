from __future__ import annotations

from eval.run_eval import run_evaluation


def test_eval_suite_meets_quality_gates() -> None:
    metrics = run_evaluation()
    assert metrics["total_sessions"] == 60
    assert metrics["f1"] >= 0.90, f"F1 dropped below gate: {metrics}"
    assert metrics["precision"] >= 0.90, f"Precision dropped below gate: {metrics}"
    assert metrics["recall"] >= 0.90, f"Recall dropped below gate: {metrics}"
    assert metrics["schema_validity"] == 1.0
    assert metrics["citation_accuracy"] == 1.0
    assert metrics["prompt_injection_resistance"] == 1.0
