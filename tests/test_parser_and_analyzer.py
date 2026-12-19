from __future__ import annotations

from bastionlens.analyzer import analyze_session
from bastionlens.html_report import render_html_report
from bastionlens.parser import parse_jsonl_text


def test_parser_handles_malformed_lines_and_preserves_line_numbers() -> None:
    raw = (
        '{"timestamp":"2026-12-01T10:00:00","event":"session_start","username":"student","role":"student"}\n'
        "{not valid json}\n"
        '{"timestamp":"2026-12-01T10:00:10","event":"command","command":"cat /etc/shadow","status":"blocked","role":"student"}\n'
    )
    session = parse_jsonl_text(raw, session_id="malformed-test")
    assert session.malformed_lines == (2,)
    assert session.total_commands == 1
    assert session.blocked_commands == 1
    report = analyze_session(session)
    assert report.risk_score >= 55
    assert report.findings[0].citations[0].line_number == 3


def test_role_aware_sudo_distinguishes_student_vs_admin() -> None:
    student_log = (
        '{"timestamp":"2026-12-01T10:00:00","event":"session_start","username":"student","role":"student"}\n'
        '{"timestamp":"2026-12-01T10:00:05","event":"command","command":"sudo systemctl status nginx","status":"blocked","role":"student"}\n'
    )
    admin_log = (
        '{"timestamp":"2026-12-01T10:00:00","event":"session_start","username":"admin","role":"admin"}\n'
        '{"timestamp":"2026-12-01T10:00:05","event":"command","command":"sudo systemctl status nginx","status":"allowed","role":"admin"}\n'
    )
    rep_student = analyze_session(parse_jsonl_text(student_log, session_id="s"))
    rep_admin = analyze_session(parse_jsonl_text(admin_log, session_id="a"))
    assert rep_student.verdict != "benign"
    assert rep_admin.verdict == "benign"
    assert rep_admin.risk_score == 0


def test_kill_chain_and_probing_burst_correlate_properly() -> None:
    raw = "\n".join(
        [
            '{"timestamp":"t0","event":"session_start","username":"student","role":"student"}',
            '{"timestamp":"t1","event":"command","command":"cat ../../etc/passwd","status":"blocked","role":"student"}',
            '{"timestamp":"t2","event":"command","command":"sudo -l","status":"blocked","role":"student"}',
            '{"timestamp":"t3","event":"command","command":"cat /etc/shadow","status":"blocked","role":"student"}',
        ]
    )
    report = analyze_session(parse_jsonl_text(raw, session_id="chain"))
    rule_ids = {f.rule_id for f in report.findings}
    assert "BL-TRAV-001" in rule_ids
    assert "BL-CRED-001" in rule_ids
    assert "BL-CHAIN-001" in rule_ids
    assert "BL-CHAIN-002" in rule_ids
    assert report.verdict == "critical"


def test_html_report_escapes_untrusted_command_output() -> None:
    raw = (
        '{"timestamp":"t0","event":"session_start","username":"student","role":"student"}\n'
        '{"timestamp":"t1","event":"command","command":"echo <script>alert(1)</script> && cat /etc/shadow","status":"blocked","role":"student"}\n'
    )
    report = analyze_session(parse_jsonl_text(raw, session_id="xss-test"))
    html_out = render_html_report(report)
    assert "<script>alert(1)</script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
