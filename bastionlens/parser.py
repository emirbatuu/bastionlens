"""Parser for ssh-pam-proxy JSON Lines (.jsonl) session logs and SQLite metadata."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from .models import ParsedSession, SessionEvent


def _opt_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value)
    return text if text != "" else None


def parse_jsonl_text(
    text: str,
    *,
    session_id: str = "inline-session",
    source_path: str | None = None,
) -> ParsedSession:
    """Parse ssh-pam-proxy JSONL text preserving exact 1-based line numbers."""
    events: list[SessionEvent] = []
    malformed: list[int] = []
    username = "unknown"
    role = "unknown"
    failed_auth = 0
    total_cmds = 0
    blocked_cmds = 0
    started_at: str | None = None
    ended_at: str | None = None

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            malformed.append(line_no)
            continue
        if not isinstance(obj, dict):
            malformed.append(line_no)
            continue

        ev_type = str(obj.get("event") or "unknown")
        ts = str(obj.get("timestamp") or "")
        ev_user = _opt_str(obj.get("username"))
        ev_role = _opt_str(obj.get("role"))
        ev_success = obj.get("success") if isinstance(obj.get("success"), bool) else None
        ev_status = _opt_str(obj.get("status"))
        ev_cmd = _opt_str(obj.get("command"))

        if ev_user and username == "unknown":
            username = ev_user
        if ev_role and role == "unknown":
            role = ev_role

        if ev_type == "session_start" and started_at is None:
            started_at = ts or None
        elif ev_type == "session_end":
            ended_at = ts or ended_at
        elif ev_type == "auth" and ev_success is False:
            failed_auth += 1
        elif ev_type == "command":
            total_cmds += 1
            if (ev_status or "").lower() == "blocked":
                blocked_cmds += 1

        events.append(
            SessionEvent(
                line_number=line_no,
                event=ev_type,
                timestamp=ts,
                username=ev_user,
                role=ev_role,
                auth_method=_opt_str(obj.get("auth_method")),
                success=ev_success,
                command=ev_cmd,
                status=ev_status,
                reason=_opt_str(obj.get("reason")),
                output=_opt_str(obj.get("output")),
                raw=obj,
            )
        )

    return ParsedSession(
        session_id=session_id,
        source_path=source_path,
        username=username,
        role=role,
        events=tuple(events),
        malformed_lines=tuple(malformed),
        failed_auth_count=failed_auth,
        total_commands=total_cmds,
        blocked_commands=blocked_cmds,
        started_at=started_at,
        ended_at=ended_at,
    )


def parse_jsonl_file(path: str | Path) -> ParsedSession:
    """Parse a single ssh-pam-proxy .jsonl log file."""
    file_path = Path(path)
    text = file_path.read_text(encoding="utf-8", errors="replace")
    return parse_jsonl_text(
        text,
        session_id=file_path.stem,
        source_path=str(file_path),
    )


def load_sqlite_sessions(db_path: str | Path, limit: int = 50) -> list[dict[str, Any]]:
    """Read optional session metadata rows from ssh-pam-proxy's proxy_logs.db."""
    path = Path(db_path)
    if not path.is_file():
        return []
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.execute(
            "SELECT * FROM sessions ORDER BY id DESC LIMIT ?",
            (max(1, min(limit, 500)),),
        )
        return [dict(row) for row in cur.fetchall()]
    except sqlite3.Error:
        return []
    finally:
        conn.close()
