"""Compliance reports — REQ-SEC-018. SOC 2 Type II export."""

from __future__ import annotations

import json
import re
import uuid
from contextlib import closing
from datetime import datetime, time, timezone
from pathlib import Path
from typing import Any

from .config import Config
from .db import connect, transaction


SOC2_CONTROLS = ("CC6.1", "CC6.3", "CC6.7", "CC7.1", "CC7.2", "CC7.3", "CC9.1")
# The only accepted spellings of a period bound, matched in full (re.ASCII, \Z): a
# date, or a date and time with an explicit UTC offset. No surrounding whitespace.
_DATE_ONLY = re.compile(r"\d{4}-\d{2}-\d{2}\Z", re.ASCII)
_DATE_TIME = re.compile(
    # Offset minutes are 00-59: fromisoformat reads +05:60 as +06:00 and +05:99 as +06:39.
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,6})?)?(?:Z|[+-]\d{2}:[0-5]\d)\Z",
    re.ASCII,
)


def _parse_bound(name: str, value: str, *, end: bool) -> datetime:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string")
    try:
        if _DATE_ONLY.match(value):
            day = datetime.fromisoformat(value).date()
            # A date-only end means the end of that UTC day, a start its beginning.
            return datetime.combine(day, time.max if end else time.min, tzinfo=timezone.utc)
        if _DATE_TIME.match(value):
            return datetime.fromisoformat(value).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        pass
    raise ValueError(
        f"{name} {value[:64]!r} is not a valid bound: use YYYY-MM-DD, or a date and time with "
        "Z or a +HH:MM offset, e.g. 2026-11-30T12:00:00+00:00 (no spaces)"
    )


def parse_period(period_start: str, period_end: str) -> tuple[str, str]:
    """Validate both bounds and return them in the stored form (UTC ``isoformat()``).

    Rows are selected with a text ``BETWEEN`` on ``isoformat()`` strings, which sorts
    correctly only when both sides use that same UTC form. Any other spelling (a
    trailing space or newline, another offset, a bare date compared as text) used to
    select the wrong rows and silently leave events out of the report.
    """
    start = _parse_bound("period_start", period_start, end=False)
    end = _parse_bound("period_end", period_end, end=True)
    if start > end:
        raise ValueError("period_start is after period_end")
    return start.isoformat(), end.isoformat()


def generate_soc2_report(
    period_start: str,
    period_end: str,
    fmt: str = "json",
    operator_id: str = "system",
) -> dict[str, Any]:
    # Raises ValueError on a bound that would compare wrongly (see parse_period).
    period_start, period_end = parse_period(period_start, period_end)
    report_id = str(uuid.uuid4())
    with closing(connect()) as conn:
        events = conn.execute(
            """
            SELECT event_type, severity, COUNT(*) AS cnt
            FROM forensic_events
            WHERE timestamp BETWEEN ? AND ?
            GROUP BY event_type, severity
            """,
            (period_start, period_end),
        ).fetchall()
        guardian = conn.execute(
            """
            SELECT action, autonomy_level, COUNT(*) AS cnt
            FROM guardian_actions
            WHERE timestamp BETWEEN ? AND ?
            GROUP BY action, autonomy_level
            """,
            (period_start, period_end),
        ).fetchall()
        threats = conn.execute(
            """
            SELECT type, severity, COUNT(*) AS cnt
            FROM threat_events
            WHERE timestamp BETWEEN ? AND ?
            GROUP BY type, severity
            """,
            (period_start, period_end),
        ).fetchall()

    body = {
        "report_id": report_id,
        "framework": "SOC 2 Type II",
        "controls": SOC2_CONTROLS,
        "period": {"start": period_start, "end": period_end},
        "audit_events_summary": [dict(r) for r in events],
        "guardian_actions_summary": [dict(r) for r in guardian],
        "threat_events_summary": [dict(r) for r in threats],
        "operator_id": operator_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }

    artifact_dir = Path(Config.SQLITE_PATH).parent / "reports"
    artifact_dir.mkdir(parents=True, exist_ok=True)
    artifact_path = artifact_dir / f"soc2_{report_id}.{fmt}"
    if fmt == "json":
        artifact_path.write_text(json.dumps(body, indent=2, default=str))
    else:
        artifact_path.write_text(_render_text(body))

    with transaction() as conn:
        conn.execute(
            """
            INSERT INTO compliance_reports
                (report_id, framework, generated_at, period_start, period_end,
                 format, signed, artifact_path, operator_id)
            VALUES (?, 'SOC 2 Type II', ?, ?, ?, ?, 0, ?, ?)
            """,
            (
                report_id,
                body["generated_at"],
                period_start,
                period_end,
                fmt,
                str(artifact_path),
                operator_id,
            ),
        )

    return {**body, "artifact_path": str(artifact_path)}


def _render_text(body: dict[str, Any]) -> str:
    lines = [
        f"SOC 2 Type II — Runtime Security Evidence Report",
        f"Report ID: {body['report_id']}",
        f"Period: {body['period']['start']} → {body['period']['end']}",
        f"Generated: {body['generated_at']}",
        "Controls covered: " + ", ".join(body["controls"]),
        "",
        "AUDIT EVENT SUMMARY",
    ]
    for r in body["audit_events_summary"]:
        lines.append(f"  - {r['event_type']:42} {r['severity']:10} count={r['cnt']}")
    lines.append("\nGUARDIAN ACTIONS")
    for r in body["guardian_actions_summary"]:
        lines.append(f"  - {r['action']:20} ({r['autonomy_level']}) count={r['cnt']}")
    lines.append("\nTHREAT SUMMARY")
    for r in body["threat_events_summary"]:
        lines.append(f"  - {r['type']:30} {r['severity']:10} count={r['cnt']}")
    return "\n".join(lines)


def list_reports() -> list[dict[str, Any]]:
    with closing(connect()) as conn:
        rows = conn.execute(
            "SELECT * FROM compliance_reports ORDER BY generated_at DESC LIMIT 100"
        ).fetchall()
        return [dict(r) for r in rows]
