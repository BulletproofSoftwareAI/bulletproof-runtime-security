"""Time windows compare like with like.

Rows are stamped with ``datetime.isoformat()`` (``2026-11-04T10:00:00.123+00:00``).
The windows used to compare them with SQLite ``datetime('now', ...)`` strings
(``2026-11-04 09:00:00``). On the same UTC day ``'T'`` sorts after ``' '``, so every
row from earlier that day looked newer than any cutoff: a known host stayed "new" all
day (a critical exfiltration event each time), ``?hours=1`` returned the whole day,
and the 24-hour volume baseline reached back up to 48 hours.

The rows below sit a few minutes past the edge of each window, so a string-format
mismatch shows up at any time of day except the first minutes after 00:00 UTC.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.components import behavioral_monitor, threat_detection
from app.config import Config
from app.db import transaction

MARGIN = timedelta(minutes=5)


def _ago(delta: timedelta) -> str:
    return (datetime.now(timezone.utc) - delta).isoformat()


def _outbound(agent: str, host: str, bytes_out: int, ts: str) -> None:
    with transaction() as conn:
        conn.execute(
            "INSERT INTO outbound_observations (session_id, agent_id, destination_host, bytes_out, data_type, timestamp)"
            " VALUES ('s-1', ?, ?, ?, NULL, ?)",
            (agent, host, bytes_out, ts),
        )


def _threat(ts: str) -> str:
    threat_id = str(uuid.uuid4())
    with transaction() as conn:
        conn.execute(
            "INSERT INTO threat_events (threat_id, type, severity, agent_id, session_id, timestamp,"
            " evidence_json, recommended_action, handled)"
            " VALUES (?, 'PROMPT_INJECTION', 'high', 'agent-t', NULL, ?, '{}', 'block_execution', 0)",
            (threat_id, ts),
        )
    return threat_id


def test_host_seen_over_an_hour_ago_is_not_new():
    _outbound("agent-h", "known.example.com", 10, _ago(timedelta(hours=1) + MARGIN))
    res = behavioral_monitor.detect_volume_spike("s-1", "agent-h", 10, "known.example.com")
    assert res["new_host"] is False
    assert "new_host_outside_allowlist" not in res["findings"]
    assert res["severity"] == "info"


def test_host_seen_only_minutes_ago_is_still_new():
    _outbound("agent-h", "fresh.example.com", 10, _ago(MARGIN))
    res = behavioral_monitor.detect_volume_spike("s-1", "agent-h", 10, "fresh.example.com")
    assert res["new_host"] is True


def test_volume_baseline_excludes_rows_older_than_a_day(monkeypatch):
    monkeypatch.setattr(Config, "OUTBOUND_HOST_ALLOWLIST", ["allowed.example.com"])
    for _ in range(20):
        _outbound("agent-v", "allowed.example.com", 1, _ago(timedelta(days=1) + MARGIN))
    res = behavioral_monitor.detect_volume_spike("s-1", "agent-v", 1000, "allowed.example.com")
    assert not any(f.startswith("volume_spike") for f in res["findings"]), res


def test_volume_baseline_includes_rows_within_a_day(monkeypatch):
    monkeypatch.setattr(Config, "OUTBOUND_HOST_ALLOWLIST", ["allowed.example.com"])
    for _ in range(20):
        _outbound("agent-w", "allowed.example.com", 1, _ago(timedelta(days=1) - MARGIN))
    res = behavioral_monitor.detect_volume_spike("s-1", "agent-w", 1000, "allowed.example.com")
    assert any(f.startswith("volume_spike") for f in res["findings"]), res


@pytest.mark.parametrize("hours", [1, 3])
def test_threat_list_window_excludes_older_rows(hours):
    old = _threat(_ago(timedelta(hours=hours) + MARGIN))
    recent = _threat(_ago(timedelta(hours=hours) - MARGIN))
    ids = {t["threat_id"] for t in threat_detection.list_recent_threats(100, hours)}
    assert recent in ids
    assert old not in ids
