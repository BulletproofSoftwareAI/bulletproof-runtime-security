"""Retention deletes acknowledged events only, and only when it is switched on.

An event that was not delivered is never deleted: pending ones are still to be sent, and
for one the receiver rejected the local row is the only copy.
"""

from __future__ import annotations

import asyncio
import os
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app import audit, audit_forwarder, db, main
from app.config import Config

ROOT = Path(__file__).resolve().parent.parent
PENDING, ACKNOWLEDGED, REJECTED = 0, 1, 2


def _event(days_old: float, delivered: int, payload: dict | None = None) -> str:
    event_id = audit.emit("threat.detected", agent_id="a", payload=payload)
    when = (datetime.now(timezone.utc) - timedelta(days=days_old)).isoformat()
    with db.transaction() as conn:
        conn.execute(
            "UPDATE forensic_events SET timestamp = ?, delivered = ? WHERE event_id = ?",
            (when, delivered, event_id),
        )
    return event_id


def _stored() -> set[str]:
    with closing(db.connect()) as conn:
        return {
            r["event_id"]
            for r in conn.execute(
                "SELECT event_id FROM forensic_events WHERE event_type != 'forensic.retention.pruned'"
            )
        }


def _mirrored() -> set[str]:
    with closing(sqlite3.connect(str(Config.AUDIT_DB_PATH))) as conn:
        return {
            r[0]
            for r in conn.execute(
                "SELECT event_id FROM audit_events WHERE event_type != 'forensic.retention.pruned'"
            )
        }


def _prune_events() -> list[dict]:
    with closing(db.connect()) as conn:
        rows = conn.execute("SELECT * FROM forensic_events WHERE event_type = 'forensic.retention.pruned'")
        return [audit._row_to_event(r) for r in rows.fetchall()]


def test_only_old_acknowledged_events_are_deleted(monkeypatch):
    monkeypatch.setattr(Config, "FORENSIC_DELETE_AFTER_DAYS", 30)
    gone = _event(31, ACKNOWLEDGED)
    kept = {
        _event(29, ACKNOWLEDGED),
        _event(3650, PENDING),
        _event(3650, REJECTED),
    }
    assert audit.prune_delivered() is False
    assert _stored() == kept and gone not in kept
    assert _mirrored() == kept
    audit._repair_mirror(100)  # the deleted event does not come back
    assert _mirrored() == kept
    (note,) = _prune_events()
    assert note["payload"]["deleted"] == 1 and note["payload"]["retention_days"] == 30


def test_an_event_the_receiver_got_shortened_is_kept(monkeypatch):
    # The rows carry no mark, like those an earlier version delivered.
    monkeypatch.setattr(Config, "FORENSIC_DELETE_AFTER_DAYS", 30)
    monkeypatch.setattr(audit, "PRUNE_BATCH_ROWS", 2)
    shortened = {_event(40, ACKNOWLEDGED, {"text": "x" * 20000}) for _ in range(5)}
    _event(31, ACKNOWLEDGED, {"text": "x" * 15000})  # sent whole, and behind two kept batches
    assert audit.prune_delivered() is False
    assert _stored() == shortened and _mirrored() == shortened


def test_shortened_means_what_the_forwarder_really_cuts():
    limit = audit_forwarder.DETAIL_MAX_BYTES
    seen = set()
    for size in range(limit - 200, limit + 1):
        row = {"event_id": "e", "event_type": "threat.detected", "timestamp": "t", "agent_id": None,
               "session_id": None, "severity": "info", "payload_json": '{"text": "%s"}' % ("x" * size)}
        cut = "sha256" in audit_forwarder.to_wire_event(row)["detail"]["payload"]
        assert audit_forwarder.is_shortened(row) is cut
        seen.add(cut)
    assert seen == {True, False}


def test_the_default_deletes_nothing():
    assert Config.FORENSIC_DELETE_AFTER_DAYS == 0
    old = _event(36000, ACKNOWLEDGED)
    assert audit.prune_delivered() is False
    assert _stored() == {old}
    assert _prune_events() == []


@pytest.mark.parametrize("value", ["90", "thirty"])
def test_the_old_name_deletes_nothing_and_is_named_at_start(value):
    # The 1.0.0 example file set FORENSIC_RETENTION_DAYS=90 and nothing read it. An upgrade with that
    # line still in place must keep every event.
    script = """
from datetime import datetime, timedelta, timezone
from fastapi.testclient import TestClient
from app import audit, db, main
with TestClient(main.app):
    event_id = audit.emit("threat.detected", agent_id="a")
    old = (datetime.now(timezone.utc) - timedelta(days=36000)).isoformat()
    with db.transaction() as conn:
        conn.execute("UPDATE forensic_events SET timestamp = ?, delivered = 1", (old,))
    audit.prune_delivered()
    with db.transaction() as conn:
        rows = conn.execute("SELECT event_id FROM forensic_events").fetchall()
    print("kept", [r["event_id"] for r in rows] == [event_id])
"""
    env = {k: v for k, v in os.environ.items() if k != "FORENSIC_DELETE_AFTER_DAYS"}
    with tempfile.TemporaryDirectory() as folder:
        env.update(SQLITE_PATH=f"{folder}/r.sqlite", AUDIT_DB_PATH=f"{folder}/a.sqlite", FORENSIC_RETENTION_DAYS=value)
        proc = subprocess.run([sys.executable, "-c", script], cwd=ROOT, env=env, capture_output=True,
                              text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr[-400:]
    assert "kept True" in proc.stdout
    warnings = [line for line in proc.stdout.splitlines() if "FORENSIC_RETENTION_DAYS" in line]
    assert len(warnings) == 1 and "FORENSIC_DELETE_AFTER_DAYS" in warnings[0]


def test_a_failed_mirror_delete_leaves_the_event(monkeypatch):
    monkeypatch.setattr(Config, "FORENSIC_DELETE_AFTER_DAYS", 30)
    old = _event(31, ACKNOWLEDGED)

    def fail(ids):
        raise sqlite3.OperationalError("database is locked")

    with monkeypatch.context() as m:
        m.setattr(audit, "_delete_mirrored", fail)
        with pytest.raises(sqlite3.OperationalError):
            audit.prune_delivered()
    assert _stored() == {old}
    audit.prune_delivered()
    assert _stored() == set() and _mirrored() == set()


def test_a_run_is_bounded_and_says_that_more_is_left(monkeypatch):
    monkeypatch.setattr(Config, "FORENSIC_DELETE_AFTER_DAYS", 30)
    monkeypatch.setattr(audit, "PRUNE_BATCH_ROWS", 2)
    monkeypatch.setattr(audit, "PRUNE_BATCHES_PER_RUN", 2)
    for _ in range(5):
        _event(31, ACKNOWLEDGED)
    assert audit.prune_delivered() is True
    assert len(_stored()) == 1
    assert audit.prune_delivered() is False
    assert _stored() == set()


def test_the_worker_forwards_first_and_then_deletes(monkeypatch, ingest_server):
    monkeypatch.setattr(Config, "FORENSIC_DELETE_AFTER_DAYS", 30)
    monkeypatch.setattr(Config, "AUDIT_FORWARD_INTERVAL_SEC", 0.01)
    old, rejected = _event(31, PENDING), _event(31, PENDING)
    ingest_server.overrides[rejected] = ("rejected", "stale_event")

    async def run() -> None:
        task = asyncio.create_task(main._audit_retry_worker())
        for _ in range(1000):
            await asyncio.sleep(0.02)
            if old not in _stored():
                break
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    asyncio.run(run())
    assert old in ingest_server.seen_ids
    assert _stored() == {rejected}


def test_the_worker_keeps_what_the_receiver_did_not_take(monkeypatch, ingest_server):
    monkeypatch.setattr(Config, "FORENSIC_DELETE_AFTER_DAYS", 30)
    ingest_server.status = 503
    old = _event(31, PENDING)
    assert audit.retry_undelivered().failed
    asyncio.run(main._prune_if_due(0.0))
    assert _stored() == {old}


@pytest.mark.parametrize("value", ["-1", "1.5", "thirty", "36501", "1e3", "9" * 5000])
def test_an_invalid_period_stops_the_service(value):
    proc = _load(value)
    assert proc.returncode != 0 and "FORENSIC_DELETE_AFTER_DAYS" in proc.stderr


@pytest.mark.parametrize("value,days", [("", "0"), ("0", "0"), ("90", "90")])
def test_a_valid_period_loads(value, days):
    proc = _load(value)
    assert proc.returncode == 0, proc.stderr[-400:]
    assert proc.stdout.strip() == days


def _load(value: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-c", "from app.config import Config; print(Config.FORENSIC_DELETE_AFTER_DAYS)"],
        cwd=ROOT,
        env={**os.environ, "FORENSIC_DELETE_AFTER_DAYS": value},
        capture_output=True,
        text=True,
        timeout=60,
    )
