"""Retention deletes only what the receiver accepted in full, and only when it is switched on.

The proof is a row in forensic_acknowledged. ``delivered = 1`` is none: 1.0.0 set it without
any receiver. Pending events are still to be sent, and for one the receiver rejected the
local row is the only copy.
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
from fastapi.testclient import TestClient

from app import audit, audit_forwarder, db, main
from app.config import Config

ROOT = Path(__file__).resolve().parent.parent
# What the column ``delivered`` says. DELIVERED without a proof is how 1.0.0 to 2.2.0 left it.
PENDING, DELIVERED, REJECTED = 0, 1, 2

pytestmark = pytest.mark.usefixtures("ingest_server")  # the forwarder is on


def _event(days_old: float, delivered: int, payload: dict | None = None) -> str:
    event_id = audit.emit("threat.detected", agent_id="a", payload=payload)
    when = (datetime.now(timezone.utc) - timedelta(days=days_old)).isoformat()
    with db.transaction() as conn:
        conn.execute(
            "UPDATE forensic_events SET timestamp = ?, delivered = ? WHERE event_id = ?",
            (when, delivered, event_id),
        )
    return event_id


def _acknowledged(days_old: float, payload: dict | None = None) -> str:
    """An event this version forwarded and the receiver accepted."""
    event_id = _event(days_old, PENDING, payload)
    result = audit.retry_undelivered()
    assert not result.failed and result.delivered >= 1
    return event_id


def _proofs() -> set[str]:
    with closing(db.connect()) as conn:
        return {r["event_id"] for r in conn.execute("SELECT event_id FROM forensic_acknowledged")}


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
    gone, young = _acknowledged(31), _acknowledged(29)
    kept = {young, _event(3650, PENDING), _event(3650, REJECTED)}
    assert _proofs() == {gone, young}
    assert audit.prune_delivered() is False
    assert _stored() == kept and _mirrored() == kept
    assert _proofs() == {young}
    audit._repair_mirror(100)  # the deleted event does not come back
    assert _mirrored() == kept
    (note,) = _prune_events()
    assert note["payload"]["deleted"] == 1 and note["payload"]["retention_days"] == 30


def test_an_event_marked_delivered_by_an_earlier_version_is_kept(monkeypatch):
    # 1.0.0 had no forwarder and set delivered = 1 after the write to the local mirror, so nobody
    # else has the event. A row that 2.2.0 really forwarded looks the same.
    monkeypatch.setattr(Config, "FORENSIC_DELETE_AFTER_DAYS", 30)
    earlier = {_event(3650, DELIVERED) for _ in range(3)}
    _acknowledged(31)
    audit.prune_delivered()
    assert _stored() == earlier and _mirrored() == earlier


def test_with_the_forwarder_off_nothing_is_deleted(monkeypatch):
    monkeypatch.setattr(Config, "FORENSIC_DELETE_AFTER_DAYS", 30)
    old = _acknowledged(31)
    with monkeypatch.context() as m:
        m.setattr(Config, "AUDIT_INGEST_HMAC_SECRET", "")
        assert audit.prune_delivered() is False
        assert _stored() == {old} and _mirrored() == {old}
    audit.prune_delivered()
    assert _stored() == set()


def test_the_start_says_that_nothing_is_deleted_with_the_forwarder_off(monkeypatch, capsys):
    monkeypatch.setattr(Config, "FORENSIC_DELETE_AFTER_DAYS", 30)
    with TestClient(main.app):
        pass
    assert "[retention]" not in capsys.readouterr().out
    monkeypatch.setattr(Config, "AUDIT_INGEST_HMAC_SECRET", "")
    with TestClient(main.app):
        pass
    (line,) = [x for x in capsys.readouterr().out.splitlines() if x.startswith("[retention]")]
    assert "forwarder is off" in line and "nothing is deleted" in line


def test_an_event_the_receiver_did_not_get_in_full_is_kept(monkeypatch):
    monkeypatch.setattr(Config, "FORENSIC_DELETE_AFTER_DAYS", 30)
    kept = {
        _acknowledged(40, {"text": "x" * 20000}),  # sent as hash and size
        _acknowledged(40, {"score": float("nan")}),  # sent as null
    }
    _acknowledged(31, {"text": "x" * 15000, "score": 0.1})
    assert audit.prune_delivered() is False
    assert _stored() == kept and _mirrored() == kept


def test_an_event_the_receiver_already_had_counts_as_accepted(ingest_server):
    event_id = _event(31, PENDING)
    ingest_server.seen_ids.add(event_id)  # the answer to an earlier request was lost
    assert audit.retry_undelivered().delivered == 1
    assert _proofs() == {event_id}


def test_a_rejected_event_gets_no_proof(ingest_server):
    event_id = _event(31, PENDING)
    ingest_server.overrides[event_id] = ("rejected", "stale_event")
    assert audit.retry_undelivered().rejected == 1
    assert _proofs() == set()


def test_complete_means_what_the_forwarder_really_cuts():
    limit = audit_forwarder.DETAIL_MAX_BYTES
    seen = set()
    for size in range(limit - 200, limit + 1):
        row = {"event_id": "e", "event_type": "threat.detected", "timestamp": "t", "agent_id": None,
               "session_id": None, "severity": "info", "payload_json": '{"text": "%s"}' % ("x" * size)}
        event = audit_forwarder.to_wire_event(row)
        cut = "sha256" in event["detail"]["payload"]
        assert audit_forwarder.is_complete(row, event) is not cut
        seen.add(cut)
    assert seen == {True, False}


def test_a_database_of_an_earlier_version_is_extended_by_several_starts_at_once():
    with db.transaction() as conn:
        conn.execute("DROP TABLE forensic_acknowledged")  # the only difference to 2.2.0
    old = _event(3650, DELIVERED)
    script = "import sys; from app import db; print('ready', flush=True); sys.stdin.readline(); db.init(); db.init()"
    env = {**os.environ, "SQLITE_PATH": str(Config.SQLITE_PATH)}
    procs = [
        subprocess.Popen([sys.executable, "-c", script], cwd=ROOT, env=env, text=True,
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        for _ in range(4)
    ]
    for proc in procs:
        assert proc.stdout.readline() == "ready\n"
    for proc in procs:
        proc.stdin.write("go\n")
        proc.stdin.flush()
    for proc in procs:
        _, err = proc.communicate(timeout=60)
        assert proc.returncode == 0, err[-400:]
    assert _stored() == {old} and _proofs() == set()


def test_the_default_deletes_nothing():
    assert Config.FORENSIC_DELETE_AFTER_DAYS == 0
    old = _acknowledged(36000)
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
        conn.execute("INSERT INTO forensic_acknowledged VALUES (?, ?)", (event_id, old))
    audit.prune_delivered()
    with db.transaction() as conn:
        rows = conn.execute("SELECT event_id FROM forensic_events").fetchall()
    print("kept", [r["event_id"] for r in rows] == [event_id])
"""
    env = {k: v for k, v in os.environ.items() if k != "FORENSIC_DELETE_AFTER_DAYS"}
    with tempfile.TemporaryDirectory() as folder:
        env.update(SQLITE_PATH=f"{folder}/r.sqlite", AUDIT_DB_PATH=f"{folder}/a.sqlite", FORENSIC_RETENTION_DAYS=value,
                   GOVERNANCE_AUDIT_INGEST_URL=Config.AUDIT_INGEST_URL,
                   GOVERNANCE_AUDIT_INGEST_HMAC_SECRET=Config.AUDIT_INGEST_HMAC_SECRET)
        proc = subprocess.run([sys.executable, "-c", script], cwd=ROOT, env=env, capture_output=True,
                              text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr[-400:]
    assert "kept True" in proc.stdout
    warnings = [line for line in proc.stdout.splitlines() if "FORENSIC_RETENTION_DAYS" in line]
    assert len(warnings) == 1 and "FORENSIC_DELETE_AFTER_DAYS" in warnings[0]


def test_a_failed_mirror_delete_leaves_the_event(monkeypatch):
    monkeypatch.setattr(Config, "FORENSIC_DELETE_AFTER_DAYS", 30)
    old = _acknowledged(31)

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
        _acknowledged(31)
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
