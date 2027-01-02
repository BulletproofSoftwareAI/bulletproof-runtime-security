"""A mirror write that failed is repaired for every event, forwarder off or on.

With the forwarder off nothing leaves the outbox, so the oldest batch was copied again each
cycle and a newer event whose own mirror write had failed was never copied. With it on, an
event delivered in a cycle whose mirror write failed left the outbox and was never copied.
"""

from __future__ import annotations

import sqlite3
from contextlib import closing

import pytest

from app import audit, audit_forwarder, db
from app.config import Config

BATCH = 3


def _mirrored() -> set[str]:
    with closing(sqlite3.connect(str(Config.AUDIT_DB_PATH))) as conn:
        return {r[0] for r in conn.execute("SELECT event_id FROM audit_events")}


def _emit_unmirrored(monkeypatch, n: int) -> list[str]:
    def fail(rows):
        raise sqlite3.OperationalError("database is locked")

    with monkeypatch.context() as m:
        m.setattr(audit, "_mirror_local", fail)
        return [audit.emit("threat.detected", agent_id="a") for _ in range(n)]


def test_an_event_behind_the_oldest_batch_is_mirrored(monkeypatch):
    old = [audit.emit("threat.detected", agent_id="a") for _ in range(BATCH)]
    missing = _emit_unmirrored(monkeypatch, 2 * BATCH + 1)
    assert _mirrored() == set(old)
    audit.retry_undelivered(batch_size=BATCH)
    assert _mirrored() == {*old, *missing}


def _record_copies(monkeypatch) -> list[int]:
    real, sizes = audit._mirror_local, []
    monkeypatch.setattr(audit, "_mirror_local", lambda rows: (sizes.append(len(rows)), real(rows)))
    return sizes


def test_a_cycle_is_bounded_and_the_next_one_goes_on(monkeypatch):
    monkeypatch.setattr(audit, "MIRROR_BATCHES_PER_CYCLE", 2)
    missing = _emit_unmirrored(monkeypatch, 4 * BATCH)
    sizes = _record_copies(monkeypatch)
    audit.retry_undelivered(batch_size=BATCH)
    assert _mirrored() == set(missing[2 * BATCH:]) and sizes == [BATCH] * 3
    new = _emit_unmirrored(monkeypatch, 1)
    audit.retry_undelivered(batch_size=BATCH)  # the newest first, then the rest of the pass
    assert _mirrored() == {*missing, *new} and sizes == [BATCH] * 6


def test_a_failure_keeps_the_position(monkeypatch):
    missing = _emit_unmirrored(monkeypatch, 3 * BATCH)
    real, calls = audit._mirror_local, []

    def third_fails(rows):
        calls.append(len(rows))
        if len(calls) == 3:
            raise sqlite3.OperationalError("database is locked")
        real(rows)

    monkeypatch.setattr(audit, "_mirror_local", third_fails)
    assert audit.retry_undelivered(batch_size=BATCH).failed
    assert _mirrored() == set(missing[2 * BATCH:])
    assert audit._MIRROR_PASS["below"] == 2 * BATCH + 1
    audit.retry_undelivered(batch_size=BATCH)
    assert _mirrored() == set(missing)


def test_more_new_rows_than_were_deleted_are_all_mirrored(monkeypatch):
    for _ in range(5):
        audit.emit("threat.detected", agent_id="a")
    audit.retry_undelivered(batch_size=BATCH)
    with db.transaction() as conn:
        conn.execute("DELETE FROM forensic_events")
    new = _emit_unmirrored(monkeypatch, 6)  # SQLite gives the row numbers 1-5 out again
    audit.retry_undelivered(batch_size=BATCH)
    assert set(new) <= _mirrored()


def test_a_mirror_removed_while_running_is_filled_again(monkeypatch):
    events = [audit.emit("threat.detected", agent_id="a") for _ in range(2 * BATCH + 1)]
    audit.retry_undelivered(batch_size=BATCH)
    with closing(sqlite3.connect(str(Config.AUDIT_DB_PATH))) as conn:
        conn.execute("DELETE FROM audit_events")
        conn.commit()
    audit.retry_undelivered(batch_size=BATCH)
    assert _mirrored() == set(events)


def test_an_event_delivered_while_the_mirror_failed_is_mirrored_and_sent_once(monkeypatch):
    sent: list[str] = []

    def post(events, client):
        sent.extend(e["event_id"] for e in events)
        return [{"event_id": e["event_id"], "status": "inserted"} for e in events]

    monkeypatch.setattr(audit_forwarder, "disabled_reason", lambda: None)
    monkeypatch.setattr(audit_forwarder, "post_batch", post)
    missing = _emit_unmirrored(monkeypatch, BATCH)

    def fail(rows):
        raise sqlite3.OperationalError("database is locked")

    with monkeypatch.context() as m:
        m.setattr(audit, "_mirror_local", fail)
        assert audit.retry_undelivered(batch_size=BATCH).delivered == BATCH
    assert audit.retry_undelivered(batch_size=BATCH).attempted == 0  # nothing pending, mirror repaired
    assert _mirrored() == set(missing)
    assert sorted(sent) == sorted(missing)


@pytest.mark.parametrize("kept", [0, 1])
def test_after_rows_were_deleted_new_ones_are_still_mirrored(monkeypatch, kept):
    _emit_unmirrored(monkeypatch, 2 * BATCH)
    audit.retry_undelivered(batch_size=BATCH)
    with db.transaction() as conn:
        conn.execute("DELETE FROM forensic_events WHERE rowid > ?", (kept,))
    new = _emit_unmirrored(monkeypatch, 2)
    audit.retry_undelivered(batch_size=BATCH)
    assert set(new) <= _mirrored()
