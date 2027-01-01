"""With the forwarder off, a mirror write that failed is repaired for every event.

Nothing leaves the outbox then, so the oldest batch was copied again each cycle and a newer
event whose own mirror write had failed was never copied.
"""

from __future__ import annotations

import sqlite3
from contextlib import closing

import pytest

from app import audit, db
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


def test_it_goes_on_after_the_last_mirrored_row(monkeypatch):
    _emit_unmirrored(monkeypatch, BATCH + 1)
    audit.retry_undelivered(batch_size=BATCH)
    real, copied = audit._mirror_local, []
    monkeypatch.setattr(audit, "_mirror_local", lambda rows: (copied.extend(r["event_id"] for r in rows), real(rows)))
    audit.retry_undelivered(batch_size=BATCH)
    assert copied == []
    new = _emit_unmirrored(monkeypatch, 1)
    audit.retry_undelivered(batch_size=BATCH)
    assert copied == new and set(new) <= _mirrored()


def test_a_failure_keeps_the_position(monkeypatch):
    missing = _emit_unmirrored(monkeypatch, BATCH + 1)
    real, calls = audit._mirror_local, []

    def second_fails(rows):
        calls.append(len(rows))
        if len(calls) == 2:
            raise sqlite3.OperationalError("database is locked")
        real(rows)

    monkeypatch.setattr(audit, "_mirror_local", second_fails)
    assert audit.retry_undelivered(batch_size=BATCH).failed
    assert _mirrored() == set(missing[:BATCH])
    audit.retry_undelivered(batch_size=BATCH)
    assert _mirrored() == set(missing) and calls == [BATCH, 1, 1]


@pytest.mark.parametrize("kept", [0, 1])
def test_after_rows_were_deleted_new_ones_are_still_mirrored(monkeypatch, kept):
    _emit_unmirrored(monkeypatch, 2 * BATCH)
    audit.retry_undelivered(batch_size=BATCH)
    with db.transaction() as conn:
        conn.execute("DELETE FROM forensic_events WHERE rowid > ?", (kept,))
    new = _emit_unmirrored(monkeypatch, 2)
    audit.retry_undelivered(batch_size=BATCH)
    assert set(new) <= _mirrored()
