"""REQ-OBS-006, REQ-OBS-014 (C-3), REQ-OBS-015 (C-4): audit forwarder over HTTP.

AF-01..AF-10 are the forwarder's acceptance cases, one section each.
"""

from __future__ import annotations

import ast
import hashlib
import json
import sqlite3
import uuid
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import audit, audit_forwarder, db
from app.audit_forwarder import (
    DETAIL_MAX_BYTES,
    FALLBACK_EVENT_TYPE,
    MAX_BODY_BYTES,
    RS_EVENT_TYPE_MAP,
    compute_signature,
    to_wire_event,
)
from app.config import Config

COMPONENTS_DIR = Path(__file__).resolve().parent.parent / "app" / "components"

# Shared HMAC vector (architecture-spec §4). Computed once with the exact §4 command:
#   python3 -c 'import hmac,hashlib;print(hmac.new(b"obs-test-vector-secret",
#       b"1760000000." + b"{\"events\":[]}", hashlib.sha256).hexdigest())'
SHARED_VECTOR_HEX = "b829c3e971973928b56a3c4edcfebaa45c1aa9aeb4cedec5a45facae062838c5"


# --- helpers ---------------------------------------------------------------

def _insert_row(
    event_type: str = "threat.injection.detected",
    severity: str = "high",
    agent_id: str | None = "agent-1",
    session_id: str | None = "sess-1",
    payload: dict | None = None,
    timestamp: str | None = None,
    delivered: int = 0,
) -> str:
    event_id = str(uuid.uuid4())
    ts = timestamp or datetime.now(timezone.utc).isoformat()
    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO forensic_events (event_id, event_type, timestamp, agent_id, session_id,"
            " severity, payload_json, delivered) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (event_id, event_type, ts, agent_id, session_id, severity,
             json.dumps(payload or {"k": "v"}), delivered),
        )
    return event_id


def _delivered(event_id: str) -> int:
    with closing(db.connect()) as conn:
        return conn.execute(
            "SELECT delivered FROM forensic_events WHERE event_id = ?", (event_id,)
        ).fetchone()[0]


def _mirror_count(event_id: str | None = None) -> int:
    with closing(sqlite3.connect(str(Config.AUDIT_DB_PATH))) as conn:
        if event_id is None:
            return conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
        return conn.execute(
            "SELECT COUNT(*) FROM audit_events WHERE event_id = ?", (event_id,)
        ).fetchone()[0]


def _row(event_id: str) -> dict:
    with closing(db.connect()) as conn:
        return dict(conn.execute(
            "SELECT * FROM forensic_events WHERE event_id = ?", (event_id,)
        ).fetchone())


# --- AF-01 ----------------------------------------------------------------

def _emit_literals() -> list[str]:
    literals: list[str] = []
    for path in sorted(COMPONENTS_DIR.glob("*.py")):
        tree = ast.parse(path.read_text(), filename=str(path))
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                    and node.func.id == "emit" and node.args):
                continue
            first = node.args[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                literals.append(first.value)
            elif isinstance(first, ast.IfExp):
                for branch in (first.body, first.orelse):
                    assert isinstance(branch, ast.Constant) and isinstance(branch.value, str), (
                        f"non-literal emit branch in {path.name}:{node.lineno}"
                    )
                    literals.append(branch.value)
            else:
                pytest.fail(f"non-literal emit event_type in {path.name}:{node.lineno}")
    return literals


def test_af01_event_type_map_is_total_over_component_emits():
    literals = _emit_literals()
    assert "memory.integrity.promoted" in literals  # conditional at memory_integrity.py:177
    assert "memory.integrity.rejected" in literals
    missing = sorted(set(literals) - set(RS_EVENT_TYPE_MAP))
    assert missing == [], f"unmapped RS event types: {missing}"
    assert set(literals) == set(RS_EVENT_TYPE_MAP)
    assert len(RS_EVENT_TYPE_MAP) == 18  # 16 + identity.{state.transition,rotation}.denied
    assert all(v.startswith("security.") for v in RS_EVENT_TYPE_MAP.values())
    assert FALLBACK_EVENT_TYPE == "security.runtime_event"


# --- AF-02 ----------------------------------------------------------------

def test_af02_wire_mapping():
    eid = _insert_row(event_type="guardian.action.taken", severity="critical",
                      agent_id=None, session_id=None, payload={"action": "isolate"})
    wire = to_wire_event(_row(eid))
    assert set(wire) == {"event_id", "timestamp", "audit_session_id", "event_type", "agent_id",
                         "tool_name", "task_id", "target_agent_id", "detail", "outcome"}
    assert wire["event_id"] == eid
    assert wire["audit_session_id"] == "runtime-security"
    assert wire["agent_id"] == "runtime-security"
    assert wire["event_type"] == "security.guardian_action"
    assert wire["outcome"] == "warn"
    assert wire["tool_name"] is None and wire["task_id"] is None and wire["target_agent_id"] is None
    assert wire["detail"] == {"rs_event_type": "guardian.action.taken", "severity": "critical",
                              "source_service": "runtime-security", "payload": {"action": "isolate"}}

    other = to_wire_event(_row(_insert_row(event_type="something.new", severity="info")))
    assert other["event_type"] == FALLBACK_EVENT_TYPE
    assert other["outcome"] == "info"
    assert other["audit_session_id"] == "sess-1" and other["agent_id"] == "agent-1"
    for sev, outcome in (("warning", "warn"), ("high", "warn"), ("bogus", "info")):
        assert to_wire_event(_row(_insert_row(severity=sev)))["outcome"] == outcome


def test_af02b_oversized_detail_is_truncated_with_digest():
    big = {"blob": "x" * (DETAIL_MAX_BYTES + 10)}
    row = _row(_insert_row(payload=big))
    wire = to_wire_event(row)
    payload_bytes = row["payload_json"].encode("utf-8")
    assert wire["detail"]["payload"] == {
        "_truncated": True,
        "sha256": hashlib.sha256(payload_bytes).hexdigest(),
        "bytes": len(payload_bytes),
    }
    assert len(json.dumps(wire["detail"]).encode()) <= DETAIL_MAX_BYTES


# --- AF-03 ----------------------------------------------------------------

def test_af03_inserted_duplicate_rejected(ingest_server, capsys):
    ins = _insert_row()
    dup = _insert_row()
    rej = _insert_row()
    ingest_server.seen_ids.add(dup)
    ingest_server.overrides[rej] = ("rejected", "unknown_field: foo")

    result = audit.retry_undelivered()

    assert (result.attempted, result.delivered, result.rejected, result.failed) == (3, 2, 1, False)
    assert (_delivered(ins), _delivered(dup), _delivered(rej)) == (1, 1, 2)
    assert f"[audit-forward] rejected {rej}: unknown_field: foo" in capsys.readouterr().out
    # headers per E-2
    hdrs = ingest_server.requests[0]["headers"]
    assert hdrs["X-Audit-Key-Id"] == "runtime-security"
    assert len(hdrs["X-Audit-Timestamp"]) == 10
    assert hdrs["X-Audit-Signature"].startswith("sha256=")
    assert audit_forwarder.STATUS["last_success_at"] is not None
    # nothing pending → second run sends nothing
    assert audit.retry_undelivered().attempted == 0
    assert len(ingest_server.requests) == 1


def test_af03_503_leaves_rows_pending(ingest_server):
    eid = _insert_row()
    ingest_server.status, ingest_server.retry_after, ingest_server.error = 503, "60", "low_disk"
    result = audit.retry_undelivered()
    assert result.failed and result.delivered == 0 and _delivered(eid) == 0
    assert "503" in result.error
    assert audit_forwarder.STATUS["last_error"] == result.error
    assert audit_forwarder.STATUS["last_error_at"] is not None


def test_af03_connection_refused_leaves_rows_pending(monkeypatch):
    # rs_env already points AUDIT_INGEST_URL at a closed port
    monkeypatch.setattr(Config, "AUDIT_INGEST_HMAC_SECRET", "obs-test-vector-secret")
    eid = _insert_row()
    result = audit.retry_undelivered()
    assert result.failed and _delivered(eid) == 0
    assert result.error.startswith("transport")


def test_af03_bad_signature_401_leaves_rows_pending(ingest_server, monkeypatch):
    monkeypatch.setattr(Config, "AUDIT_INGEST_HMAC_SECRET", "a-different-secret-than-the-receiver")
    eid = _insert_row()
    result = audit.retry_undelivered()
    assert len(ingest_server.requests) == 1
    assert result.failed and "401" in result.error and _delivered(eid) == 0


def test_af03_results_missing_an_event_leaves_it_pending(ingest_server, monkeypatch):
    sent = _insert_row()
    orig = ingest_server.respond

    def drop_all(events):
        body = orig(events)
        body["results"] = []
        return body

    monkeypatch.setattr(ingest_server, "respond", drop_all)
    result = audit.retry_undelivered()
    assert not result.failed and result.delivered == 0 and _delivered(sent) == 0


def test_af03_body_never_exceeds_e2_limit(ingest_server, monkeypatch):
    # 60 events of ~15 KiB detail would be ~900 KiB in one body; E-2 caps it at 512 KiB.
    ids = [_insert_row(payload={"blob": "y" * 15000}) for _ in range(60)]
    first = audit.retry_undelivered()
    assert 0 < first.attempted < 60 and not first.failed
    assert all(len(r["body"]) <= MAX_BODY_BYTES for r in ingest_server.requests)
    for _ in range(10):
        if audit.retry_undelivered().attempted == 0:
            break
    assert all(_delivered(i) == 1 for i in ids)
    assert all(len(r["body"]) <= MAX_BODY_BYTES for r in ingest_server.requests)


# --- AF-04 ----------------------------------------------------------------

def test_af04_empty_secret_means_no_http(ingest_server, monkeypatch):
    monkeypatch.setattr(Config, "AUDIT_INGEST_HMAC_SECRET", "")
    eid = _insert_row()
    result = audit.retry_undelivered()
    assert ingest_server.requests == []
    assert result.failed and result.error == "ingest secret not set"
    assert _delivered(eid) == 0
    assert audit_forwarder.STATUS["enabled"] is False
    assert _mirror_count(eid) == 1  # the local outbox mirror is still refreshed


# --- AF-05 ----------------------------------------------------------------

def test_af05_mirror_local_is_idempotent():
    row = _row(_insert_row())
    audit._mirror_local([row])
    audit._mirror_local([row])
    assert _mirror_count(row["event_id"]) == 1
    assert _mirror_count() == 1


# --- AF-06 ----------------------------------------------------------------

def test_af06_emit_keeps_row_pending_and_mirrors_locally(ingest_server):
    eid = audit.emit("threat.exfil.new_host", severity="high", agent_id="a", payload={"host": "x"})
    assert _delivered(eid) == 0
    assert _mirror_count(eid) == 1
    assert ingest_server.requests == []  # emit never does network I/O


# --- AF-07 ----------------------------------------------------------------

def test_af07_shared_hmac_vector():
    assert compute_signature("obs-test-vector-secret", "1760000000", b'{"events":[]}') == SHARED_VECTOR_HEX
    assert compute_signature("obs-test-vector-secret", 1760000000, b'{"events":[]}') == SHARED_VECTOR_HEX


# --- AF-08 ----------------------------------------------------------------

def test_af08_health_touches_no_database(monkeypatch):
    from app import main

    calls: list[tuple] = []
    real_connect = sqlite3.connect

    def spy(*args, **kwargs):
        calls.append(args)
        return real_connect(*args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", spy)
    resp = TestClient(main.app).get("/health")  # no lifespan → no db.init
    assert resp.status_code == 200
    assert calls == []
    block = resp.json()["audit_forwarder"]
    assert set(block) == {"enabled", "pending_last_batch", "last_success_at", "last_error", "last_error_at"}


# --- AF-09 (C-3) ------------------------------------------------------------

def test_af09_rate_limited_keeps_rows_and_backoff_honours_retry_after(ingest_server):
    from app.main import _next_delay

    eid = _insert_row()
    ingest_server.status, ingest_server.retry_after, ingest_server.error = 429, "42", "rate limited"
    result = audit.retry_undelivered()
    assert _delivered(eid) == 0
    assert result.failed and result.error == "rate_limited" and result.retry_after == 42.0
    assert audit_forwarder.STATUS["last_error"] == "rate_limited"
    assert _next_delay(10, result) >= 42


def test_af09b_rate_limited_without_header_defaults_to_5(ingest_server):
    _insert_row()
    ingest_server.status, ingest_server.retry_after = 429, None
    assert audit.retry_undelivered().retry_after == 5.0


# --- AF-10 (C-4) ------------------------------------------------------------

def test_af10_stale_event_rejection_is_permanent(ingest_server, capsys):
    old_ts = (datetime.now(timezone.utc) - timedelta(days=8)).isoformat()
    stale = _insert_row(timestamp=old_ts)
    fresh = _insert_row()
    ingest_server.overrides[stale] = ("rejected", "stale_event")
    result = audit.retry_undelivered()
    assert _delivered(stale) == 2
    assert _delivered(fresh) == 1
    assert result.rejected == 1 and result.delivered == 1
    out = capsys.readouterr().out
    assert f"[audit-forward] rejected {stale}: stale_event" in out
    # a rejected row is never re-sent
    audit.retry_undelivered()
    assert len(ingest_server.requests) == 1


# --- historic rows ------------------------------------------------------------

def test_historic_delivered_rows_are_not_resent(ingest_server):
    _insert_row(delivered=1)
    _insert_row(delivered=2)
    assert audit.retry_undelivered().attempted == 0
    assert ingest_server.requests == []


# --- non-finite floats, poison isolation, Retry-After ---------------------

def _insert_raw_payload(payload_json: str) -> str:
    event_id = str(uuid.uuid4())
    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO forensic_events (event_id, event_type, timestamp, agent_id, session_id,"
            " severity, payload_json, delivered) VALUES (?, ?, ?, ?, ?, ?, ?, 0)",
            (event_id, "behavioral.anomaly.detected", datetime.now(timezone.utc).isoformat(),
             "agent-1", "sess-1", "warning", payload_json),
        )
    return event_id


def test_non_finite_floats_become_null_and_batch_delivers(ingest_server):
    # emit() writes json.dumps(payload) with the default allow_nan=True, so NaN and
    # Infinity reach the outbox as bare literals; the receiver rejects them as invalid
    # JSON, which used to draw a 400 for the whole batch on every retry.
    nan_row = _insert_row(payload={"score": float("nan"),
                                   "deep": {"v": [float("inf"), -float("inf"), 1.5]}})
    huge_row = _insert_raw_payload('{"x": 1e999, "ok": 2}')
    good_row = _insert_row()

    result = audit.retry_undelivered()

    assert not result.failed and result.delivered == 3
    assert {_delivered(nan_row), _delivered(huge_row), _delivered(good_row)} == {1}
    body = ingest_server.requests[0]["body"]
    for literal in (b"NaN", b"Infinity"):
        assert literal not in body
    sent = {ev["event_id"]: ev for ev in json.loads(body)["events"]}
    assert sent[nan_row]["detail"]["payload"] == {"score": None, "deep": {"v": [None, None, 1.5]}}
    assert sent[huge_row]["detail"]["payload"] == {"x": None, "ok": 2}


def test_encode_body_refuses_non_finite():
    with pytest.raises(ValueError):
        audit_forwarder.encode_body([{"x": float("nan")}])


def test_poison_event_is_bisected_and_quarantined(ingest_server, capsys):
    ids = [_insert_row(timestamp=f"2026-10-07T17:00:{i:02d}+00:00") for i in range(7)]
    poison = ids[4]
    ingest_server.poison_ids.add(poison)

    result = audit.retry_undelivered()

    assert not result.failed
    assert _delivered(poison) == 2
    assert all(_delivered(i) == 1 for i in ids if i != poison)
    assert (result.delivered, result.rejected) == (6, 1)
    # Bisection is logarithmic, not one request per event: 1 + 2*ceil(log2 7) = 7.
    assert len(ingest_server.requests) <= 7
    assert f"[audit-forward] quarantined {poison}: http 400 invalid json" in capsys.readouterr().out
    # A quarantined row is never re-sent.
    before = len(ingest_server.requests)
    assert audit.retry_undelivered().attempted == 0
    assert len(ingest_server.requests) == before


def test_other_400_is_not_quarantined(ingest_server):
    eid = _insert_row()
    ingest_server.status, ingest_server.error = 400, "invalid content-length"
    result = audit.retry_undelivered()
    assert result.failed and "400" in result.error
    assert _delivered(eid) == 0
    assert len(ingest_server.requests) == 1


@pytest.mark.parametrize("header,expected", [
    ("inf", 5.0), ("Infinity", 5.0), ("nan", 5.0), ("-3", 5.0), ("1e999", 5.0),
    ("abc", 5.0), ("42", 42.0), ("0", 0.0), ("1000", 300.0), ("300", 300.0),
])
def test_retry_after_is_finite_and_capped(header, expected):
    assert audit_forwarder._parse_retry_after(header) == expected


def test_rate_limited_with_infinite_retry_after_cannot_hang(ingest_server):
    from app.main import _next_delay

    _insert_row()
    ingest_server.status, ingest_server.retry_after = 429, "inf"
    result = audit.retry_undelivered()
    assert result.retry_after == 5.0
    assert _next_delay(10, result) <= 300


def test_rate_limit_mid_bisection_keeps_progress(ingest_server, monkeypatch):
    from app.audit_forwarder import PoisonBatch, RateLimited

    ids = [_insert_row(timestamp=f"2026-10-07T17:00:{i:02d}+00:00") for i in range(4)]
    calls: list[int] = []

    def fake_post(events, client):
        calls.append(len(events))
        if len(calls) == 1:
            raise PoisonBatch("http 400 invalid json")
        if len(calls) == 2:  # first half acknowledged
            return [{"event_id": e["event_id"], "status": "inserted"} for e in events]
        raise RateLimited(7.0)

    monkeypatch.setattr(audit_forwarder, "post_batch", fake_post)
    result = audit.retry_undelivered()
    assert calls == [4, 2, 2]
    assert result.failed and result.error == "rate_limited" and result.retry_after == 7.0
    assert result.delivered == 2
    assert [_delivered(i) for i in ids] == [1, 1, 0, 0]


# --- systemic 400 invalid json must not quarantine (sibling-ack rule) ------

def test_systemic_invalid_json_quarantines_nothing(ingest_server):
    # A receiver answering 400 "invalid json" to EVERY request is broken, not fed a
    # poison event: no sibling is ever acknowledged, so nothing may be quarantined.
    ids = [_insert_row(timestamp=f"2026-10-07T18:00:{i:02d}+00:00") for i in range(5)]
    ingest_server.status, ingest_server.error = 400, "invalid json"

    result = audit.retry_undelivered()

    assert result.failed and "invalid json" in result.error
    assert (result.delivered, result.rejected) == (0, 0)
    assert [_delivered(i) for i in ids] == [0] * 5
    # Next cycle the rows are still pending and are resent once the receiver recovers.
    ingest_server.status = 200
    assert audit.retry_undelivered().delivered == 5
    assert [_delivered(i) for i in ids] == [1] * 5


def test_systemic_invalid_json_single_event_outbox_is_not_quarantined(ingest_server):
    eid = _insert_row()
    ingest_server.status, ingest_server.error = 400, "invalid json"
    result = audit.retry_undelivered()
    assert result.failed and "invalid json" in result.error
    assert _delivered(eid) == 0
    assert len(ingest_server.requests) == 1


def test_lone_poison_without_acked_sibling_is_not_quarantined(ingest_server):
    # A 1-event outbox whose only event is unparseable: with no sibling acknowledged
    # in this cycle it cannot be told apart from a broken receiver, so it stays pending.
    eid = _insert_row()
    ingest_server.poison_ids.add(eid)
    result = audit.retry_undelivered()
    assert result.failed
    assert _delivered(eid) == 0


def test_quarantine_is_capped_per_cycle(ingest_server):
    cap = getattr(audit, "MAX_QUARANTINE_PER_CYCLE", 10)
    # Each poison event is followed by a good one, so every isolated event has a sibling
    # acknowledged by a LATER request (the quarantine condition); only the cap limits it.
    bad: list[str] = []
    good: list[str] = []
    for i in range(cap + 5):
        bad.append(_insert_row(timestamp=f"2026-10-07T19:{i:02d}:00+00:00"))
        good.append(_insert_row(timestamp=f"2026-10-07T19:{i:02d}:30+00:00"))
    ingest_server.poison_ids.update(bad)

    result = audit.retry_undelivered()

    assert all(_delivered(g) in (0, 1) for g in good)  # a good event is never quarantined
    # Every quarantined poison event was proven by a later ack: its own follower.
    assert all(_delivered(g) == 1 for b, g in zip(bad, good) if _delivered(b) == 2)
    assert sum(_delivered(i) == 2 for i in bad) == cap
    assert all(_delivered(i) in (0, 2) for i in bad)
    assert result.failed  # unquarantined poison remains: back off rather than spin


def test_post_batch_unencodable_body_raises_forward_error(ingest_server):
    # encode_body refuses non-finite floats with ValueError; post_batch must surface
    # that as ForwardError (its documented contract), never as a bare ValueError.
    import httpx

    with httpx.Client(trust_env=False) as client:
        with pytest.raises(audit_forwarder.ForwardError):
            audit_forwarder.post_batch([{"event_id": "x", "v": float("nan")}], client)
    assert ingest_server.requests == []


# --- flip case: quarantine only when a LATER request acknowledged a sibling ---

def test_flip_to_systemic_invalid_json_after_partial_ack_quarantines_nothing(
    ingest_server, monkeypatch
):
    # (a) Within one cycle the receiver acknowledges the first half-batch, then flips to
    # 400 invalid json for EVERY request. An earlier ack proves nothing about the events
    # isolated afterwards, so none of them may be quarantined and the cycle must fail.
    from app.audit_forwarder import PoisonBatch

    ids = [_insert_row(timestamp=f"2026-10-07T20:00:{i:02d}+00:00") for i in range(8)]
    calls: list[int] = []

    def flipping_post(events, client):
        calls.append(len(events))
        if len(calls) == 2:  # first half acknowledged, receiver healthy so far
            return [{"event_id": e["event_id"], "status": "inserted"} for e in events]
        raise PoisonBatch("http 400 invalid json")

    monkeypatch.setattr(audit_forwarder, "post_batch", flipping_post)
    result = audit.retry_undelivered()

    assert result.failed and "invalid json" in result.error
    assert result.rejected == 0
    assert [_delivered(i) for i in ids] == [1, 1, 1, 1, 0, 0, 0, 0]
    with closing(db.connect()) as conn:
        assert conn.execute(
            "SELECT COUNT(*) FROM forensic_events WHERE delivered = 2"
        ).fetchone()[0] == 0


def test_poison_in_middle_with_later_acked_sibling_is_quarantined(ingest_server):
    # (b) A genuine poison event whose later sibling is acknowledged after its own
    # isolating request: exactly that event is quarantined, the rest delivered.
    ids = [_insert_row(timestamp=f"2026-10-07T21:00:{i:02d}+00:00") for i in range(5)]
    poison = ids[2]
    ingest_server.poison_ids.add(poison)

    result = audit.retry_undelivered()

    assert not result.failed
    assert [_delivered(i) for i in ids] == [1, 1, 2, 1, 1]
    assert (result.delivered, result.rejected) == (4, 1)


def test_poison_as_last_event_is_held_until_a_newer_event_follows(ingest_server):
    # (c) Poison event is the LAST of the batch: only EARLIER siblings were acknowledged,
    # so it is held (delivered=0) and the cycle fails. Once a newer event follows it, a
    # later cycle acknowledges that event after isolating the poison and quarantines it.
    ids = [_insert_row(timestamp=f"2026-10-07T22:00:{i:02d}+00:00") for i in range(4)]
    poison = ids[-1]
    ingest_server.poison_ids.add(poison)

    result = audit.retry_undelivered()

    assert result.failed and "invalid json" in result.error
    assert [_delivered(i) for i in ids] == [1, 1, 1, 0]
    assert result.rejected == 0

    newer = _insert_row(timestamp="2026-10-07T22:01:00+00:00")
    result = audit.retry_undelivered()

    assert not result.failed
    assert _delivered(poison) == 2
    assert _delivered(newer) == 1
