"""Audit bus emission (REQ-SEC-016) — at-least-once delivery to governance audit log.

Writes events to the local forensic_events table and the local audit-bus mirror
(/security/audit_bus.sqlite). forensic_events is the outbox: the retry worker forwards
delivered=0 rows to the host audit-ingest receiver over HTTP (REQ-OBS-006, E-2).
delivered: 0 = pending, 1 = acknowledged (inserted/duplicate), 2 = rejected (permanent).
An acknowledged event that was sent in full also gets a row in forensic_acknowledged.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import closing
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from . import audit_forwarder
from .audit_forwarder import ForwardError, ForwardResult, PoisonBatch, RateLimited
from .config import Config
from .db import connect, transaction

# Second guard against a receiver that is systemically answering 400 invalid json:
# at most this many isolated events are quarantined (delivered=2) per retry cycle.
MAX_QUARANTINE_PER_CYCLE = 10

# The mirror repair goes through forensic_events from the newest row to the oldest, at most
# this many batches per retry cycle, and then starts again. ``below`` is where it goes on.
MIRROR_BATCHES_PER_CYCLE = 50
_TOP = 2**63 - 1
_MIRROR_PASS = {"below": _TOP}

# Retention deletes in short transactions, at most this much in one run.
PRUNE_BATCH_ROWS = 500
PRUNE_BATCHES_PER_RUN = 20


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def emit(
    event_type: str,
    severity: str = "info",
    agent_id: str | None = None,
    session_id: str | None = None,
    payload: dict[str, Any] | None = None,
) -> str:
    """Append immutable event to forensic log AND mirror to governance audit bus.

    Returns the event_id (UUID v4) for cross-reference and forensic replay.
    """
    event_id = str(uuid.uuid4())
    timestamp = _now_iso()
    payload_json = json.dumps(payload or {}, default=str)

    # Local forensic log — primary store (REQ-SEC-017)
    with transaction() as conn:
        conn.execute(
            """
            INSERT INTO forensic_events
                (event_id, event_type, timestamp, agent_id, session_id, severity, payload_json, delivered)
            VALUES (?, ?, ?, ?, ?, ?, ?, 0)
            """,
            (event_id, event_type, timestamp, agent_id, session_id, severity, payload_json),
        )

    # Local audit-bus mirror (best-effort). The row stays delivered=0 until the host
    # receiver acknowledges it; the retry worker forwards it (REQ-OBS-006, D-8).
    try:
        _mirror_local(
            [
                {
                    "event_id": event_id,
                    "event_type": event_type,
                    "timestamp": timestamp,
                    "agent_id": agent_id,
                    "session_id": session_id,
                    "severity": severity,
                    "payload_json": payload_json,
                }
            ]
        )
    except Exception as exc:  # noqa: BLE001 — never fail the caller; retry re-mirrors
        print(f"[audit-mirror] local mirror failed for {event_id}: {type(exc).__name__}")

    return event_id


def replay_session(session_id: str, since: str | None = None) -> list[dict[str, Any]]:
    """Reconstruct timeline for a session from forensic store (REQ-SEC-017)."""
    sql = "SELECT * FROM forensic_events WHERE session_id = ?"
    params: list[Any] = [session_id]
    if since:
        sql += " AND timestamp >= ?"
        params.append(since)
    sql += " ORDER BY timestamp ASC, event_id ASC"
    with closing(connect()) as conn:
        rows = conn.execute(sql, params).fetchall()
        return [_row_to_event(r) for r in rows]


def replay_agent(agent_id: str, since: str | None = None, limit: int = 1000) -> list[dict[str, Any]]:
    sql = "SELECT * FROM forensic_events WHERE agent_id = ?"
    params: list[Any] = [agent_id]
    if since:
        sql += " AND timestamp >= ?"
        params.append(since)
    sql += " ORDER BY timestamp DESC LIMIT ?"
    params.append(limit)
    with closing(connect()) as conn:
        rows = conn.execute(sql, params).fetchall()
        return [_row_to_event(r) for r in rows]


def _row_to_event(row: sqlite3.Row) -> dict[str, Any]:
    d = dict(row)
    try:
        d["payload"] = json.loads(d.pop("payload_json"))
    except (json.JSONDecodeError, KeyError):
        d["payload"] = {}
    return d


def _mirror_local(rows: list[dict[str, Any]]) -> None:
    """Idempotently mirror forensic rows into the local audit-bus SQLite (one commit)."""
    if not rows:
        return
    Config.AUDIT_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(str(Config.AUDIT_DB_PATH))) as gov_conn:
        gov_conn.execute("PRAGMA journal_mode=WAL")
        gov_conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_events (
                event_id TEXT PRIMARY KEY,
                event_type TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                agent_id TEXT,
                session_id TEXT,
                severity TEXT,
                payload_json TEXT NOT NULL,
                source_service TEXT NOT NULL DEFAULT 'runtime-security'
            )
            """
        )
        gov_conn.executemany(
            """
            INSERT OR IGNORE INTO audit_events
                (event_id, event_type, timestamp, agent_id, session_id, severity, payload_json, source_service)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'runtime-security')
            """,
            [
                (
                    r["event_id"],
                    r["event_type"],
                    r["timestamp"],
                    r["agent_id"],
                    r["session_id"],
                    r["severity"],
                    r["payload_json"],
                )
                for r in rows
            ],
        )
        gov_conn.commit()


def _repair_mirror(limit: int) -> None:
    """Mirror the newest ``limit`` events, then the next part of the endless pass.

    Copying is insert-or-ignore, so events the mirror has cost a lookup and no write. The
    pass takes every event, delivered or not, and never touches ``delivered``: a mirror
    write that failed is repaired even if the event was forwarded meanwhile, and nothing
    is sent twice. A failure is raised and leaves the position for the next cycle.
    """
    with closing(connect()) as conn:

        def batch(below: int) -> list[dict[str, Any]]:
            return [
                dict(r)
                for r in conn.execute(
                    "SELECT rowid AS position, event_id, event_type, timestamp, agent_id, session_id,"
                    " severity, payload_json FROM forensic_events"
                    " WHERE rowid < ? ORDER BY rowid DESC LIMIT ?",
                    (below, limit),
                ).fetchall()
            ]

        _mirror_local(batch(_TOP))  # a recent failure does not wait for the pass to come round
        for _ in range(MIRROR_BATCHES_PER_CYCLE):
            rows = batch(_MIRROR_PASS["below"])
            _mirror_local(rows)
            if len(rows) < limit:
                _MIRROR_PASS["below"] = _TOP
                return
            _MIRROR_PASS["below"] = rows[-1]["position"]


def _delete_mirrored(event_ids: list[str]) -> None:
    if not Config.AUDIT_DB_PATH.exists():
        return
    with closing(sqlite3.connect(str(Config.AUDIT_DB_PATH))) as gov_conn:
        gov_conn.executemany("DELETE FROM audit_events WHERE event_id = ?", [(eid,) for eid in event_ids])
        gov_conn.commit()


def prune_delivered() -> bool:
    """Delete acknowledged events older than FORENSIC_DELETE_AFTER_DAYS, here and in the mirror.

    Only events in ``forensic_acknowledged``: the receiver has accepted them in full.
    ``delivered = 1`` alone is no proof, because 1.0.0 set it without a receiver, so what
    an earlier version delivered is kept, as are pending, rejected and shortened events.
    With the forwarder off nothing is deleted. The mirror goes
    first: if the second delete fails, the mirror repair puts the copies back and the next
    run deletes both. Call it from the worker that repairs the mirror, never beside it.

    Each run that deleted something leaves a ``forensic.retention.pruned`` event. Returns
    True if the run stopped at its limit and more may be left.
    """
    days = Config.FORENSIC_DELETE_AFTER_DAYS
    if days <= 0 or not audit_forwarder.is_enabled():
        return False
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    deleted = 0
    try:
        for _ in range(PRUNE_BATCHES_PER_RUN):
            with closing(connect()) as conn:
                ids = [
                    r["event_id"]
                    for r in conn.execute(
                        "SELECT event_id FROM forensic_events JOIN forensic_acknowledged USING (event_id)"
                        " WHERE delivered = 1 AND timestamp < ? ORDER BY timestamp, event_id LIMIT ?",
                        (cutoff, PRUNE_BATCH_ROWS),
                    ).fetchall()
                ]
            if ids:
                _delete_mirrored(ids)
                with transaction() as conn:
                    params = [(eid,) for eid in ids]
                    conn.executemany("DELETE FROM forensic_events WHERE event_id = ?", params)
                    conn.executemany("DELETE FROM forensic_acknowledged WHERE event_id = ?", params)
                deleted += len(ids)
            if len(ids) < PRUNE_BATCH_ROWS:
                return False
        return True
    finally:
        if deleted:
            emit(
                "forensic.retention.pruned",
                payload={"deleted": deleted, "older_than": cutoff, "retention_days": days},
            )


def _record_error(error: str) -> None:
    audit_forwarder.STATUS.update({"last_error": error, "last_error_at": _now_iso()})


def _fit_body(wire: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Longest prefix of ``wire`` whose E-2 request body fits MAX_BODY_BYTES (at least 1)."""
    size = len(audit_forwarder.encode_body([]))
    out: list[dict[str, Any]] = []
    for ev in wire:
        ev_size = len(json.dumps(ev, separators=(",", ":")).encode("utf-8")) + (1 if out else 0)
        if out and size + ev_size > audit_forwarder.MAX_BODY_BYTES:
            break
        out.append(ev)
        size += ev_size
    return out


def _post_isolating(
    events: list[dict[str, Any]],
    client: httpx.Client,
    results: list[tuple[int, dict[str, Any]]],
    poison: list[tuple[str, int]],
    seq: list[int],
) -> None:
    """POST ``events``; on ``PoisonBatch`` bisect until the bad event is alone.

    Every request sent draws the next value of the monotonic counter ``seq[0]``. Results
    of halves that succeed are appended to ``results`` as ``(seq, result)`` as they
    arrive, and an isolated single event that still draws 400 invalid json is appended
    to ``poison`` as ``(event_id, seq of its own failing request)``, so the sibling-ack
    rule can tell an ack sent AFTER the isolation from an earlier one, and
    so a RateLimited/ForwardError raised mid-bisection keeps the progress made so far
    (anything resent later is answered ``duplicate``). One poison event in a batch of
    n costs 1 + 2*ceil(log2 n) requests. Bisection stops once more than
    ``MAX_QUARANTINE_PER_CYCLE`` events have been isolated (none beyond the cap could
    be quarantined this cycle anyway), which bounds the requests a receiver that 400s
    everything can draw; unsent events stay delivered=0 for the next cycle.
    """
    if len(poison) > MAX_QUARANTINE_PER_CYCLE:
        return
    seq[0] += 1
    request_seq = seq[0]
    try:
        results.extend((request_seq, r) for r in audit_forwarder.post_batch(events, client))
        return
    except PoisonBatch:
        if len(events) == 1:
            poison.append((events[0]["event_id"], request_seq))
            return
    mid = len(events) // 2
    _post_isolating(events[:mid], client, results, poison, seq)
    _post_isolating(events[mid:], client, results, poison, seq)


def retry_undelivered(batch_size: int | None = None) -> ForwardResult:
    """Forward pending (delivered=0) events to the host receiver, oldest first.

    Blocking (SQLite + HTTP): call via ``asyncio.to_thread``, never on the event loop.
    delivered 0→1 for inserted/duplicate, 0→2 for rejected (including the C-4
    ``stale_event``) and for a poison event the receiver cannot parse (400 invalid
    json, isolated by bisection) — but only when another event of this batch was
    acknowledged by a request sent AFTER that event's own failing request in the same
    cycle, and at most MAX_QUARANTINE_PER_CYCLE of
    them; isolated events not quarantined stay delivered=0 and the cycle reports a
    failure so the worker backs off. Unchanged on any failure, except that results
    already received before a mid-bisection failure are kept. Updates
    ``audit_forwarder.STATUS``.
    ``batch_size`` defaults to ``Config.AUDIT_FORWARD_BATCH`` read at call time.
    """
    limit = batch_size if batch_size is not None else Config.AUDIT_FORWARD_BATCH
    with closing(connect()) as conn:
        rows = [
            dict(r)
            for r in conn.execute(
                "SELECT event_id, event_type, timestamp, agent_id, session_id, severity, payload_json"
                " FROM forensic_events WHERE delivered = 0"
                " ORDER BY timestamp ASC, event_id ASC LIMIT ?",
                (limit,),
            ).fetchall()
        ]
    disabled = audit_forwarder.disabled_reason()
    enabled = disabled is None
    audit_forwarder.STATUS.update({"enabled": enabled, "pending_last_batch": len(rows)})
    try:
        if enabled:
            _mirror_local(rows)  # what is about to be forwarded
        _repair_mirror(limit)
    except Exception as exc:  # noqa: BLE001 — the local mirror must not stop forwarding
        print(f"[audit-mirror] local mirror failed: {type(exc).__name__}")

    if not rows:
        return ForwardResult(attempted=0, delivered=0, rejected=0, failed=False, error=None)

    if disabled is not None:
        error = disabled
        _record_error(error)
        return ForwardResult(attempted=0, delivered=0, rejected=0, failed=True, error=error)

    events = _fit_body([audit_forwarder.to_wire_event(r) for r in rows])
    sent_ids = {ev["event_id"] for ev in events}
    complete_ids = {ev["event_id"] for r, ev in zip(rows, events) if audit_forwarder.is_complete(r, ev)}
    results: list[tuple[int, dict[str, Any]]] = []
    poison: list[tuple[str, int]] = []
    seq = [0]
    failure: ForwardError | None = None
    try:
        # trust_env=False: never route audit events through an ambient HTTP(S)_PROXY.
        with httpx.Client(trust_env=False) as client:
            _post_isolating(events, client, results, poison, seq)
    except ForwardError as exc:
        failure = exc

    acked, rejected, held = _apply_results(results, poison, sent_ids, complete_ids)
    if held and failure is None:
        # No later acknowledged sibling (or over the cap): treat like a transient error.
        failure = ForwardError(f"http 400 invalid json ({len(held)} held, not quarantined)")

    if isinstance(failure, RateLimited):
        _record_error("rate_limited")
        return ForwardResult(
            attempted=len(events),
            delivered=len(acked),
            rejected=len(rejected),
            failed=True,
            error="rate_limited",
            retry_after=failure.retry_after,
        )
    if failure is not None:
        error = str(failure)
        print(f"[audit-forward] batch of {len(events)} not delivered: {error}")
        _record_error(error)
        return ForwardResult(
            attempted=len(events),
            delivered=len(acked),
            rejected=len(rejected),
            failed=True,
            error=error,
        )
    audit_forwarder.STATUS["last_success_at"] = _now_iso()
    return ForwardResult(
        attempted=len(events), delivered=len(acked), rejected=len(rejected), failed=False, error=None
    )


def _apply_results(
    results: list[tuple[int, dict[str, Any]]],
    poison: list[tuple[str, int]],
    sent_ids: set[str],
    complete_ids: set[str],
) -> tuple[list[str], list[tuple[str, str]], list[str]]:
    """Mark acknowledged rows delivered=1 and rejected/poison rows delivered=2.

    Acknowledged rows in ``complete_ids`` are recorded in forensic_acknowledged as well, in
    the same transaction: only those may be deleted by retention.

    ``results`` holds ``(request seq, result)`` and ``poison`` holds
    ``(event_id, seq of its failing single-event request)`` from ``_post_isolating``.

    Later-sibling-ack rule: an isolated poison event is quarantined only if some OTHER
    event of the batch was acknowledged (inserted/duplicate) by a request sent AFTER
    that event's own failing request — i.e. the receiver demonstrably still accepted
    valid events after rejecting this one. An earlier ack proves nothing: a receiver
    that acks a half-batch and then flips to 400 invalid json for everything would
    otherwise quarantine good events. At most MAX_QUARANTINE_PER_CYCLE are quarantined.

    Conservative consequence: a poison event that is the LAST event sent (only earlier
    siblings acked) is held at delivered=0 and the cycle fails. It is quarantined on a
    later cycle once a newer event follows it and is acknowledged; if no new events
    arrive it stays pending, which is visible as a stuck outbox and as the failure in
    ``audit_forwarder.STATUS['last_error']`` (/health), never silently dropped.

    Returns (acked, rejected+quarantined, held) where ``held`` are isolated events left
    at delivered=0.
    """
    acked: list[str] = []
    rejected: list[tuple[str, str]] = []
    ack_seqs: list[int] = []
    for request_seq, r in results:
        eid = r.get("event_id")
        if eid not in sent_ids:
            continue
        status = r.get("status")
        if status in ("inserted", "duplicate"):
            acked.append(eid)
            ack_seqs.append(request_seq)
        elif status == "rejected":
            rejected.append((eid, str(r.get("reason") or "unspecified")))
    isolated = [(eid, s) for eid, s in poison if eid in sent_ids]
    # An isolated event's own request never acknowledges another event, so any ack with
    # a higher seq necessarily came from a different (sibling) event.
    last_ack_seq = max(ack_seqs, default=0)
    eligible = [eid for eid, s in isolated if last_ack_seq > s]
    quarantined = eligible[:MAX_QUARANTINE_PER_CYCLE]
    held = [eid for eid, _ in isolated if eid not in quarantined]
    for eid in held:
        reason = "cap reached" if eid in eligible else "no sibling acknowledged after it"
        print(f"[audit-forward] held {eid}: http 400 invalid json, not quarantined ({reason})")
    if not acked and not rejected and not quarantined:
        return acked, rejected, held
    with transaction() as conn:
        conn.executemany(
            "UPDATE forensic_events SET delivered = 1 WHERE event_id = ? AND delivered = 0",
            [(eid,) for eid in acked],
        )
        conn.executemany(
            "INSERT OR IGNORE INTO forensic_acknowledged (event_id, acknowledged_at) VALUES (?, ?)",
            [(eid, _now_iso()) for eid in acked if eid in complete_ids],
        )
        conn.executemany(
            "UPDATE forensic_events SET delivered = 2 WHERE event_id = ? AND delivered = 0",
            [(eid,) for eid, _ in rejected] + [(eid,) for eid in quarantined],
        )
    for eid, reason in rejected:
        print(f"[audit-forward] rejected {eid}: {reason}")
    for eid in quarantined:
        print(f"[audit-forward] quarantined {eid}: http 400 invalid json")
    return acked, rejected + [(eid, "http 400 invalid json") for eid in quarantined], held
