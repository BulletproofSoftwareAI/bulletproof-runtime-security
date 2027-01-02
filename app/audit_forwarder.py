"""Forward runtime-security audit events to the host audit-ingest receiver (REQ-OBS-006).

Wire contract: architecture-spec §3 E-2 (``POST /v1/audit/events``), HMAC scheme §4,
field mapping §5.3. The local ``forensic_events`` table is the outbox: a row is
``delivered=0`` until the receiver acknowledges it (D-8).

This module performs blocking I/O and must only be called from a worker thread
(``asyncio.to_thread``), never directly on the event loop.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import time
from dataclasses import dataclass
from typing import Any, Mapping

import httpx

from .config import Config

# Total over the 18 event_type literals emitted from app/components/*.py (test AF-01).
RS_EVENT_TYPE_MAP: dict[str, str] = {
    "identity.state.transitioned": "security.identity_transition",
    "identity.scope.violation": "security.escalation_blocked",
    # Emitted by the identity state machine when it refuses a transition out of
    # REVOKE/SUSPEND or a rotation of a revoked/suspended/expired session.
    "identity.state.transition_denied": "security.escalation_blocked",
    "identity.rotation.denied": "security.escalation_blocked",
    "threat.injection.detected": "security.threat_detected",
    "threat.poisoning.detected": "security.threat_detected",
    "threat.tool_abuse.detected": "security.tool_abuse",
    "threat.privilege_escalation.detected": "security.threat_detected",
    "threat.exfil.new_host": "security.exfiltration_alert",
    "threat.exfil.volume_spike": "security.exfiltration_alert",
    "behavioral.anomaly.detected": "security.behavioral_anomaly",
    "memory.integrity.quarantined": "security.quarantine_action",
    "memory.integrity.rejected": "security.memory_integrity",
    "memory.integrity.promoted": "security.quarantine_action",
    "guardian.action.taken": "security.guardian_action",
    "coordination.css.critical.breach": "security.coordination_alert",
    "coordination.css.threshold.breach": "security.coordination_alert",
    "coordination.tue.degraded": "security.coordination_alert",
}
FALLBACK_EVENT_TYPE = "security.runtime_event"
SEVERITY_OUTCOME: dict[str, str] = {
    "info": "info",
    "warning": "warn",
    "high": "warn",
    "critical": "warn",
}
SOURCE_SERVICE = "runtime-security"

DETAIL_MAX_BYTES = 16384
# E-2 body limit. Batches are cut so the serialized request never exceeds it; otherwise
# a run of large events would draw a 413 on every retry and wedge the outbox.
MAX_BODY_BYTES = 524288
DEFAULT_RETRY_AFTER_SEC = 5.0
# A Retry-After above this is clamped (matches the retry worker's 300 s backoff cap).
MAX_RETRY_AFTER_SEC = 300.0


class ForwardError(Exception):
    """Transport failure or a non-200 response. Rows stay ``delivered=0``."""


class RateLimited(ForwardError):
    """429 from the receiver (C-3). The next attempt waits at least ``retry_after``."""

    def __init__(self, retry_after: float) -> None:
        super().__init__(f"rate limited, retry after {retry_after}s")
        self.retry_after = retry_after


class PoisonBatch(ForwardError):
    """400 ``invalid json``: the receiver cannot parse this body, so resending it
    unchanged can never succeed. ``retry_undelivered`` bisects to isolate the event."""


@dataclass
class ForwardResult:
    attempted: int
    delivered: int
    rejected: int
    failed: bool
    error: str | None
    retry_after: float = 0.0


def disabled_reason() -> str | None:
    """Why forwarding is off, or None when it is configured.

    Forwarding is optional and off by default: it needs both a receiver URL
    (``GOVERNANCE_AUDIT_INGEST_URL``) and an HMAC secret
    (``GOVERNANCE_AUDIT_INGEST_HMAC_SECRET``). Read from ``Config`` at call time.
    """
    if not Config.AUDIT_INGEST_URL:
        return "ingest url not set"
    if not Config.AUDIT_INGEST_HMAC_SECRET:
        return "ingest secret not set"
    return None


def is_enabled() -> bool:
    return disabled_reason() is None


# In-memory status for GET /health (E-4). Written by the worker thread, read by /health.
STATUS: dict[str, Any] = {
    "enabled": is_enabled(),
    "pending_last_batch": 0,
    "last_success_at": None,
    "last_error": None,
    "last_error_at": None,
}


def _detail_size(detail: Mapping[str, Any]) -> int:
    # Default separators and ASCII escaping give the largest plausible serialization,
    # so the check is conservative against however the receiver re-serializes.
    return len(json.dumps(detail).encode("utf-8"))


def _finite_or_none(text: str) -> float | None:
    value = float(text)
    return value if math.isfinite(value) else None


def _parse_payload(payload_json: str) -> Any:
    """Parse a stored payload with every non-finite number mapped to null.

    ``emit`` writes ``json.dumps`` output, which spells NaN/Infinity as bare literals
    the receiver rejects as invalid JSON (and ``1e999`` parses to inf). The parser
    hooks apply at every depth, so no recursive walk is needed.
    """
    return json.loads(
        payload_json,
        parse_constant=lambda _name: None,
        parse_float=_finite_or_none,
    )


def to_wire_event(row: Mapping[str, Any]) -> dict[str, Any]:
    """Map a ``forensic_events`` row to an E-2 wire event (architecture-spec §5.3)."""
    payload_json = row["payload_json"] or "{}"
    try:
        payload: Any = _parse_payload(payload_json)
    except (TypeError, ValueError):
        payload = payload_json
    rs_type = row["event_type"]
    severity = row["severity"] or "info"
    detail: dict[str, Any] = {
        "rs_event_type": rs_type,
        "severity": severity,
        "source_service": SOURCE_SERVICE,
        "payload": payload,
    }
    if _detail_size(detail) > DETAIL_MAX_BYTES:
        raw = payload_json.encode("utf-8")
        detail["payload"] = {
            "_truncated": True,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "bytes": len(raw),
        }
    return {
        "event_id": row["event_id"],
        "timestamp": row["timestamp"],
        "audit_session_id": row["session_id"] or SOURCE_SERVICE,
        "event_type": RS_EVENT_TYPE_MAP.get(rs_type, FALLBACK_EVENT_TYPE),
        "agent_id": row["agent_id"] or SOURCE_SERVICE,
        "tool_name": None,
        "task_id": None,
        "target_agent_id": None,
        "detail": detail,
        "outcome": SEVERITY_OUTCOME.get(severity, "info"),
    }


def is_shortened(row: Mapping[str, Any]) -> bool:
    """Whether the receiver gets only hash and size of this row's payload.

    Derived from the row, not from a mark set when sending, so it also holds for rows
    delivered by earlier versions. Lowering DETAIL_MAX_BYTES is safe; after raising it,
    rows shortened under the old limit would no longer be recognised.
    """
    payload = to_wire_event(row)["detail"]["payload"]
    return isinstance(payload, dict) and payload.get("_truncated") is True


def encode_body(events: list[dict[str, Any]]) -> bytes:
    """E-2 body. ``allow_nan=False``: a non-finite float raises ValueError here
    instead of reaching the receiver as invalid JSON."""
    return json.dumps({"events": events}, separators=(",", ":"), allow_nan=False).encode("utf-8")


def compute_signature(secret: str, ts: str | int, body: bytes) -> str:
    """Lowercase hex HMAC-SHA256 of ``ts + "." + body`` (architecture-spec §4)."""
    msg = str(ts).encode("ascii") + b"." + body
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _parse_retry_after(value: str | None) -> float:
    if value is None:
        return DEFAULT_RETRY_AFTER_SEC
    try:
        parsed = float(value.strip())
    except ValueError:
        return DEFAULT_RETRY_AFTER_SEC
    # "inf" would become asyncio.sleep(inf) and stall the forwarder for good.
    if not math.isfinite(parsed) or parsed < 0:
        return DEFAULT_RETRY_AFTER_SEC
    return min(parsed, MAX_RETRY_AFTER_SEC)


def _error_field(resp: httpx.Response) -> str | None:
    try:
        data = resp.json()
    except ValueError:
        return None
    error = data.get("error") if isinstance(data, dict) else None
    return error if isinstance(error, str) else None


def post_batch(events: list[dict[str, Any]], client: httpx.Client) -> list[dict[str, Any]]:
    """POST one signed batch and return the receiver's per-event ``results``.

    Raises ``RateLimited`` on 429, ``PoisonBatch`` on 400 ``invalid json``, and
    ``ForwardError`` on an unencodable batch (e.g. a non-finite float), any transport
    error, any other non-200 (including 503 busy/low_disk/store unavailable and 401),
    or a malformed 200 body. Error messages never contain bodies, headers or secrets.
    """
    reason = disabled_reason()
    if reason is not None:
        raise ForwardError(reason)
    secret = Config.AUDIT_INGEST_HMAC_SECRET
    try:
        body = encode_body(events)
    except ValueError as exc:
        raise ForwardError("unencodable batch") from exc
    ts = str(int(time.time()))
    headers = {
        "Content-Type": "application/json",
        "X-Audit-Key-Id": Config.AUDIT_INGEST_KEY_ID,
        "X-Audit-Timestamp": ts,
        "X-Audit-Signature": "sha256=" + compute_signature(secret, ts, body),
    }
    try:
        resp = client.post(
            Config.AUDIT_INGEST_URL,
            content=body,
            headers=headers,
            timeout=Config.AUDIT_FORWARD_TIMEOUT_SEC,
        )
    except httpx.HTTPError as exc:
        raise ForwardError(f"transport: {type(exc).__name__}") from exc
    if resp.status_code == 429:
        raise RateLimited(_parse_retry_after(resp.headers.get("Retry-After")))
    if resp.status_code == 400 and _error_field(resp) == "invalid json":
        raise PoisonBatch("http 400 invalid json")
    if resp.status_code != 200:
        retry = resp.headers.get("Retry-After")
        suffix = f" (retry-after {retry})" if retry is not None else ""
        raise ForwardError(f"http {resp.status_code}{suffix}")
    try:
        data = resp.json()
    except ValueError as exc:
        raise ForwardError("invalid response: not json") from exc
    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, list):
        raise ForwardError("invalid response: results missing")
    return [r for r in results if isinstance(r, dict)]
