"""Identity Lifecycle Manager — REQ-SEC-003/004/014.

Session states used: PROVISION → AUTHORIZE → SUSPEND → REVOKE (AUTHENTICATE and
MONITOR are accepted by transition_state but no code path enters them).
Issues time-scoped JWTs that are reusable until expiry or revocation, supports
rotation, and enforces scope on every scope check.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import uuid
from contextlib import closing
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt

from ..audit import emit
from ..config import Config
from ..db import connect, transaction

VALID_STATES = {"PROVISION", "AUTHENTICATE", "AUTHORIZE", "MONITOR", "SUSPEND", "REVOKE"}
# Least to most sensitive.
DATA_CLASSIFICATIONS = ("public", "internal", "confidential", "restricted")
# Bounds for a requested credential TTL (hours); also enforced on the HTTP API.
TTL_HOURS_MIN = 1
TTL_HOURS_MAX = 720


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _is_expired(row: Any) -> bool:
    """True when the session's expires_at is in the past.

    The background _expiry_worker only sweeps once a minute, so callers that
    gate access must check expiry themselves rather than assume the sweep has
    already run. Unparseable or missing expires_at is treated as expired —
    fail closed.
    """
    try:
        raw = row["expires_at"]
    except (KeyError, IndexError, TypeError):
        return True
    if not raw:
        return True
    try:
        expires = datetime.fromisoformat(str(raw))
    except ValueError:
        return True
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    return expires <= _now()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _load_scope(scope_json: str) -> Any:
    """Parse a stored scope. A bare NaN/Infinity literal (a row written before
    2.0.7) is read as its text, so a read never holds a value JSON cannot render."""
    return json.loads(scope_json, parse_constant=str)


def provision_session(
    agent_id: str,
    agent_class: str = "default",
    scope: dict[str, Any] | None = None,
    ttl_hours: int | None = None,
    rotation_schedule: str | None = None,
) -> dict[str, Any]:
    """Issue a new session credential. Returns dict with session_id and token (only time)."""
    if not Config.JWT_SECRET:
        raise RuntimeError("RUNTIME_SECURITY_JWT_SECRET unset — cannot issue credentials")

    session_id = str(uuid.uuid4())
    nonce = secrets.token_urlsafe(16)
    ttl = ttl_hours or Config.CREDENTIAL_TTL_HOURS_DEFAULT
    issued = _now()
    expires = issued + timedelta(hours=ttl)
    # `scope or default` would replace an explicitly-passed empty scope ({})
    # with the wildcard default, silently granting every tool to a caller that
    # asked for none. Only substitute the default when no scope was supplied.
    if scope is None:
        scope = {"tools": ["*"], "data_classification": "internal"}
    # allow_nan=False: a NaN or infinity in the scope raises ValueError here,
    # before a token is signed or a row stored. Stored as a bare NaN literal it
    # made every later read of the sessions answer 500.
    scope_json = json.dumps(scope, allow_nan=False)

    payload = {
        "iss": Config.JWT_ISSUER,
        "sub": agent_id,
        "sid": session_id,
        "scope": scope,
        "nonce": nonce,
        "iat": int(issued.timestamp()),
        "exp": int(expires.timestamp()),
    }
    token = jwt.encode(payload, Config.JWT_SECRET, algorithm="HS256")

    with transaction() as conn:
        conn.execute(
            """
            INSERT INTO sessions
                (session_id, agent_id, agent_class, token_hash, scope_json, state,
                 issued_at, expires_at, rotation_schedule, last_activity)
            VALUES (?, ?, ?, ?, ?, 'AUTHORIZE', ?, ?, ?, ?)
            """,
            (
                session_id,
                agent_id,
                agent_class,
                _hash_token(token),
                scope_json,
                issued.isoformat(),
                expires.isoformat(),
                rotation_schedule,
                issued.isoformat(),
            ),
        )

    emit(
        "identity.state.transitioned",
        severity="info",
        agent_id=agent_id,
        session_id=session_id,
        payload={
            "from": "PROVISION",
            "to": "AUTHORIZE",
            "ttl_hours": ttl,
            "rotation_schedule": rotation_schedule,
        },
    )
    return {"session_id": session_id, "token": token, "expires_at": expires.isoformat(), "scope": scope}


def transition_state(session_id: str, new_state: str, reason: str = "") -> bool:
    if new_state not in VALID_STATES:
        return False
    with transaction() as conn:
        row = conn.execute("SELECT agent_id, state FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
        if not row:
            return False
        prev = row["state"]

        # REVOKE is terminal. Without this, any caller could walk a revoked
        # session back to AUTHORIZE, because membership in VALID_STATES was
        # the only constraint on a transition.
        if prev == "REVOKE" and new_state != "REVOKE":
            emit(
                "identity.state.transition_denied",
                severity="critical",
                agent_id=row["agent_id"],
                session_id=session_id,
                payload={"from": prev, "to": new_state, "reason": "REVOKE is terminal"},
            )
            return False

        # A suspended session may only be revoked outright or explicitly
        # reinstated via AUTHENTICATE; it must not jump straight back to
        # AUTHORIZE.
        if prev == "SUSPEND" and new_state == "AUTHORIZE":
            emit(
                "identity.state.transition_denied",
                severity="critical",
                agent_id=row["agent_id"],
                session_id=session_id,
                payload={
                    "from": prev,
                    "to": new_state,
                    "reason": "suspended sessions must re-authenticate",
                },
            )
            return False

        conn.execute(
            "UPDATE sessions SET state = ?, last_activity = ? WHERE session_id = ?",
            (new_state, _now().isoformat(), session_id),
        )
    emit(
        "identity.state.transitioned",
        severity="info",
        agent_id=row["agent_id"],
        session_id=session_id,
        payload={"from": prev, "to": new_state, "reason": reason},
    )
    return True


def revoke(session_id: str, reason: str = "") -> bool:
    """Revoke session credential immediately — REQ-SEC-004."""
    return transition_state(session_id, "REVOKE", reason=reason)


def rotate(session_id: str, ttl_hours: int | None = None) -> dict[str, Any] | None:
    """Issue new credential with same scope, then revoke the old one at once — REQ-SEC-004.

    Only a live session may be rotated. Rotating a revoked, suspended or
    expired session would mint a brand-new AUTHORIZE credential from a
    session_id that is no longer trusted, turning revocation into a
    speed bump rather than a control.
    """
    with closing(connect()) as conn:
        row = conn.execute("SELECT * FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
    if not row:
        return None
    if row["state"] in ("REVOKE", "SUSPEND"):
        emit(
            "identity.rotation.denied",
            severity="critical",
            agent_id=row["agent_id"],
            session_id=session_id,
            payload={"state": row["state"], "reason": "cannot rotate a revoked or suspended session"},
        )
        return None
    if _is_expired(row):
        emit(
            "identity.rotation.denied",
            severity="critical",
            agent_id=row["agent_id"],
            session_id=session_id,
            payload={"expires_at": row["expires_at"], "reason": "cannot rotate an expired session"},
        )
        return None
    new_session = provision_session(
        agent_id=row["agent_id"],
        agent_class=row["agent_class"],
        scope=_load_scope(row["scope_json"]),
        ttl_hours=ttl_hours,
        rotation_schedule=row["rotation_schedule"],
    )
    revoke(session_id, reason="rotation")
    emit(
        "identity.state.transitioned",
        severity="info",
        agent_id=row["agent_id"],
        session_id=session_id,
        payload={"event": "rotation", "old": session_id, "new": new_session["session_id"]},
    )
    return new_session


def verify_token(token: str) -> dict[str, Any] | None:
    if not Config.JWT_SECRET:
        return None
    try:
        payload = jwt.decode(token, Config.JWT_SECRET, algorithms=["HS256"], issuer=Config.JWT_ISSUER)
    except jwt.PyJWTError:
        return None
    with closing(connect()) as conn:
        row = conn.execute(
            "SELECT * FROM sessions WHERE session_id = ? AND token_hash = ?",
            (payload.get("sid"), _hash_token(token)),
        ).fetchone()
        if not row:
            return None
        if row["state"] in ("REVOKE", "SUSPEND"):
            return None
    return payload


def check_scope(session_id: str, required_tool: str, required_data_class: str = "internal") -> tuple[bool, str]:
    """REQ-SEC-014: enforce scope on every tool call. Out-of-scope = block + Critical event."""
    with closing(connect()) as conn:
        row = conn.execute("SELECT * FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
    if not row:
        return False, "session not found"
    if row["state"] in ("REVOKE", "SUSPEND"):
        return False, f"session state {row['state']}"
    # Expiry must be enforced here, not left to the 60-second _expiry_worker
    # sweep: between a session expiring and the next poll, this gate would
    # otherwise keep authorizing it.
    if _is_expired(row):
        emit(
            "identity.scope.violation",
            severity="critical",
            agent_id=row["agent_id"],
            session_id=session_id,
            payload={"reason": "session expired", "expires_at": row["expires_at"]},
        )
        return False, "session expired"
    scope = _load_scope(row["scope_json"])
    allowed_tools = set(scope.get("tools", []))
    if "*" not in allowed_tools and required_tool not in allowed_tools:
        emit(
            "identity.scope.violation",
            severity="critical",
            agent_id=row["agent_id"],
            session_id=session_id,
            payload={"required_tool": required_tool, "scope": list(allowed_tools)},
        )
        return False, f"tool {required_tool} not in scope"
    granted = scope.get("data_classification", "internal")
    if required_data_class not in DATA_CLASSIFICATIONS or granted not in DATA_CLASSIFICATIONS:
        # Fail closed: an unknown class is never compared (it used to raise ValueError,
        # an HTTP 500), it is denied.
        emit(
            "identity.scope.violation",
            severity="critical",
            agent_id=row["agent_id"],
            session_id=session_id,
            payload={"required_class": required_data_class, "granted_class": granted, "reason": "unknown data class"},
        )
        return False, f"unknown data class (required {required_data_class!r}, granted {granted!r})"
    if DATA_CLASSIFICATIONS.index(required_data_class) > DATA_CLASSIFICATIONS.index(granted):
        emit(
            "identity.scope.violation",
            severity="critical",
            agent_id=row["agent_id"],
            session_id=session_id,
            payload={"required_class": required_data_class, "granted_class": granted},
        )
        return False, f"data class {required_data_class} exceeds granted {granted}"
    return True, "ok"


def list_active_sessions() -> list[dict[str, Any]]:
    with closing(connect()) as conn:
        rows = conn.execute(
            "SELECT * FROM sessions WHERE state NOT IN ('REVOKE') ORDER BY issued_at DESC"
        ).fetchall()
        return [_row_summary(dict(r)) for r in rows]


def _row_summary(d: dict[str, Any]) -> dict[str, Any]:
    d["scope"] = _load_scope(d.pop("scope_json", "{}"))
    d.pop("token_hash", None)
    return d


def expire_old_credentials() -> int:
    """Background job: mark expired sessions as REVOKE."""
    expired = 0
    with transaction() as conn:
        rows = conn.execute(
            "SELECT session_id, agent_id FROM sessions WHERE state NOT IN ('REVOKE') AND expires_at < ?",
            (_now().isoformat(),),
        ).fetchall()
        for r in rows:
            conn.execute(
                "UPDATE sessions SET state = 'REVOKE', last_activity = ? WHERE session_id = ?",
                (_now().isoformat(), r["session_id"]),
            )
            expired += 1
    for r in rows:
        emit(
            "identity.state.transitioned",
            severity="info",
            agent_id=r["agent_id"],
            session_id=r["session_id"],
            payload={"to": "REVOKE", "reason": "expired"},
        )
    return expired
