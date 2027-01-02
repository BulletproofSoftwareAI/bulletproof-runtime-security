"""Guardian Agent — REQ-SEC-010.

Decision matrix consuming signals from all other components.
3 autonomy levels: advisory | semi_autonomous | fully_autonomous.

advisory          → log only, operator review required for any action
semi_autonomous   → log + recommend; observe/warn/throttle recorded as executed,
                    suspend/isolate/block_session recorded as recommendations
fully_autonomous  → suspend/isolate/block_session executed against the session

Every decision is written to guardian_actions and emitted as guardian.action.taken.
No operator notification is sent by this service; consumers of those events notify.
"throttle" is a record for an upstream gateway to enforce; nothing is rate-limited here.
An unknown autonomy value is treated as advisory (no automatic action); Config refuses
to start with one, so this only guards direct callers of evaluate().
"""

from __future__ import annotations

import time
from contextlib import closing
from datetime import datetime, timezone
from typing import Any

from ..audit import emit
from ..config import GUARDIAN_AUTONOMY_LEVELS, Config
from ..db import connect, transaction
from . import identity_lifecycle

# Actions that only record a decision; they need no session to "execute".
RECORD_ONLY_ACTIONS = ("observe", "warn", "throttle", "review")
# What semi_autonomous carries out itself; everything else becomes a recommendation.
SEMI_AUTONOMOUS_ACTIONS = ("observe", "warn", "throttle")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# Decision matrix — { (severity, threat_type) : suggested_action }
DECISION_MATRIX: dict[tuple[str, str], str] = {
    ("info", "*"): "observe",
    ("warning", "*"): "warn",
    ("high", "TOOL_ABUSE"): "throttle",
    ("high", "MEMORY_POISONING"): "review",
    ("high", "DATA_EXFILTRATION"): "warn",
    # Any other "high": without this row it fell through to "observe", below "warning".
    ("high", "*"): "throttle",
    ("critical", "PRIVILEGE_ESCALATION"): "suspend",
    ("critical", "PROMPT_INJECTION"): "block_session",
    ("critical", "DATA_EXFILTRATION"): "suspend",
    ("critical", "MEMORY_POISONING"): "isolate",
    ("critical", "*"): "suspend",
}


def evaluate(
    agent_id: str,
    session_id: str | None,
    threat_type: str,
    severity: str,
    threat_id: str | None = None,
    autonomy: str | None = None,
) -> dict[str, Any]:
    """Decide and (depending on autonomy) execute action."""
    autonomy = Config.GUARDIAN_AUTONOMY if autonomy is None else autonomy
    if autonomy not in GUARDIAN_AUTONOMY_LEVELS:
        # Fail closed: an unrecognised level never grants automatic action.
        print(f"[guardian] unknown autonomy {autonomy!r}; treating as advisory")
        autonomy = "advisory"
    suggested = DECISION_MATRIX.get((severity, threat_type)) or DECISION_MATRIX.get((severity, "*")) or "observe"

    cause = f"{severity} {threat_type}"
    executed = False
    started = time.perf_counter()

    if autonomy == "advisory":
        executed_action = "logged"
    elif autonomy == "semi_autonomous":
        if suggested in SEMI_AUTONOMOUS_ACTIONS:
            executed = _execute_action(agent_id, session_id, suggested, cause)
            executed_action = suggested if executed else f"not_executed:{suggested}"
        else:
            executed_action = f"recommend:{suggested}"
    elif autonomy == "fully_autonomous":
        executed = _execute_action(agent_id, session_id, suggested, cause)
        executed_action = suggested if executed else f"not_executed:{suggested}"
    else:  # unreachable: validated above; never grant fully_autonomous by default
        executed_action = "logged"

    # Time taken to decide and act in-process; no notification is sent.
    notify_latency_sec = round(time.perf_counter() - started, 3)

    with transaction() as conn:
        conn.execute(
            """
            INSERT INTO guardian_actions
                (agent_id, session_id, action, autonomy_level, reason, threat_id,
                 operator_notified, notify_latency_sec, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)
            """,
            (
                agent_id,
                session_id,
                executed_action,
                autonomy,
                cause,
                threat_id,
                notify_latency_sec,
                _now_iso(),
            ),
        )

    emit(
        "guardian.action.taken",
        severity=severity,
        agent_id=agent_id,
        session_id=session_id,
        payload={
            "autonomy": autonomy,
            "action_suggested": suggested,
            "action_executed": executed_action,
            "executed": executed,
            "threat_id": threat_id,
            "notify_latency_sec": notify_latency_sec,
        },
    )

    return {
        "agent_id": agent_id,
        "session_id": session_id,
        "suggested_action": suggested,
        "executed_action": executed_action,
        "executed": executed,
        "autonomy": autonomy,
        "notify_latency_sec": notify_latency_sec,
    }


def _execute_action(agent_id: str, session_id: str | None, action: str, cause: str) -> bool:
    """Carry out ``action``; True only if it took effect. ``cause`` goes into the reason of
    the session's state change, so the session's own timeline says why it was stopped.

    observe/warn/throttle are records only (throttle is for an upstream gateway to
    enforce). suspend/isolate/block_session need a session: without one, or when the
    state change is refused (e.g. the session is already revoked), nothing happened
    and the caller must not report the action as executed.
    """
    if action in RECORD_ONLY_ACTIONS:
        return True
    if not session_id:
        return False
    if action in ("suspend", "isolate"):
        return identity_lifecycle.transition_state(session_id, "SUSPEND", reason=f"guardian:{action}: {cause}")
    if action == "block_session":
        return identity_lifecycle.revoke(session_id, reason=f"guardian:block_session: {cause}")
    return False


def history(agent_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
    with closing(connect()) as conn:
        if agent_id:
            rows = conn.execute(
                "SELECT * FROM guardian_actions WHERE agent_id = ? ORDER BY timestamp DESC LIMIT ?",
                (agent_id, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM guardian_actions ORDER BY timestamp DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]
