"""Guardian autonomy: unknown values fail closed, and guardian records tell the truth.

``GUARDIAN_AUTONOMY`` used to accept any string, and every value that was not exactly
``advisory`` or ``semi_autonomous`` fell into the fully-autonomous branch, so a typo
such as ``fully-autonomous`` or ``Advisory`` silently enabled automatic suspend and
revoke. The service now refuses to start on an unknown value, and the guardian itself
takes no automatic action for a level it does not recognise.

A guardian_actions row must also not claim what did not happen: no operator
notification mechanism exists (``operator_notified`` is 0), and an action that needs a
session (suspend, isolate, block_session) is not reported as executed when there is
no session to act on or the state change is refused.
"""

from __future__ import annotations

import os
import secrets
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest

from app import db
from app.components import guardian_agent, identity_lifecycle
from app.config import Config

ROOT = Path(__file__).resolve().parent.parent
VALID = ("advisory", "semi_autonomous", "fully_autonomous")
SUBPROCESS_TIMEOUT_SEC = 60


def _load_config(value: str | None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env.pop("GUARDIAN_AUTONOMY", None)
    if value is not None:
        env["GUARDIAN_AUTONOMY"] = value
    return subprocess.run(
        [sys.executable, "-c", "from app.config import Config; print(Config.GUARDIAN_AUTONOMY)"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=SUBPROCESS_TIMEOUT_SEC,
    )


@pytest.mark.parametrize(
    "value", ["fully-autonomous", "FULLY_AUTONOMOUS", "Advisory", "semi-autonomous", "yes", "", " "]
)
def test_unknown_autonomy_value_refuses_to_start(value):
    proc = _load_config(value)
    assert proc.returncode != 0, f"config loaded with GUARDIAN_AUTONOMY={value!r}: {proc.stdout!r}"
    assert "GUARDIAN_AUTONOMY" in proc.stderr
    for allowed in VALID:
        assert allowed in proc.stderr, f"error does not name {allowed!r}: {proc.stderr[-400:]}"


@pytest.mark.parametrize("value", VALID)
def test_each_valid_autonomy_value_loads(value):
    proc = _load_config(value)
    assert proc.returncode == 0, proc.stderr[-400:]
    assert proc.stdout.strip() == value


def test_unset_autonomy_defaults_to_advisory():
    proc = _load_config(None)
    assert proc.returncode == 0, proc.stderr[-400:]
    assert proc.stdout.strip() == "advisory"


@pytest.fixture
def session(monkeypatch):
    monkeypatch.setattr(Config, "JWT_SECRET", secrets.token_hex(32))
    return identity_lifecycle.provision_session("agent-g")["session_id"]


def _state(session_id: str) -> str:
    with closing(db.connect()) as conn:
        return conn.execute("SELECT state FROM sessions WHERE session_id = ?", (session_id,)).fetchone()["state"]


def _last_action() -> dict:
    with closing(db.connect()) as conn:
        return dict(conn.execute("SELECT * FROM guardian_actions ORDER BY id DESC LIMIT 1").fetchone())


@pytest.mark.parametrize("value", ["fully-autonomous", "FULLY_AUTONOMOUS", "yes", ""])
def test_evaluate_with_unknown_autonomy_takes_no_action(value, session):
    res = guardian_agent.evaluate("agent-g", session, "PRIVILEGE_ESCALATION", "critical", autonomy=value)
    assert res["executed"] is False
    assert res["executed_action"] == "logged"
    assert _state(session) == "AUTHORIZE"


@pytest.mark.parametrize("value", ["fully-autonomous", "semi_autonomous ", "Advisory", ""])
def test_unknown_autonomy_is_recorded_as_advisory(value, session):
    """The guardian's own check (not only the else branch) maps an unknown level to advisory.

    Without it the action still falls to "logged", but the row and the event record the
    unknown level as if it were in force, so the audit trail misstates the autonomy.
    """
    res = guardian_agent.evaluate("agent-g", session, "PRIVILEGE_ESCALATION", "critical", autonomy=value)
    assert res["autonomy"] == "advisory"
    row = _last_action()
    assert row["autonomy_level"] == "advisory"
    assert row["action"] == "logged"
    with closing(db.connect()) as conn:
        payloads = [
            r["payload_json"]
            for r in conn.execute(
                "SELECT payload_json FROM forensic_events WHERE event_type = 'guardian.action.taken' "
                "ORDER BY rowid DESC LIMIT 1"
            )
        ]
    assert payloads and '"autonomy": "advisory"' in payloads[0], payloads


def test_block_session_on_unknown_session_is_not_reported_executed():
    """A refused revoke (no such session) must not be reported as an executed block_session."""
    res = guardian_agent.evaluate(
        "agent-g", "no-such-session", "PROMPT_INJECTION", "critical", autonomy="fully_autonomous"
    )
    assert res["suggested_action"] == "block_session"
    assert res["executed"] is False
    assert res["executed_action"] == "not_executed:block_session"
    assert _last_action()["action"] == "not_executed:block_session"


def test_advisory_only_logs(session):
    res = guardian_agent.evaluate("agent-g", session, "PRIVILEGE_ESCALATION", "critical", autonomy="advisory")
    assert (res["executed"], res["executed_action"]) == (False, "logged")
    assert _state(session) == "AUTHORIZE"


def test_semi_autonomous_recommends_suspend_and_runs_warn(session):
    res = guardian_agent.evaluate("agent-g", session, "PRIVILEGE_ESCALATION", "critical", autonomy="semi_autonomous")
    assert (res["executed"], res["executed_action"]) == (False, "recommend:suspend")
    assert _state(session) == "AUTHORIZE"
    res = guardian_agent.evaluate("agent-g", session, "COORDINATION_DEGRADED", "warning", autonomy="semi_autonomous")
    assert (res["executed"], res["executed_action"]) == (True, "warn")


def test_fully_autonomous_suspends(session):
    res = guardian_agent.evaluate("agent-g", session, "PRIVILEGE_ESCALATION", "critical", autonomy="fully_autonomous")
    assert (res["executed"], res["executed_action"]) == (True, "suspend")
    assert _state(session) == "SUSPEND"


def test_fully_autonomous_block_session_revokes(session):
    res = guardian_agent.evaluate("agent-g", session, "PROMPT_INJECTION", "critical", autonomy="fully_autonomous")
    assert (res["executed"], res["executed_action"]) == (True, "block_session")
    assert _state(session) == "REVOKE"


def test_guardian_row_does_not_claim_operator_notified(session):
    guardian_agent.evaluate("agent-g", session, "PRIVILEGE_ESCALATION", "critical", autonomy="fully_autonomous")
    assert _last_action()["operator_notified"] == 0


def test_session_action_without_a_session_is_not_reported_executed():
    # A coordination score without sessions escalates with session_id=None; nothing can be isolated.
    res = guardian_agent.evaluate("agent-x", None, "COORDINATION_FAILURE", "critical", autonomy="fully_autonomous")
    assert res["executed"] is False
    assert res["executed_action"] == "not_executed:suspend"
    assert _last_action()["action"] == "not_executed:suspend"


def test_refused_state_change_is_not_reported_executed(session):
    identity_lifecycle.revoke(session, reason="test")
    # REVOKE is terminal, so the guardian's suspend is refused.
    res = guardian_agent.evaluate("agent-g", session, "PRIVILEGE_ESCALATION", "critical", autonomy="fully_autonomous")
    assert res["executed"] is False
    assert res["executed_action"] == "not_executed:suspend"
    assert _state(session) == "REVOKE"
