"""Severity "high" is never weaker than "warning", and anomalies carry their real severity.

Triage row 16 (2026-11-13). The decision matrix had rows for ``("high", <three threat
types>)`` but no ``("high", "*")`` row, so a "high" signal of any other type fell through
to ``observe``, weaker than the ``warn`` given to "warning". The behavioural-sample route
always escalated with the literal "high" and the type ``BEHAVIORAL_ANOMALY``, so no
behavioural anomaly, however large, was ever more than observed in any autonomy mode.

The matrix now has a ``("high", "*")`` row (``throttle``), and the route passes the
severity the monitor computed for the anomaly (``warning`` or ``critical``).
"""

from __future__ import annotations

import secrets
from contextlib import closing
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from app import db, main
from app.components import guardian_agent, identity_lifecycle
from app.config import Config

ADMIN = secrets.token_urlsafe(24)
H = {"X-Security-Token": ADMIN, "Content-Type": "application/json"}

# Weakest to strongest. "review" (a request for operator review) is not ranked here.
STRENGTH = ("observe", "warn", "throttle", "suspend", "isolate", "block_session")
# "high" threat types with no row of their own: the behavioural route's old literal,
# a single-signature prompt injection (main.threats_check), and a type nobody listed.
UNLISTED_HIGH_TYPES = ("BEHAVIORAL_ANOMALY", "PROMPT_INJECTION", "SOMETHING_NEW")
# autonomy -> (executed, executed_action) for a suggested "throttle"
THROTTLE_OUTCOME = {
    "advisory": (False, "logged"),
    "semi_autonomous": (True, "throttle"),
    "fully_autonomous": (True, "throttle"),
}
MODES = tuple(THROTTLE_OUTCOME)


@pytest.fixture
def session(monkeypatch):
    monkeypatch.setattr(Config, "JWT_SECRET", secrets.token_hex(32))
    return identity_lifecycle.provision_session("agent-h")["session_id"]


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(main, "SECURITY_ADMIN_TOKEN", ADMIN)
    with TestClient(main.app, raise_server_exceptions=False) as c:
        yield c


def _state(session_id: str) -> str:
    with closing(db.connect()) as conn:
        return conn.execute("SELECT state FROM sessions WHERE session_id = ?", (session_id,)).fetchone()["state"]


def _actions(agent_id: str) -> list[dict]:
    with closing(db.connect()) as conn:
        return [
            dict(r)
            for r in conn.execute("SELECT * FROM guardian_actions WHERE agent_id = ? ORDER BY id", (agent_id,))
        ]


# --- the matrix: "high" with no row of its own -------------------------------------

@pytest.mark.parametrize("threat_type", UNLISTED_HIGH_TYPES)
@pytest.mark.parametrize("mode", MODES)
def test_high_without_its_own_row_is_throttle_in_every_mode(mode, threat_type, session):
    res = guardian_agent.evaluate("agent-h", session, threat_type, "high", autonomy=mode)
    assert res["suggested_action"] == "throttle"
    assert (res["executed"], res["executed_action"]) == THROTTLE_OUTCOME[mode]
    row = _actions("agent-h")[-1]
    assert (row["action"], row["autonomy_level"], row["reason"]) == (
        THROTTLE_OUTCOME[mode][1], mode, f"high {threat_type}",
    )
    # throttle is a record: the session itself is never touched.
    assert _state(session) == "AUTHORIZE"


@pytest.mark.parametrize("threat_type", UNLISTED_HIGH_TYPES + ("DATA_EXFILTRATION", "TOOL_ABUSE"))
@pytest.mark.parametrize("mode", MODES)
def test_high_is_at_least_as_strong_as_warning_in_every_mode(mode, threat_type, session):
    warning = guardian_agent.evaluate("agent-h", session, threat_type, "warning", autonomy=mode)
    high = guardian_agent.evaluate("agent-h", session, threat_type, "high", autonomy=mode)
    assert STRENGTH.index(high["suggested_action"]) >= STRENGTH.index(warning["suggested_action"]), (
        warning["suggested_action"], high["suggested_action"],
    )
    # Whatever warning got carried out in this mode, high got carried out too.
    assert high["executed"] is warning["executed"]


def test_no_high_signal_resolves_to_observe():
    for threat_type in UNLISTED_HIGH_TYPES + ("DATA_EXFILTRATION", "TOOL_ABUSE", "MEMORY_POISONING"):
        suggested = guardian_agent.DECISION_MATRIX.get(("high", threat_type)) or guardian_agent.DECISION_MATRIX.get(
            ("high", "*")
        )
        assert suggested not in (None, "observe"), threat_type


# --- the behavioural route passes the anomaly's own severity ------------------------

def _seed_baseline(agent_id: str) -> None:
    """A settled baseline (mean 100, stddev 10, 1000 samples) for metric ``m``."""
    with closing(db.connect()) as conn:
        conn.execute(
            "INSERT INTO baselines (agent_id, metric, mean, stddev, p95, sample_count, last_updated) "
            "VALUES (?, 'm', 100.0, 10.0, 120.0, 1000, ?)",
            (agent_id, datetime.now(timezone.utc).isoformat()),
        )
        conn.commit()


def _sample(client, agent_id: str, value: float, session_id: str | None) -> dict:
    body = {"agent_id": agent_id, "metric": "m", "value": value}
    if session_id is not None:
        body["session_id"] = session_id
    resp = client.post("/api/security/behavioral/sample", json=body, headers=H)
    assert resp.status_code == 200, resp.text[:200]
    return resp.json()


# autonomy -> (guardian_actions.action, session state afterwards)
MILD_OUTCOME = {
    "advisory": ("logged", "AUTHORIZE"),
    "semi_autonomous": ("warn", "AUTHORIZE"),
    "fully_autonomous": ("warn", "AUTHORIZE"),
}
SEVERE_OUTCOME = {
    "advisory": ("logged", "AUTHORIZE"),
    "semi_autonomous": ("recommend:suspend", "AUTHORIZE"),
    "fully_autonomous": ("suspend", "SUSPEND"),
}


@pytest.mark.parametrize("mode", MODES)
def test_mild_anomaly_reaches_the_guardian_as_warning(mode, client, session, monkeypatch):
    monkeypatch.setattr(Config, "GUARDIAN_AUTONOMY", mode)
    _seed_baseline("agent-h")
    res = _sample(client, "agent-h", 130.0, session)  # z just under 3: threshold 2.5, critical from 3.75
    assert res["anomaly"] is True and abs(res["zscore"]) < res["threshold"] * 1.5, res
    assert res["severity"] == "warning"
    rows = _actions("agent-h")
    assert len(rows) == 1
    assert rows[0]["reason"] == "warning BEHAVIORAL_ANOMALY"
    assert (rows[0]["action"], _state(session)) == MILD_OUTCOME[mode]


@pytest.mark.parametrize("mode", MODES)
def test_severe_anomaly_reaches_the_guardian_as_critical(mode, client, session, monkeypatch):
    monkeypatch.setattr(Config, "GUARDIAN_AUTONOMY", mode)
    _seed_baseline("agent-h")
    res = _sample(client, "agent-h", 1000.0, session)
    assert res["anomaly"] is True and abs(res["zscore"]) >= res["threshold"] * 1.5, res
    assert res["severity"] == "critical"
    rows = _actions("agent-h")
    assert len(rows) == 1
    assert rows[0]["reason"] == "critical BEHAVIORAL_ANOMALY"
    assert (rows[0]["action"], _state(session)) == SEVERE_OUTCOME[mode]


def test_severe_anomaly_without_a_session_is_not_reported_executed(client, monkeypatch):
    monkeypatch.setattr(Config, "GUARDIAN_AUTONOMY", "fully_autonomous")
    _seed_baseline("agent-n")
    _sample(client, "agent-n", 1000.0, None)
    assert [r["action"] for r in _actions("agent-n")] == ["not_executed:suspend"]


def test_sample_inside_the_threshold_does_not_reach_the_guardian(client, session, monkeypatch):
    monkeypatch.setattr(Config, "GUARDIAN_AUTONOMY", "fully_autonomous")
    _seed_baseline("agent-h")
    res = _sample(client, "agent-h", 105.0, session)
    assert res["anomaly"] is False
    assert _actions("agent-h") == []
    assert _state(session) == "AUTHORIZE"
