"""Coordination alarms reach the session they concern, and tool-call samples reach the
tool-abuse detection. Both go through the HTTP routes, the way events really arrive."""

from __future__ import annotations

import math
import secrets
from contextlib import closing

import pytest
from fastapi.testclient import TestClient

from app import audit, db, main
from app.components import identity_lifecycle
from app.config import Config

ADMIN = secrets.token_urlsafe(24)
H = {"X-Security-Token": ADMIN}


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(main, "SECURITY_ADMIN_TOKEN", ADMIN)
    monkeypatch.setattr(Config, "JWT_SECRET", secrets.token_hex(32))
    monkeypatch.setattr(Config, "GUARDIAN_AUTONOMY", "fully_autonomous")
    with TestClient(main.app, raise_server_exceptions=False) as c:
        yield c


def _session(agent_id: str) -> str:
    return identity_lifecycle.provision_session(agent_id)["session_id"]


def _rows(sql: str, *params) -> list[dict]:
    with closing(db.connect()) as conn:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]


def _state(session_id: str) -> str:
    return _rows("SELECT state FROM sessions WHERE session_id = ?", session_id)[0]["state"]


def _css(client, score: float, **sessions):
    body = {"agent_a": "a", "agent_b": "b", "score": score, **sessions}
    return client.post("/api/security/coordination/css", json=body, headers=H)


def test_a_critical_coordination_alarm_isolates_both_sessions_and_only_those(client):
    a, b, other = _session("a"), _session("b"), _session("a")
    resp = _css(client, 0.1, session_a=a, session_b=b)
    assert resp.status_code == 200 and resp.json()["action"] == "isolate"
    assert (_state(a), _state(b), _state(other)) == ("SUSPEND", "SUSPEND", "AUTHORIZE")
    assert identity_lifecycle.check_scope(a, "search") == (False, "session state SUSPEND")


def test_the_session_timeline_names_the_reason(client):
    a, b = _session("a"), _session("b")
    _css(client, 0.1, session_a=a, session_b=b)
    for sid in (a, b):
        reasons = [e["payload"].get("reason") for e in audit.replay_session(sid)]
        assert "guardian:suspend: critical COORDINATION_FAILURE" in reasons
    assert "coordination.css.critical.breach" in [e["event_type"] for e in audit.replay_session(a)]


def test_the_isolation_is_lifted_like_any_other_suspension(client):
    a = _session("a")
    _css(client, 0.1, session_a=a)
    assert identity_lifecycle.transition_state(a, "AUTHORIZE") is False
    assert identity_lifecycle.transition_state(a, "AUTHENTICATE", reason="operator") is True
    assert identity_lifecycle.check_scope(a, "search") == (True, "ok")


@pytest.mark.parametrize("autonomy", ["advisory", "semi_autonomous"])
def test_lower_autonomy_still_isolates_nothing(client, monkeypatch, autonomy):
    monkeypatch.setattr(Config, "GUARDIAN_AUTONOMY", autonomy)
    a = _session("a")
    _css(client, 0.1, session_a=a)
    assert _state(a) == "AUTHORIZE"


def test_without_a_session_the_alarm_is_recorded_as_before(client):
    a = _session("a")
    assert _css(client, 0.1).status_code == 200
    assert _state(a) == "AUTHORIZE"
    assert [r["action"] for r in _rows("SELECT action FROM guardian_actions")] == ["not_executed:suspend"] * 2


def test_a_review_isolates_nothing(client):
    a = _session("a")
    assert _css(client, 0.3, session_a=a).json()["action"] == "review"
    assert _state(a) == "AUTHORIZE"


def test_a_session_of_another_agent_is_refused_and_nothing_is_stored(client):
    a, stranger = _session("a"), _session("stranger")
    for sessions in (
        {"session_a": stranger},
        {"session_a": a, "session_b": stranger},
        {"session_a": "no-such-session"},
        {"session_a": ""},
    ):
        assert _css(client, 0.1, **sessions).status_code == 400
    resp = client.post(
        "/api/security/coordination/tue", json={"agent_id": "a", "score": 0.1, "session_id": stranger}, headers=H
    )
    assert resp.status_code == 400
    assert (_state(a), _state(stranger)) == ("AUTHORIZE", "AUTHORIZE")
    assert _rows("SELECT * FROM coordination_scores") == []


def test_a_degraded_tool_score_names_the_session(client):
    a = _session("a")
    for _ in range(Config.TUE_DEGRADED_WINDOWS):
        client.post("/api/security/coordination/tue", json={"agent_id": "a", "score": 0.1, "session_id": a}, headers=H)
    assert _rows("SELECT session_id, action FROM guardian_actions") == [{"session_id": a, "action": "warn"}]
    assert _state(a) == "AUTHORIZE"


# --- tool abuse ---


def _sample(client, value: float, session_id: str | None = None, metric: str = "tool_calls_per_min") -> dict:
    body = {"agent_id": "a", "metric": metric, "value": value, "session_id": session_id}
    resp = client.post("/api/security/behavioral/sample", json=body, headers=H)
    assert resp.status_code == 200, resp.text[:200]
    return resp.json()


def _warm_up(client, n: int, metric: str = "tool_calls_per_min") -> None:
    for i in range(n):
        _sample(client, 9.0 + 2 * (i % 2), metric=metric)  # mean 10


def _threats() -> list[dict]:
    return _rows("SELECT threat_id, severity, session_id FROM threat_events WHERE type = 'TOOL_ABUSE'")


@pytest.mark.parametrize("value,severity,action", [(50.0, "high", "throttle"), (100.0, "critical", "suspend")])
def test_a_burst_of_tool_calls_is_a_tool_abuse_threat(client, value, severity, action):
    _warm_up(client, 10)
    a = _session("a")
    res = _sample(client, value, a)
    (threat,) = _threats()
    assert (threat["severity"], threat["session_id"]) == (severity, a)
    assert res["tool_abuse"]["threat_id"] == threat["threat_id"]
    (row,) = _rows("SELECT action, threat_id FROM guardian_actions WHERE reason = ?", f"{severity} TOOL_ABUSE")
    assert row == {"action": action, "threat_id": threat["threat_id"]}
    assert "threat.tool_abuse.detected" in [e["event_type"] for e in audit.replay_session(a)]


def test_below_five_times_the_usual_rate_is_no_tool_abuse(client):
    _warm_up(client, 10)
    assert "tool_abuse" not in _sample(client, 49.0)
    assert _threats() == []


def test_no_tool_abuse_before_the_baseline_is_settled(client):
    _warm_up(client, Config.BASELINE_MIN_SESSIONS - 1)
    assert "tool_abuse" not in _sample(client, 1000.0)
    assert _threats() == []


def test_other_metrics_are_not_tool_abuse(client):
    _warm_up(client, 10, metric="tokens_per_min")
    assert "tool_abuse" not in _sample(client, 1000.0, metric="tokens_per_min")
    assert _threats() == []


def test_one_call_from_an_almost_idle_agent_is_no_tool_abuse(client):
    a = _session("a")
    for value in [0.0] * 9 + [1.0, 1.0]:
        assert "tool_abuse" not in _sample(client, value, a)
    assert _threats() == []
    assert _state(a) == "AUTHORIZE"


def test_a_tenfold_jump_at_a_normal_rate_suspends(client):
    _warm_up(client, 10)
    a = _session("a")
    _sample(client, 100.0, a)
    assert _state(a) == "SUSPEND"


def test_a_tiny_baseline_gives_a_finite_ratio(client):
    a = _session("a")
    for value in [0.0] * 9 + [1e-310]:
        _sample(client, value)
    assert math.isfinite(_sample(client, 100.0, a)["tool_abuse"]["ratio"])
    replay = client.get(f"/api/security/forensic/session/{a}", headers=H)
    assert replay.status_code == 200 and "threat.tool_abuse.detected" in replay.text


def test_a_sample_for_a_session_of_another_agent_is_refused(client):
    stranger = _session("stranger")
    for session_id in (stranger, "no-such-session", ""):
        body = {"agent_id": "a", "metric": "tool_calls_per_min", "value": 1.0, "session_id": session_id}
        assert client.post("/api/security/behavioral/sample", json=body, headers=H).status_code == 400
    assert _rows("SELECT * FROM baselines") == []
