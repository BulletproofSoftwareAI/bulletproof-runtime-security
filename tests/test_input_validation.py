"""Bad input gets a 4xx or a denial, never an unhandled 500.

- ``required_data_class`` outside public/internal/confidential/restricted raised
  ValueError inside the scope check (HTTP 500). It is now a 422; a session whose stored
  scope names an unknown class is denied (fail closed), not crashed on.
- ``ttl_hours`` had no bounds: a negative value minted an already-expired token and a
  huge one raised OverflowError (HTTP 500). It must now be 1..720 on provision and
  rotate.
- A date-only SOC 2 ``period_end`` excluded every event on that day, because
  ``'2026-11-30T10:00…' > '2026-11-30'``. A date-only end now covers the whole day.
"""

from __future__ import annotations

import secrets
from contextlib import closing

import pytest
from fastapi.testclient import TestClient

from app import audit, compliance, db, main
from app.components import identity_lifecycle
from app.config import Config

ADMIN = secrets.token_urlsafe(24)
H = {"X-Security-Token": ADMIN}


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(main, "SECURITY_ADMIN_TOKEN", ADMIN)
    monkeypatch.setattr(Config, "JWT_SECRET", secrets.token_hex(32))
    with TestClient(main.app, raise_server_exceptions=False) as c:
        yield c


def _provision(client, **body) -> dict:
    resp = client.post("/api/security/sessions", json={"agent_id": "agent-v", **body}, headers=H)
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_unknown_required_data_class_is_422(client):
    sid = _provision(client)["session_id"]
    resp = client.post(
        "/api/security/scope/check",
        json={"session_id": sid, "required_tool": "search", "required_data_class": "top-secret"},
        headers=H,
    )
    assert resp.status_code == 422, (resp.status_code, resp.text[:200])


def test_known_required_data_class_still_checked(client):
    sid = _provision(client, scope={"tools": ["search"], "data_classification": "internal"})["session_id"]
    ok = client.post(
        "/api/security/scope/check",
        json={"session_id": sid, "required_tool": "search", "required_data_class": "internal"},
        headers=H,
    ).json()
    assert ok["allowed"] is True
    denied = client.post(
        "/api/security/scope/check",
        json={"session_id": sid, "required_tool": "search", "required_data_class": "restricted"},
        headers=H,
    ).json()
    assert denied["allowed"] is False


def test_unknown_granted_data_class_is_denied_not_500(client):
    sid = _provision(client, scope={"tools": ["*"], "data_classification": "secret"})["session_id"]
    resp = client.post(
        "/api/security/scope/check",
        json={"session_id": sid, "required_tool": "search", "required_data_class": "public"},
        headers=H,
    )
    assert resp.status_code == 200, (resp.status_code, resp.text[:200])
    assert resp.json()["allowed"] is False


def test_check_scope_unknown_required_class_denies(monkeypatch):
    monkeypatch.setattr(Config, "JWT_SECRET", secrets.token_hex(32))
    sid = identity_lifecycle.provision_session("agent-c")["session_id"]
    ok, _ = identity_lifecycle.check_scope(sid, "search", "top-secret")
    assert ok is False


@pytest.mark.parametrize("ttl", [0, -1, 721, 10**9])
def test_out_of_range_ttl_is_422_on_provision(client, ttl):
    resp = client.post("/api/security/sessions", json={"agent_id": "agent-v", "ttl_hours": ttl}, headers=H)
    assert resp.status_code == 422, (ttl, resp.status_code, resp.text[:200])


@pytest.mark.parametrize("ttl", [-1, 10**9])
def test_out_of_range_ttl_is_422_on_rotate(client, ttl):
    sid = _provision(client)["session_id"]
    resp = client.post(f"/api/security/sessions/{sid}/rotate", params={"ttl_hours": ttl}, headers=H)
    assert resp.status_code == 422, (ttl, resp.status_code, resp.text[:200])


@pytest.mark.parametrize("ttl", [1, 8, 720])
def test_in_range_ttl_is_accepted(client, ttl):
    body = _provision(client, ttl_hours=ttl)
    assert body["token"]


def _event_day() -> str:
    event_id = audit.emit("identity.state.transitioned", agent_id="agent-p")
    with closing(db.connect()) as conn:
        ts = conn.execute("SELECT timestamp FROM forensic_events WHERE event_id = ?", (event_id,)).fetchone()[0]
    return ts[:10]


def test_date_only_period_end_includes_that_day():
    day = _event_day()
    report = compliance.generate_soc2_report(day, day)
    types = {r["event_type"] for r in report["audit_events_summary"]}
    assert "identity.state.transitioned" in types, report["audit_events_summary"]


def test_full_timestamp_period_is_used_as_given():
    day = _event_day()
    # An end at the very start of the day is honoured as given: later events are outside it.
    report = compliance.generate_soc2_report(f"{day}T00:00:00+00:00", f"{day}T00:00:00+00:00")
    assert report["period"]["end"] == f"{day}T00:00:00+00:00"
    assert report["audit_events_summary"] == []
