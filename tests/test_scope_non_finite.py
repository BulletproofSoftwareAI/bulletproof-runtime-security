"""2.0.7: a non-finite number anywhere in ``scope`` is a 422, and nothing is stored.

``ProvisionSessionRequest.scope`` is free-form (``dict[str, Any]``), so 2.0.6's
integer-field checks did not reach it. ``{"x": NaN}`` (or ``[1e400]``, or
``{"y": -Infinity}`` nested deeper) was accepted, stored as the bare ``NaN``
literal in ``scope_json`` and echoed in the response, which then answered 500.
Every later ``GET /api/security/sessions``, ``GET /api/security/dashboard`` and
``POST .../rotate`` answered 500 for every caller, and rotate re-issued the
poisoned scope. The scope is now checked (iteratively) for non-finite numbers
before anything is stored; storing and signing also use ``allow_nan=False``.
"""

from __future__ import annotations

import json
import math
import secrets
from contextlib import closing

import pytest
from fastapi.testclient import TestClient

from app import db, main
from app.components import identity_lifecycle
from app.config import Config

ADMIN = secrets.token_urlsafe(24)
H = {"X-Security-Token": ADMIN, "Content-Type": "application/json"}

SCOPES = {
    "top-nan": '{"tools": ["*"], "x": NaN}',
    "list-1e400": '{"tools": ["*"], "x": [1e400]}',
    "nested-neg-inf": '{"tools": ["*"], "x": {"y": -Infinity}}',
    "deep-list": '{"tools": ["*"], "x": [[[[[{"z": [1, 2, Infinity]}]]]]]}',
    "in-tools": '{"tools": ["*", NaN]}',
}


@pytest.fixture(autouse=True)
def jwt_secret(monkeypatch):
    monkeypatch.setattr(Config, "JWT_SECRET", secrets.token_hex(32))


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(main, "SECURITY_ADMIN_TOKEN", ADMIN)
    with TestClient(main.app, raise_server_exceptions=False) as c:
        yield c


def _sessions() -> int:
    with closing(db.connect()) as conn:
        return conn.execute("SELECT count(*) FROM sessions").fetchone()[0]


def _strict(resp) -> object:
    return json.loads(resp.text, parse_constant=lambda c: pytest.fail(f"non-JSON constant {c}"))


@pytest.mark.parametrize("kind", list(SCOPES))
def test_non_finite_scope_is_422_and_not_stored(client, kind):
    before = _sessions()
    resp = client.post(
        "/api/security/sessions", content='{"agent_id": "nf", "scope": %s}' % SCOPES[kind], headers=H
    )
    assert resp.status_code == 422, (resp.status_code, resp.text[:300])
    detail = _strict(resp)["detail"]
    assert any("scope" in [str(p) for p in err["loc"]] for err in detail), detail
    assert _sessions() == before


@pytest.mark.parametrize("kind", list(SCOPES))
def test_reads_stay_readable_after_a_refused_scope(client, kind):
    client.post("/api/security/sessions", content='{"agent_id": "nf", "scope": %s}' % SCOPES[kind], headers=H)
    ok = client.post(
        "/api/security/sessions", content='{"agent_id": "nf-ok", "scope": {"tools": ["*"], "n": 1.5}}', headers=H
    )
    assert ok.status_code == 200, ok.text
    assert ok.json()["scope"] == {"tools": ["*"], "n": 1.5}
    for path in ("/api/security/sessions", "/api/security/dashboard"):
        r = client.get(path, headers=H)
        assert r.status_code == 200, (path, r.status_code, r.text[:200])
    rot = client.post(f"/api/security/sessions/{ok.json()['session_id']}/rotate", headers=H)
    assert rot.status_code == 200, rot.text
    _strict(rot)
    _strict(client.get("/api/security/sessions", headers=H))


def test_finite_scope_values_are_kept(client):
    scope = '{"tools": ["read"], "data_classification": "public", "limits": {"rate": 0.25, "n": [1, -2, 1e300]}}'
    resp = client.post("/api/security/sessions", content='{"agent_id": "nf", "scope": %s}' % scope, headers=H)
    assert resp.status_code == 200, resp.text
    assert resp.json()["scope"]["limits"] == {"rate": 0.25, "n": [1, -2, 1e300]}


def test_provision_refuses_non_finite_scope_directly():
    """Defence in depth: a caller of the component (not the HTTP model) cannot store one."""
    before = _sessions()
    with pytest.raises(ValueError):
        identity_lifecycle.provision_session(agent_id="nf", scope={"tools": ["*"], "x": [math.inf]})
    assert _sessions() == before


def test_legacy_row_with_non_finite_scope_stays_readable(client):
    """A row an earlier version stored with a bare NaN literal no longer makes reads 500."""
    ok = client.post("/api/security/sessions", content='{"agent_id": "legacy"}', headers=H).json()
    with closing(db.connect()) as conn:
        conn.execute(
            "UPDATE sessions SET scope_json = ? WHERE session_id = ?",
            ('{"tools": ["*"], "x": NaN, "y": [Infinity]}', ok["session_id"]),
        )
        conn.commit()
    for path in ("/api/security/sessions", "/api/security/dashboard"):
        r = client.get(path, headers=H)
        assert r.status_code == 200, (path, r.status_code, r.text[:200])
        _strict(r)
    rot = client.post(f"/api/security/sessions/{ok['session_id']}/rotate", headers=H)
    assert rot.status_code == 200, rot.text
    assert _strict(rot)["scope"] == {"tools": ["*"], "x": "NaN", "y": ["Infinity"]}
