"""A body nested very deep is a 422 on every route, never a 500, and is not stored.

FastAPI's JSON encoder recurses once per level. An error answer that repeated such an input
failed, and a session with such a scope was stored and then broke the list of sessions.
"""

from __future__ import annotations

import secrets
from contextlib import closing

import pytest
from fastapi.testclient import TestClient

from app import db, main
from app.config import Config

ADMIN = secrets.token_urlsafe(24)
H = {"X-Security-Token": ADMIN, "Content-Type": "application/json"}
SESSIONS = "/api/security/sessions"


def _arrays(n: int) -> str:
    return "[" * n + "]" * n


def _objects(n: int) -> str:
    return '{"a":' * n + "1" + "}" * n


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(main, "SECURITY_ADMIN_TOKEN", ADMIN)
    monkeypatch.setattr(Config, "JWT_SECRET", secrets.token_hex(32))
    with TestClient(main.app, raise_server_exceptions=False) as c:
        yield c


@pytest.mark.parametrize("levels", [600, 990, 2000, 5000])
@pytest.mark.parametrize("nest", [_arrays, _objects])
@pytest.mark.parametrize("path,body", [
    (SESSIONS, '{"agent_id": %s}'),
    (SESSIONS, '{"scope": %s}'),
    ("/api/security/behavioral/sample", "%s"),
    ("/api/security/behavioral/outbound", '{"session_id": "s", "agent_id": "d", "bytes_out": %s, "destination_host": "h"}'),
])
def test_a_refused_deep_input_is_a_422(client, path, body, nest, levels):
    r = client.post(path, headers=H, content=body % nest(levels))
    assert r.status_code == 422, (r.status_code, r.text[:200])
    assert "(nested too deep to repeat)" in [e.get("input") for e in r.json()["detail"]]


@pytest.mark.parametrize("nest", [_arrays, _objects])
def test_a_deep_scope_is_refused_and_not_stored(client, nest):
    body = '{"agent_id": "d", "scope": {"tools": ["*"], "x": %s}}'
    # The scope itself is the first level.
    assert client.post(SESSIONS, headers=H, content=body % nest(main.MAX_JSON_DEPTH - 1)).status_code == 200
    for levels in (main.MAX_JSON_DEPTH, 990, 5000):
        r = client.post(SESSIONS, headers=H, content=body % nest(levels))
        assert r.status_code == 422 and "nested" in r.json()["detail"][0]["msg"]
    with closing(db.connect()) as conn:
        assert conn.execute("SELECT count(*) FROM sessions").fetchone()[0] == 1
    assert client.get(SESSIONS, headers=H).status_code == 200


def test_an_ordinary_refused_input_is_still_repeated(client):
    r = client.post(SESSIONS, headers=H, content='{"agent_id": [[1]]}')
    assert r.status_code == 422 and r.json()["detail"][0]["input"] == [[1]]


def test_a_deep_scope_stored_by_an_older_version_breaks_no_answer_that_shows_it(client):
    for name in ("old", "new"):
        assert client.post(SESSIONS, headers=H, content='{"agent_id": "%s", "scope": {"tools": ["*"]}}' % name).status_code == 200
    with db.transaction() as conn:
        conn.execute("UPDATE sessions SET scope_json = ? WHERE agent_id = 'old'", ('{"x": %s}' % _arrays(985),))
    r = client.get(SESSIONS, headers=H)
    assert r.status_code == 200, r.text[:200]
    scopes = {s["agent_id"]: s["scope"] for s in r.json()["sessions"]}
    assert scopes == {"old": "(nested too deep to show)", "new": {"tools": ["*"]}}
    board = client.get("/api/security/dashboard", headers=H)
    assert board.status_code == 200, board.text[:200]
    assert {s["agent_id"]: s["scope"] for s in board.json()["sessions_sample"]} == scopes
    old = next(s["session_id"] for s in r.json()["sessions"] if s["agent_id"] == "old")
    r = client.post(f"{SESSIONS}/{old}/rotate", headers=H)
    assert r.status_code == 200 and r.json()["token"] and r.json()["scope"] == "(nested too deep to show)"


def test_a_body_the_parser_refuses_is_a_400(client):
    assert client.post(SESSIONS, headers=H, content='{"scope": %s}' % _arrays(100_000)).status_code == 400
