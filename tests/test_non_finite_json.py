"""2.0.6: a non-finite JSON number is a 422 on every route, never a 500; booleans are not integers.

1. Python's JSON parser accepts ``NaN``, ``Infinity`` and ``-Infinity``, and reads
   ``1e400`` as infinity. Sent for an integer body field (``bytes_out``,
   ``window_size``, ``ttl_hours``) or a text field, pydantic refuses it, and
   FastAPI's default 422 handler echoes the input back. ``JSONResponse`` cannot
   render a non-finite float, so the answer was HTTP 500. The service now
   renders validation errors itself, with each non-finite input written as text.
2. JSON ``true`` / ``false`` for ``bytes_out`` was coerced to 1 / 0 and stored
   as a byte count; ``window_size: true`` became a window of 1 and
   ``ttl_hours: true`` a TTL of one hour. The integer body fields refuse booleans.
"""

from __future__ import annotations

import json
import secrets
from contextlib import closing

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from app import db, main

ADMIN = secrets.token_urlsafe(24)
H = {"X-Security-Token": ADMIN, "Content-Type": "application/json"}
NON_FINITE = ["NaN", "Infinity", "-Infinity", "1e400", "-1e400"]


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(main, "SECURITY_ADMIN_TOKEN", ADMIN)
    with TestClient(main.app, raise_server_exceptions=False) as c:
        yield c


def _count(table: str) -> int:
    with closing(db.connect()) as conn:
        return conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0]


INT_FIELDS = {
    "bytes_out": (
        "/api/security/behavioral/outbound",
        '{"session_id": "s", "agent_id": "nf", "bytes_out": %s, "destination_host": "h.example"}',
        "outbound_observations",
    ),
    "window_size": (
        "/api/security/coordination/tue",
        '{"agent_id": "nf", "score": 0.5, "window_size": %s}',
        "coordination_scores",
    ),
    "ttl_hours": (
        "/api/security/sessions",
        '{"agent_id": "nf", "ttl_hours": %s}',
        "sessions",
    ),
}


def _assert_strict_json_422(resp, field: str) -> None:
    assert resp.status_code == 422, (resp.status_code, resp.text[:300])
    # Strict JSON: no NaN / Infinity token in the body a client must parse.
    detail = json.loads(resp.text, parse_constant=lambda c: pytest.fail(f"non-JSON constant {c}"))[
        "detail"
    ]
    assert any(field in [str(p) for p in err["loc"]] for err in detail), detail


@pytest.mark.parametrize("field", list(INT_FIELDS))
@pytest.mark.parametrize("value", NON_FINITE)
def test_non_finite_integer_field_is_422_and_not_stored(client, field, value):
    path, template, table = INT_FIELDS[field]
    before = _count(table)
    resp = client.post(path, content=template % value, headers=H)
    _assert_strict_json_422(resp, field)
    assert _count(table) == before


@pytest.mark.parametrize("field", list(INT_FIELDS))
@pytest.mark.parametrize("value", ["true", "false"])
def test_boolean_integer_field_is_422_and_not_stored(client, field, value):
    path, template, table = INT_FIELDS[field]
    before = _count(table)
    resp = client.post(path, content=template % value, headers=H)
    _assert_strict_json_422(resp, field)
    assert _count(table) == before


@pytest.mark.parametrize("value", ["1", "1000000000000000"])
def test_integer_bytes_out_still_accepted(client, value):
    path, template, _ = INT_FIELDS["bytes_out"]
    resp = client.post(path, content=template % value, headers=H)
    assert resp.status_code == 200, resp.text[:200]
    assert resp.json()["bytes_out"] == int(value)


def test_validation_error_input_is_rendered_as_text(client):
    path, template, _ = INT_FIELDS["bytes_out"]
    resp = client.post(path, content=template % "-Infinity", headers=H)
    err = next(e for e in resp.json()["detail"] if e["loc"][-1] == "bytes_out")
    assert err["input"] == "-inf", err


def _body_routes():
    for route in main.app.routes:
        if isinstance(route, APIRoute) and route.body_field is not None:
            yield route


@pytest.mark.parametrize("value", NON_FINITE)
def test_every_body_route_every_field_non_finite_never_500(client, value):
    """Every field of every request model set to a non-finite number, one at a time."""
    routes = list(_body_routes())
    assert len(routes) >= 10, [r.path for r in routes]
    for route in routes:
        model = route.body_field.field_info.annotation
        path = route.path.replace("{session_id}", "nf-s").replace("{write_id}", "nf-w")
        for name in model.model_fields:
            body = '{"%s": %s}' % (name, value)
            resp = client.request(next(iter(route.methods)), path, content=body, headers=H)
            assert resp.status_code != 500, (path, name, value, resp.text[:200])
            json.loads(resp.text, parse_constant=lambda c: pytest.fail(f"{path} {name}: {c}"))
