"""Control-API authentication: every non-public route is refused without the admin
token, refused with a wrong one, refused for everyone when the token is unset
(fail closed), and served when the right token is presented.

The route list is taken from the app itself, so a newly added route is covered
automatically; ``test_every_route_group_is_enumerated`` fails if a route group
disappears from the enumeration. That includes FastAPI's own documentation routes
(``/openapi.json``, ``/docs``, ``/docs/oauth2-redirect``, ``/redoc``): the OpenAPI
schema maps the whole control API, so they need the token like everything else.

WebSocket tests run the handshake in a worker thread with a hard timeout
(``WS_TIMEOUT_SEC``), so a regression in the socket's auth check fails the test
instead of hanging the suite.
"""

from __future__ import annotations

import re
import secrets
import threading
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.routing import Route
from starlette.websockets import WebSocketDisconnect

from app import main
from app.config import Config

# Generated per run: no credential literal lives in the repository.
ADMIN = secrets.token_urlsafe(24)
PUBLIC = {"/health", "/healthz", "/readyz", "/metrics"}
_PARAM = re.compile(r"\{[^}]+\}")
WS_PATH = "/api/security/ws"
WS_TIMEOUT_SEC = 3.0

# FastAPI's built-in documentation routes, as configured on this app (None = disabled).
DOCS_ROUTES = [
    p
    for p in (
        main.app.openapi_url,
        main.app.docs_url,
        main.app.swagger_ui_oauth2_redirect_url,
        main.app.redoc_url,
    )
    if p
]

# One representative GET per route group that needs only local SQLite.
AUTHED_GETS = [
    "/",
    "/api/security/sessions",
    "/api/security/behavioral/baselines",
    "/api/security/quarantine",
    "/api/security/scores/agent-1",
    "/api/security/threats",
    "/api/security/guardian/actions",
    "/api/security/forensic/session/s-1",
    "/api/security/forensic/agent/agent-1",
    "/api/security/compliance/reports",
    "/api/security/dashboard",
]


def _protected_routes() -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for route in main.app.routes:
        # Route covers APIRoute and the framework's docs/openapi routes; Mount
        # (/static) and WebSocketRoute are handled separately.
        if not isinstance(route, Route) or route.path in PUBLIC:
            continue
        path = _PARAM.sub("x", route.path)
        for method in sorted(route.methods - {"HEAD", "OPTIONS"}):
            out.append((method, path))
    return out


def _group(path: str) -> str:
    parts = path.strip("/").split("/")
    return "/" if parts == [""] else "/".join(parts[:3])


@pytest.fixture
def admin(monkeypatch):
    monkeypatch.setattr(main, "SECURITY_ADMIN_TOKEN", ADMIN)
    return ADMIN


@pytest.fixture
def client():
    with TestClient(main.app) as c:
        yield c


def test_every_route_group_is_enumerated():
    groups = {_group(p) for _, p in _protected_routes()}
    expected = {
        "/",
        "api/security/sessions",
        "api/security/scope",
        "api/security/behavioral",
        "api/security/memory",
        "api/security/quarantine",
        "api/security/coordination",
        "api/security/scores",
        "api/security/threats",
        "api/security/guardian",
        "api/security/forensic",
        "api/security/compliance",
        "api/security/dashboard",
    }
    assert expected <= groups, f"missing route groups: {sorted(expected - groups)}"


def test_framework_docs_routes_are_enumerated():
    # The app keeps FastAPI's defaults; if one is disabled it simply drops out of DOCS_ROUTES.
    assert DOCS_ROUTES == ["/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"]
    enumerated = {p for _, p in _protected_routes()}
    assert set(DOCS_ROUTES) <= enumerated, f"docs routes not enumerated: {set(DOCS_ROUTES) - enumerated}"


@pytest.mark.parametrize("path", DOCS_ROUTES)
def test_framework_docs_routes_require_token(path, admin, client, monkeypatch):
    assert client.get(path).status_code == 401
    wrong = {"Authorization": f"Bearer {secrets.token_urlsafe(24)}"}
    assert client.get(path, headers=wrong).status_code == 401
    ok = client.get(path, headers={"X-Security-Token": admin})
    assert ok.status_code == 200, f"GET {path} with token -> {ok.status_code}"
    monkeypatch.setattr(main, "SECURITY_ADMIN_TOKEN", "")
    assert client.get(path, headers={"X-Security-Token": admin}).status_code == 503


def test_unauthenticated_request_to_every_route_is_refused(admin, client):
    routes = _protected_routes()
    assert len(routes) >= 20
    for method, path in routes:
        resp = client.request(method, path)
        assert resp.status_code == 401, f"{method} {path} -> {resp.status_code}"


def test_wrong_token_is_refused_on_every_route(admin, client):
    wrong = secrets.token_urlsafe(24)
    for method, path in _protected_routes():
        for headers in (
            {"Authorization": f"Bearer {wrong}"},
            {"X-Security-Token": wrong},
            {"Authorization": admin},  # right value, missing "Bearer " scheme
        ):
            resp = client.request(method, path, headers=headers)
            assert resp.status_code == 401, f"{method} {path} {list(headers)} -> {resp.status_code}"


def test_unset_token_fails_closed_on_every_route(monkeypatch, client):
    monkeypatch.setattr(main, "SECURITY_ADMIN_TOKEN", "")
    for method, path in _protected_routes():
        resp = client.request(method, path, headers={"Authorization": "Bearer "})
        assert resp.status_code == 503, f"{method} {path} -> {resp.status_code}"


def test_health_is_public(admin, client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


@pytest.mark.parametrize("path", AUTHED_GETS)
@pytest.mark.parametrize("scheme", ["bearer", "header"])
def test_authenticated_request_to_each_group_succeeds(path, scheme, admin, client):
    headers = (
        {"Authorization": f"Bearer {admin}"} if scheme == "bearer" else {"X-Security-Token": admin}
    )
    resp = client.get(path, headers=headers)
    assert resp.status_code == 200, f"GET {path} -> {resp.status_code}: {resp.text[:200]}"


def test_authenticated_session_provisioning_succeeds(admin, client, monkeypatch):
    monkeypatch.setattr(Config, "JWT_SECRET", secrets.token_hex(32))
    headers = {"Authorization": f"Bearer {admin}"}
    resp = client.post("/api/security/sessions", json={"agent_id": "agent-1"}, headers=headers)
    assert resp.status_code == 200, resp.text
    session_id = resp.json()["session_id"]
    listed = client.get("/api/security/sessions", headers=headers).json()["sessions"]
    assert session_id in {s["session_id"] for s in listed}
    # The same call without the token must not mint a session.
    assert client.post("/api/security/sessions", json={"agent_id": "agent-2"}).status_code == 401


def _ws_attempt(**kwargs) -> tuple[str, object]:
    """Open the dashboard socket; return ("accepted", subprotocol) or ("closed", code).

    The handshake runs in a daemon thread on its own TestClient portal. If it neither
    completes nor closes within WS_TIMEOUT_SEC the test fails (a stuck handshake can
    only hang that thread, never the suite).
    """
    outcome: dict[str, object] = {}

    def run() -> None:
        try:
            with TestClient(main.app).websocket_connect(WS_PATH, **kwargs) as ws:
                outcome["result"] = ("accepted", ws.accepted_subprotocol)
        except WebSocketDisconnect as exc:
            outcome["result"] = ("closed", exc.code)
        except BaseException as exc:  # noqa: BLE001 - re-raised in the test thread
            outcome["error"] = exc

    worker = threading.Thread(target=run, name="ws-auth-test", daemon=True)
    worker.start()
    worker.join(WS_TIMEOUT_SEC)
    if worker.is_alive():
        pytest.fail(f"WebSocket handshake neither completed nor closed within {WS_TIMEOUT_SEC}s")
    if "error" in outcome:
        raise outcome["error"]  # type: ignore[misc]
    return outcome["result"]  # type: ignore[return-value]


def test_websocket_requires_token(admin):
    assert _ws_attempt() == ("closed", 1008)


@pytest.mark.parametrize(
    "form", ["x-security-token", "bearer", "bearer-scheme-missing", "subprotocol", "query"]
)
def test_websocket_refuses_wrong_token(form, admin):
    wrong = secrets.token_urlsafe(24)
    kwargs = {
        "x-security-token": {"headers": {"X-Security-Token": wrong}},
        "bearer": {"headers": {"Authorization": f"Bearer {wrong}"}},
        "bearer-scheme-missing": {"headers": {"Authorization": admin}},
        "subprotocol": {"subprotocols": ["bearer", wrong]},
        "query": {"params": {"token": wrong}},
    }[form]
    assert _ws_attempt(**kwargs) == ("closed", 1008)


def test_websocket_query_token_is_not_accepted(admin):
    # Query strings end up in access logs, so ?token= is refused even when correct.
    assert _ws_attempt(params={"token": admin}) == ("closed", 1008)


def test_websocket_subprotocol_token_is_accepted_and_echoed(admin):
    # Browsers: new WebSocket(url, ["bearer", token]); the server must select "bearer".
    assert _ws_attempt(subprotocols=["bearer", admin]) == ("accepted", "bearer")


def test_dashboard_socket_url_carries_no_token():
    template = (Path(main.TEMPLATES_DIR) / "dashboard.html").read_text(encoding="utf-8")
    assert "/api/security/ws" in template
    assert "token=" not in template.lower()


@pytest.mark.parametrize("presented", ["none", "some-token"])
def test_websocket_fails_closed_when_server_token_unset(presented, monkeypatch):
    monkeypatch.setattr(main, "SECURITY_ADMIN_TOKEN", "")
    kwargs = {} if presented == "none" else {"headers": {"X-Security-Token": secrets.token_urlsafe(24)}}
    assert _ws_attempt(**kwargs) == ("closed", 1011)


@pytest.mark.parametrize("form", ["x-security-token", "bearer"])
def test_websocket_accepts_valid_token(form, admin):
    if form == "x-security-token":
        headers = {"X-Security-Token": admin}
    else:
        headers = {"Authorization": f"Bearer {admin}"}
    assert _ws_attempt(headers=headers)[0] == "accepted"
