"""A token header with non-ASCII characters is refused cleanly.

``hmac.compare_digest`` raises ``TypeError`` when given a ``str`` with non-ASCII
characters, so comparing the presented token as ``str`` turned a header such as
``X-Security-Token: café`` into an HTTP 500 and an "Exception in ASGI application"
traceback in the server log. The token is now compared as bytes: the request gets
401 (WebSocket: close 1008) and nothing is logged as an error.

The HTTP and WebSocket cases go through ``TestClient``, which re-raises server
exceptions, so a regression fails here. ``test_live_server_logs_no_traceback`` runs a
real uvicorn and checks its log for the traceback itself.
"""

from __future__ import annotations

import http.client
import logging
import secrets
import socket
import threading
import time

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app import main

WS_PATH = "/api/security/ws"
PROTECTED = "/api/security/sessions"
TIMEOUT_SEC = 5.0

# Header values as raw bytes, the way they arrive on the wire. Latin-1 "café", UTF-8
# "café", and a value that is not valid UTF-8 at all.
NON_ASCII_VALUES = {
    "latin-1": "caf\xe9".encode("latin-1"),
    "utf-8": "caf\xe9".encode("utf-8"),
    "invalid-utf-8": b"\xff\xfe\xfa-token",
}


@pytest.fixture
def admin(monkeypatch):
    token = secrets.token_urlsafe(24)
    monkeypatch.setattr(main, "SECURITY_ADMIN_TOKEN", token)
    return token


def test_token_check_returns_false_for_non_ascii(admin):
    assert main._admin_token_ok("caf\xe9") is False
    assert main._admin_token_ok("\udcff") is False  # lone surrogate
    assert main._admin_token_ok(admin + "\xe9") is False
    assert main._admin_token_ok(admin) is True
    assert main._admin_token_ok("") is False


@pytest.mark.parametrize("encoding", sorted(NON_ASCII_VALUES))
@pytest.mark.parametrize("header", ["x-security-token", "authorization"])
def test_http_non_ascii_token_is_401(header, encoding, admin):
    raw = NON_ASCII_VALUES[encoding]
    value = b"Bearer " + raw if header == "authorization" else raw
    # TestClient re-raises any server-side exception, so a TypeError fails the test.
    with TestClient(main.app) as client:
        res = client.get(PROTECTED, headers={header: value})
    assert res.status_code == 401
    assert res.json() == {"detail": "Unauthorized"}


@pytest.mark.parametrize("encoding", sorted(NON_ASCII_VALUES))
def test_websocket_non_ascii_token_is_refused(encoding, admin):
    outcome: dict[str, object] = {}

    def run() -> None:
        try:
            with TestClient(main.app).websocket_connect(
                WS_PATH, headers={"x-security-token": NON_ASCII_VALUES[encoding]}
            ):
                outcome["result"] = "accepted"
        except WebSocketDisconnect as exc:
            outcome["result"] = ("closed", exc.code)
        except BaseException as exc:  # noqa: BLE001 - re-raised in the test thread
            outcome["error"] = exc

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(TIMEOUT_SEC)
    assert not worker.is_alive(), "WebSocket handshake hung"
    if "error" in outcome:
        raise outcome["error"]  # type: ignore[misc]
    assert outcome["result"] == ("closed", 1008)


class _Capture(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


def test_live_server_logs_no_traceback(admin):
    import uvicorn

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(main.app, log_level="info", access_log=True))
    capture = _Capture()
    loggers = [logging.getLogger(n) for n in ("uvicorn.error", "uvicorn.access", "uvicorn")]
    for logger in loggers:
        logger.addHandler(capture)
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 15
        while not server.started:
            if time.monotonic() > deadline or not thread.is_alive():
                pytest.fail("uvicorn did not start")
            time.sleep(0.05)

        statuses = []
        for raw in NON_ASCII_VALUES.values():
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=TIMEOUT_SEC)
            conn.putrequest("GET", PROTECTED)
            conn.putheader("X-Security-Token", raw)
            conn.endheaders()
            statuses.append(conn.getresponse().status)
            conn.close()
        assert statuses == [401] * len(NON_ASCII_VALUES)

        # Positive control: the requests themselves were logged.
        deadline = time.monotonic() + TIMEOUT_SEC
        while time.monotonic() < deadline:
            if sum(PROTECTED in r.getMessage() for r in capture.records) >= len(NON_ASCII_VALUES):
                break
            time.sleep(0.05)
        logged = [r.getMessage() for r in capture.records]
        assert sum(PROTECTED in m for m in logged) >= len(NON_ASCII_VALUES), logged

        errors = [r for r in capture.records if r.exc_info or r.levelno >= logging.ERROR]
        assert errors == [], [r.getMessage() for r in errors]
        assert not any("Exception in ASGI application" in m or "Traceback" in m for m in logged)
    finally:
        server.should_exit = True
        thread.join(10)
        for logger in loggers:
            logger.removeHandler(capture)
        sock.close()
