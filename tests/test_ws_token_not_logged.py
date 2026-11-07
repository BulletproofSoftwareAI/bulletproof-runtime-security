"""The admin token never appears in uvicorn's logs.

A real uvicorn server runs in a thread on a free loopback port with uvicorn's own
logging configuration (applied after ``app.main`` is imported, as in production).
A handler on ``uvicorn.error`` (WebSocket handshakes) and ``uvicorn.access`` (HTTP)
captures every record after the logger filters ran, i.e. exactly what uvicorn's
own handlers would print.

Each test checks a positive control (the request's log line was captured) before
asserting the token value is absent.
"""

from __future__ import annotations

import logging
import secrets
import socket
import threading
import time

import httpx
import pytest
import uvicorn
from websockets.exceptions import InvalidStatus
from websockets.sync.client import connect

from app import main

WS_PATH = "/api/security/ws"
TIMEOUT_SEC = 5.0


class _Capture(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(record.getMessage())


@pytest.fixture
def live(monkeypatch):
    token = secrets.token_urlsafe(24)
    monkeypatch.setattr(main, "SECURITY_ADMIN_TOKEN", token)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    # Config() runs uvicorn's dictConfig now, after app.main was imported: the same
    # order as `uvicorn app.main:app`. Handlers are attached after it, because
    # dictConfig replaces the handlers on uvicorn's loggers.
    server = uvicorn.Server(uvicorn.Config(main.app, log_level="info", access_log=True))
    capture = _Capture()
    loggers = [logging.getLogger(name) for name in ("uvicorn.error", "uvicorn.access")]
    for logger in loggers:
        logger.addHandler(capture)
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    deadline = time.monotonic() + 15
    while not server.started:
        if time.monotonic() > deadline or not thread.is_alive():
            pytest.fail("uvicorn did not start")
        time.sleep(0.05)
    try:
        yield f"127.0.0.1:{port}", token, capture
    finally:
        server.should_exit = True
        thread.join(10)
        for logger in loggers:
            logger.removeHandler(capture)
        sock.close()


def _wait_for(capture: _Capture, needle: str) -> list[str]:
    deadline = time.monotonic() + TIMEOUT_SEC
    while time.monotonic() < deadline:
        hits = [line for line in capture.lines if needle in line]
        if hits:
            return hits
        time.sleep(0.05)
    pytest.fail(f"no log line containing {needle!r}; captured: {capture.lines}")


def test_ws_query_token_is_refused_and_redacted_in_log(live):
    host, token, capture = live
    with pytest.raises(InvalidStatus):
        with connect(f"ws://{host}{WS_PATH}?token={token}", open_timeout=TIMEOUT_SEC):
            pass
    hits = _wait_for(capture, WS_PATH)
    assert any("token=[REDACTED]" in line for line in hits), hits
    assert not any(token in line for line in capture.lines)


def test_ws_header_token_connect_is_logged_without_token(live):
    host, token, capture = live
    with connect(
        f"ws://{host}{WS_PATH}",
        additional_headers={"X-Security-Token": token},
        open_timeout=TIMEOUT_SEC,
        close_timeout=TIMEOUT_SEC,
    ):
        pass
    hits = _wait_for(capture, "[accepted]")
    assert any(WS_PATH in line for line in hits), hits
    assert not any(token in line for line in capture.lines)


def test_ws_subprotocol_token_connect_is_logged_without_token(live):
    host, token, capture = live
    with connect(
        f"ws://{host}{WS_PATH}",
        subprotocols=["bearer", token],
        open_timeout=TIMEOUT_SEC,
        close_timeout=TIMEOUT_SEC,
    ) as ws:
        assert ws.subprotocol == "bearer"
    _wait_for(capture, "[accepted]")
    assert not any(token in line for line in capture.lines)


def test_http_query_token_is_redacted_in_access_log(live):
    host, token, capture = live
    resp = httpx.get(f"http://{host}/api/security/sessions?token={token}&limit=5", timeout=TIMEOUT_SEC)
    assert resp.status_code == 401
    hits = _wait_for(capture, "/api/security/sessions")
    assert any("token=[REDACTED]&limit=5" in line for line in hits), hits
    assert not any(token in line for line in capture.lines)
