"""Shared fixtures for the runtime-security test suite.

Every test runs against throwaway SQLite files under ``tmp_path`` and, by default,
an ingest URL that points at a closed loopback port with no secret, so no test can
ever reach a real receiver.

``ingest_server`` is a stdlib stub of the host audit-ingest receiver that enforces
the E-2 contract (architecture-spec §3 E-2, §4): key-id header, 10-digit timestamp
within ±300 s, ``sha256=<hex>`` HMAC over ``ts + "." + raw_body``, and per-event
results with ``inserted`` / ``duplicate`` / ``rejected`` statuses.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import socket
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from app import audit, audit_forwarder, db
from app.config import Config

TEST_SECRET = "obs-test-vector-secret"
TEST_KEY_ID = "runtime-security"
INGEST_PATH = "/v1/audit/events"
_TS_RE = re.compile(r"^\d{10}$")


def _reject_constant(name: str) -> Any:
    raise ValueError(f"non-finite constant {name}")


def _closed_port() -> int:
    """Return a loopback port with nothing listening on it."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _reset_status() -> None:
    audit_forwarder.STATUS.clear()
    audit_forwarder.STATUS.update(
        {
            "enabled": bool(Config.AUDIT_INGEST_HMAC_SECRET),
            "pending_last_batch": 0,
            "last_success_at": None,
            "last_error": None,
            "last_error_at": None,
        }
    )


@pytest.fixture(autouse=True)
def rs_env(tmp_path, monkeypatch):
    monkeypatch.setattr(Config, "SQLITE_PATH", tmp_path / "runtime_security.sqlite")
    monkeypatch.setattr(Config, "AUDIT_DB_PATH", tmp_path / "security" / "audit_bus.sqlite")
    monkeypatch.setattr(Config, "AUDIT_INGEST_HMAC_SECRET", "")
    monkeypatch.setattr(Config, "AUDIT_INGEST_KEY_ID", TEST_KEY_ID)
    monkeypatch.setattr(
        Config, "AUDIT_INGEST_URL", f"http://127.0.0.1:{_closed_port()}{INGEST_PATH}"
    )
    monkeypatch.setattr(Config, "AUDIT_FORWARD_TIMEOUT_SEC", 3.0)
    monkeypatch.setattr(audit, "_MIRROR_PASS", {"below": audit._TOP})
    db.init()
    _reset_status()
    yield tmp_path
    _reset_status()


@dataclass
class StubReceiver:
    """Configurable E-2 receiver. Mutate the attributes from a test to steer it."""

    secret: str = TEST_SECRET
    key_id: str = TEST_KEY_ID
    status: int = 200
    retry_after: str | None = None
    error: str = "stub error"
    delay_sec: float = 0.0
    # event_id -> (status, reason) overriding the default per-event result
    overrides: dict[str, tuple[str, str | None]] = field(default_factory=dict)
    requests: list[dict[str, Any]] = field(default_factory=list)
    inflight: int = 0
    seen_ids: set[str] = field(default_factory=set)
    # A body carrying any of these event_ids draws 400 invalid json (a poison event).
    poison_ids: set[str] = field(default_factory=set)
    url: str = ""
    lock: threading.Lock = field(default_factory=threading.Lock)

    def authenticate(self, headers: dict[str, str], body: bytes) -> bool:
        if headers.get("X-Audit-Key-Id") != self.key_id:
            return False
        ts = headers.get("X-Audit-Timestamp", "")
        if not _TS_RE.match(ts) or abs(time.time() - int(ts)) > 300:
            return False
        sig = headers.get("X-Audit-Signature", "")
        sig = sig.removeprefix("sha256=")
        expected = hmac.new(
            self.secret.encode("utf-8"), ts.encode("ascii") + b"." + body, hashlib.sha256
        ).hexdigest()
        try:
            return hmac.compare_digest(sig.encode("ascii"), expected.encode("ascii"))
        except UnicodeEncodeError:
            return False

    def respond(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        results: list[dict[str, Any]] = []
        counts = {"inserted": 0, "duplicate": 0, "rejected": 0}
        with self.lock:
            for i, ev in enumerate(events):
                eid = ev.get("event_id")
                if eid in self.overrides:
                    st, reason = self.overrides[eid]
                elif eid in self.seen_ids:
                    st, reason = "duplicate", None
                else:
                    st, reason = "inserted", None
                if st in ("inserted", "duplicate"):
                    self.seen_ids.add(eid)
                item: dict[str, Any] = {"index": i, "event_id": eid, "status": st}
                if reason is not None:
                    item["reason"] = reason
                results.append(item)
                counts[st] += 1
        return {
            "accepted": len(events),
            "inserted": counts["inserted"],
            "duplicates": counts["duplicate"],
            "rejected": counts["rejected"],
            "results": results,
        }


def _make_handler(stub: StubReceiver):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:  # keep test output clean
            pass

        def _send(self, code: int, payload: dict[str, Any], extra: dict[str, str] | None = None) -> None:
            body = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:  # noqa: N802
            with stub.lock:
                stub.inflight += 1
            try:
                self._handle_post()
            finally:
                with stub.lock:
                    stub.inflight -= 1

        def _handle_post(self) -> None:
            if self.path != INGEST_PATH:
                self._send(404, {"error": "not found"})
                return
            length = self.headers.get("Content-Length")
            if length is None:
                self._send(411, {"error": "length required"})
                return
            if not re.match(r"^\d{1,7}$", length):
                self._send(400, {"error": "bad content-length"})
                return
            body = self.rfile.read(int(length))
            headers = {k: v for k, v in self.headers.items()}
            stub.requests.append({"headers": headers, "body": body})
            if stub.delay_sec:
                time.sleep(stub.delay_sec)
            if not stub.authenticate(headers, body):
                self._send(401, {"error": "unauthorized"})
                return
            if stub.status != 200:
                extra = {"Retry-After": stub.retry_after} if stub.retry_after is not None else None
                self._send(stub.status, {"error": stub.error}, extra)
                return
            try:
                # Like the real receiver: NaN / Infinity / -Infinity are invalid JSON.
                parsed = json.loads(body, parse_constant=_reject_constant)
            except ValueError:
                self._send(400, {"error": "invalid json"})
                return
            events = parsed.get("events") if isinstance(parsed, dict) else None
            if not isinstance(events, list) or not 1 <= len(events) <= 200:
                self._send(422, {"error": "events must be a list of 1..200"})
                return
            if any(isinstance(ev, dict) and ev.get("event_id") in stub.poison_ids for ev in events):
                self._send(400, {"error": "invalid json"})
                return
            self._send(200, stub.respond(events))

    return Handler


@pytest.fixture
def ingest_server(monkeypatch):
    stub = StubReceiver()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(stub))
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    stub.url = f"http://127.0.0.1:{server.server_address[1]}{INGEST_PATH}"
    monkeypatch.setattr(Config, "AUDIT_INGEST_URL", stub.url)
    monkeypatch.setattr(Config, "AUDIT_INGEST_HMAC_SECRET", TEST_SECRET)
    try:
        yield stub
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
