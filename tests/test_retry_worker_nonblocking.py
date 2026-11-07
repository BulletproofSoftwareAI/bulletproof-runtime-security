"""REQ-OBS-006, REQ-OBS-008: the audit retry worker never blocks the event loop.

NB-01 and NB-02 are the retry worker's acceptance cases; NB-03 runs the real forwarder
against a slow stub receiver.
"""

from __future__ import annotations

import threading
import time

from fastapi.testclient import TestClient

from app import audit, main
from app.audit_forwarder import ForwardResult
from app.config import Config


def _ok(attempted: int = 0) -> ForwardResult:
    return ForwardResult(attempted=attempted, delivered=attempted, rejected=0, failed=False, error=None)


def _fail(retry_after: float = 0.0) -> ForwardResult:
    return ForwardResult(attempted=1, delivered=0, rejected=0, failed=True, error="x", retry_after=retry_after)


def test_nb01_health_answers_while_retry_runs(monkeypatch):
    started = threading.Event()

    def slow_retry(*args, **kwargs):
        started.set()
        time.sleep(3)
        return _ok()

    monkeypatch.setattr(audit, "retry_undelivered", slow_retry)
    monkeypatch.setattr(Config, "AUDIT_FORWARD_INTERVAL_SEC", 0)
    with TestClient(main.app) as client:
        assert started.wait(5), "retry worker never started"
        t0 = time.monotonic()
        resp = client.get("/health")
        elapsed = time.monotonic() - t0
    print(f"NB-01 /health elapsed during 3 s retry: {elapsed:.4f}s")
    assert resp.status_code == 200
    assert elapsed < 0.5


def test_nb02_backoff_doubles_to_cap_and_resets(monkeypatch):
    monkeypatch.setattr(Config, "AUDIT_FORWARD_INTERVAL_SEC", 10)
    monkeypatch.setattr(Config, "AUDIT_FORWARD_BATCH", 100)
    seq = []
    delay = 10.0
    for _ in range(7):
        delay = main._next_delay(delay, _fail())
        seq.append(delay)
    assert seq == [20, 40, 80, 160, 300, 300, 300]
    assert main._next_delay(delay, _ok(3)) == 10
    assert main._next_delay(delay, _ok(0)) == 10
    assert main._next_delay(10, _ok(100)) == 1  # full batch → drain fast
    assert main._next_delay(10, _fail(retry_after=42)) == 42
    assert main._next_delay(1, _fail()) == 2
    assert main._next_delay(0, _fail()) >= 1  # never a hot loop


def test_nb03_health_answers_while_forwarder_waits_on_slow_failing_receiver(ingest_server, monkeypatch):
    """Real forwarder, real HTTP: a receiver that takes 2 s and then answers 503."""
    audit.emit("threat.injection.detected", severity="high", agent_id="a")
    ingest_server.delay_sec = 2.0
    ingest_server.status, ingest_server.retry_after, ingest_server.error = 503, "1", "busy"
    monkeypatch.setattr(Config, "AUDIT_FORWARD_INTERVAL_SEC", 0)
    with TestClient(main.app) as client:
        deadline = time.monotonic() + 5
        while ingest_server.inflight == 0 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert ingest_server.inflight > 0, "no forward request in flight"
        t0 = time.monotonic()
        resp = client.get("/health")
        elapsed = time.monotonic() - t0
        still_inflight = ingest_server.inflight
    print(f"NB-03 /health elapsed during slow failing receiver: {elapsed:.4f}s (inflight={still_inflight})")
    assert resp.status_code == 200
    assert elapsed < 0.5
    assert still_inflight > 0  # /health answered while the forward request was still open
    assert "audit_forwarder" in resp.json()
