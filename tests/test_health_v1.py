"""health/v1 conformance (bulletproof-marketplace contracts/health-v1.md).

The contract's conformance list: the shape; 503 only when a required check is down; every
optional dependency `off` when unconfigured and `degraded` (never `down`) when it fails; no
URL or secret in any `detail`; public, uncached, the same answer for every caller. The
health path still opens no database (E-4; test_audit_forwarder.py checks that).
"""
from __future__ import annotations

import re

import pytest
from fastapi.testclient import TestClient

from app import __version__, audit_forwarder
from app import main
from app.config import Config

SEMVER = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
SNAKE = re.compile(r"^[a-z][a-z0-9_]*$")
# A detail carries counts, versions and error class names only.
LEAKS = re.compile(r"://|(?:^|\s)/[A-Za-z]|\\|@|token|secret|password|EXAMPLE-", re.I)


def assert_health_v1(body: dict, code: int, name: str) -> None:
    assert body["contract"] == "health/v1"
    assert body["name"] == name
    assert SEMVER.match(body["version"]), body["version"]
    assert body["status"] in ("ok", "degraded", "down")
    assert isinstance(body["checks"], list) and body["checks"]
    seen = set()
    for c in body["checks"]:
        assert set(c) == {"name", "status", "detail"}, c
        assert SNAKE.match(c["name"]) and c["name"] not in seen, c
        seen.add(c["name"])
        assert c["status"] in ("ok", "degraded", "down", "off"), c
        assert isinstance(c["detail"], str) and c["detail"] and not LEAKS.search(c["detail"]), c
    ranks = {"ok": 0, "degraded": 1, "down": 2}
    worst = max((ranks[c["status"]] for c in body["checks"] if c["status"] != "off"), default=0)
    assert ranks[body["status"]] == worst
    assert code == (503 if body["status"] == "down" else 200)



def get():
    r = TestClient(main.app).get("/health")
    return r, r.json()


def by_name(body):
    return {c["name"]: c for c in body["checks"]}


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.setitem(main._STORE_ERROR, "error", None)
    monkeypatch.setattr(Config, "AUDIT_INGEST_URL", "")
    for k, v in {"last_success_at": None, "last_error": None, "last_error_at": None,
                 "pending_last_batch": 0}.items():
        monkeypatch.setitem(audit_forwarder.STATUS, k, v)


def test_installed_alone_is_ok(monkeypatch):
    monkeypatch.setattr(main, "SECURITY_ADMIN_TOKEN", "")
    r, body = get()
    assert_health_v1(body, r.status_code, "runtime-security")
    assert body["status"] == "ok" and body["version"] == __version__
    checks = by_name(body)
    assert checks["store"]["status"] == "ok"
    assert checks["api_token"]["status"] == "off"
    assert checks["audit_forwarder"]["status"] == "off"
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["content-type"].startswith("application/json")


def test_token_configured(monkeypatch):
    monkeypatch.setattr(main, "SECURITY_ADMIN_TOKEN", "EXAMPLE-admin-token")
    r, body = get()
    assert_health_v1(body, r.status_code, "runtime-security")
    assert by_name(body)["api_token"] == {"name": "api_token", "status": "ok", "detail": "configured"}


def _forwarding_on(monkeypatch):
    monkeypatch.setattr(Config, "AUDIT_INGEST_URL", "http://receiver.invalid/ingest")
    monkeypatch.setattr(Config, "AUDIT_INGEST_HMAC_SECRET", "EXAMPLE-secret")


def test_forwarder_failure_is_degraded_never_down(monkeypatch):
    _forwarding_on(monkeypatch)
    monkeypatch.setitem(audit_forwarder.STATUS, "last_error", "ConnectError: http://receiver.invalid")
    monkeypatch.setitem(audit_forwarder.STATUS, "last_error_at", "2026-12-14T10:00:00+00:00")
    monkeypatch.setitem(audit_forwarder.STATUS, "pending_last_batch", 3)
    r, body = get()
    assert_health_v1(body, r.status_code, "runtime-security")
    assert r.status_code == 200 and body["status"] == "degraded"
    assert by_name(body)["audit_forwarder"]["detail"] == "last forward failed; 3 pending"


def test_forwarder_recovered_is_ok(monkeypatch):
    _forwarding_on(monkeypatch)
    monkeypatch.setitem(audit_forwarder.STATUS, "last_error", "ConnectError")
    monkeypatch.setitem(audit_forwarder.STATUS, "last_error_at", "2026-12-14T10:00:00+00:00")
    monkeypatch.setitem(audit_forwarder.STATUS, "last_success_at", "2026-12-14T10:05:00+00:00")
    r, body = get()
    assert by_name(body)["audit_forwarder"]["status"] == "ok" and body["status"] == "ok"


def test_forwarder_configured_before_first_batch_is_ok(monkeypatch):
    _forwarding_on(monkeypatch)
    _, body = get()
    assert by_name(body)["audit_forwarder"] == {"name": "audit_forwarder", "status": "ok",
                                                "detail": "no forward yet"}


def test_store_error_is_down_and_503(monkeypatch):
    monkeypatch.setitem(main._STORE_ERROR, "error", "OperationalError")
    r, body = get()
    assert_health_v1(body, r.status_code, "runtime-security")
    assert r.status_code == 503 and by_name(body)["store"]["detail"] == "OperationalError"


def test_public_and_the_same_for_every_caller(monkeypatch):
    monkeypatch.setattr(main, "SECURITY_ADMIN_TOKEN", "EXAMPLE-admin-token")
    c = TestClient(main.app)
    a = c.get("/health")
    b = c.get("/health", headers={"Authorization": "Bearer EXAMPLE-admin-token"})
    assert a.status_code == b.status_code == 200 and a.json() == b.json()


def test_older_fields_are_kept():
    _, body = get()
    assert body["service"] == "runtime-security"
    assert {"components", "autonomy", "audit_forwarder"} <= set(body)


def test_conformance_helper_rejects_a_leaky_detail():
    body = {"contract": "health/v1", "name": "runtime-security", "version": "1.0.0", "status": "ok",
            "checks": [{"name": "store", "status": "ok", "detail": "token=abc"}]}
    with pytest.raises(AssertionError):
        assert_health_v1(body, 200, "runtime-security")
