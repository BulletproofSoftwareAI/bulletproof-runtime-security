"""Thresholds must be finite numbers: nan or inf would silently switch a control off.

Every detection compares a score against a threshold (``score < CSS_ISOLATION_THRESHOLD``,
``z > DATA_EXFIL_VOLUME_SIGMA``, ``z > zscore_threshold``). Any comparison with nan is
False, and nothing exceeds inf, so ``CSS_ISOLATION_THRESHOLD=nan`` or a per-class
``zscore_threshold`` of Infinity loaded and quietly disabled isolation and spike
detection. Python's ``float()`` accepts ``nan``, ``inf``, ``Infinity`` and overflows
``1e999`` to inf, and its JSON parser accepts ``NaN``; posting NaN to the threshold
endpoint also crashed with HTTP 500. Non-finite values are now refused: at import
(the service does not start) and at the endpoint (400, nothing stored).
"""

from __future__ import annotations

import math
import os
import re
import secrets
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import db, main
from app.components import behavioral_monitor

ROOT = Path(__file__).resolve().parent.parent
SUBPROCESS_TIMEOUT_SEC = 60
ADMIN = secrets.token_urlsafe(24)
H = {"X-Security-Token": ADMIN, "Content-Type": "application/json"}

FLOAT_SETTINGS = (
    "AUDIT_FORWARD_INTERVAL_SEC",
    "AUDIT_FORWARD_TIMEOUT_SEC",
    "DEFAULT_ANOMALY_ZSCORE",
    "MEMORY_ANOMALY_THRESHOLD_SIGMA",
    "CSS_ISOLATION_THRESHOLD",
    "CSS_REVIEW_THRESHOLD",
    "TUE_DEGRADED_THRESHOLD",
    "DATA_EXFIL_VOLUME_SIGMA",
    "TOOL_ABUSE_MIN_RATE",
)
NON_FINITE = ("nan", "NaN", "inf", "-inf", "Infinity", " nan ", "1e999")


def _load(name: str, value: str) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k not in FLOAT_SETTINGS}
    env[name] = value
    return subprocess.run(
        [sys.executable, "-c", f"from app.config import Config; print(Config.{name})"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=SUBPROCESS_TIMEOUT_SEC,
    )


@pytest.mark.parametrize("name", FLOAT_SETTINGS)
def test_nan_setting_refuses_to_start(name):
    proc = _load(name, "nan")
    assert proc.returncode != 0, f"{name}=nan loaded as {proc.stdout!r}"
    assert name in proc.stderr and "finite" in proc.stderr, proc.stderr[-400:]


@pytest.mark.parametrize("value", NON_FINITE)
def test_every_non_finite_spelling_refuses_to_start(value):
    proc = _load("CSS_ISOLATION_THRESHOLD", value)
    assert proc.returncode != 0, f"CSS_ISOLATION_THRESHOLD={value!r} loaded as {proc.stdout!r}"
    assert "CSS_ISOLATION_THRESHOLD" in proc.stderr


@pytest.mark.parametrize("value", ["0.2", "3", "-1.5"])
def test_finite_settings_still_load(value):
    proc = _load("CSS_ISOLATION_THRESHOLD", value)
    assert proc.returncode == 0, proc.stderr[-400:]
    assert float(proc.stdout) == float(value)


@pytest.mark.parametrize("value", ["0", "-0.0", "-1", "1e-999"])
def test_a_minimum_rate_of_zero_or_less_refuses_to_start(value):
    proc = _load("TOOL_ABUSE_MIN_RATE", value)
    assert proc.returncode != 0, f"TOOL_ABUSE_MIN_RATE={value!r} loaded as {proc.stdout!r}"
    assert "TOOL_ABUSE_MIN_RATE" in proc.stderr and "greater than 0" in proc.stderr


def test_a_positive_minimum_rate_loads():
    proc = _load("TOOL_ABUSE_MIN_RATE", "0.5")
    assert proc.returncode == 0 and float(proc.stdout) == 0.5, proc.stderr[-400:]


def test_no_float_setting_bypasses_the_check():
    """A new float setting must use the checked reader, not a bare float(os.environ...)."""
    source = (ROOT / "app" / "config.py").read_text(encoding="utf-8")
    assert not re.search(r"float\(\s*os\.environ", source)
    for name in FLOAT_SETTINGS:
        assert f'"{name}"' in source


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(main, "SECURITY_ADMIN_TOKEN", ADMIN)
    with TestClient(main.app, raise_server_exceptions=False) as c:
        yield c


def _stored(agent_class: str) -> list:
    with closing(db.connect()) as conn:
        return conn.execute(
            "SELECT zscore_threshold FROM threshold_config WHERE agent_class = ?", (agent_class,)
        ).fetchall()


@pytest.mark.parametrize("literal", ["NaN", "Infinity", "-Infinity", "1e999"])
def test_non_finite_threshold_is_400_and_not_stored(client, literal):
    body = '{"agent_class": "cls-nf", "metric": "tool_calls", "zscore_threshold": %s}' % literal
    resp = client.post("/api/security/behavioral/threshold", content=body, headers=H)
    assert resp.status_code == 400, (literal, resp.status_code, resp.text[:300])
    assert "finite" in resp.json()["detail"]
    assert _stored("cls-nf") == []


def test_finite_threshold_is_stored(client):
    resp = client.post(
        "/api/security/behavioral/threshold",
        json={"agent_class": "cls-ok", "metric": "tool_calls", "zscore_threshold": 3.0},
        headers=H,
    )
    assert resp.status_code == 200, resp.text[:300]
    assert [r[0] for r in _stored("cls-ok")] == [3.0]


SCORE_ROUTES = [
    ("/api/security/coordination/css", '{"agent_a": "a", "agent_b": "b", "score": %s}', "score"),
    ("/api/security/coordination/tue", '{"agent_id": "a", "score": %s}', "score"),
    ("/api/security/behavioral/sample", '{"agent_id": "a", "metric": "m", "value": %s}', "value"),
    ("/api/security/memory/check", '{"content": "x", "agent_id": "a", "centroid_distance": %s}', "centroid_distance"),
]


@pytest.mark.parametrize("literal", ["NaN", "Infinity", "-Infinity"])
@pytest.mark.parametrize("path,body,field", SCORE_ROUTES, ids=[r[0].rsplit("/", 1)[1] for r in SCORE_ROUTES])
def test_non_finite_score_or_sample_is_400(client, path, body, field, literal):
    """A NaN CSS score is never "< CSS_ISOLATION_THRESHOLD": isolation would be skipped."""
    resp = client.post(path, content=body % literal, headers=H)
    assert resp.status_code == 400, (path, literal, resp.status_code, resp.text[:300])
    assert resp.json()["detail"] == f"{field} must be a finite number"


@pytest.mark.parametrize("path,body,field", SCORE_ROUTES, ids=[r[0].rsplit("/", 1)[1] for r in SCORE_ROUTES])
def test_finite_score_or_sample_is_accepted(client, path, body, field):
    resp = client.post(path, content=body % "0.0", headers=H)
    assert resp.status_code == 200, (path, resp.status_code, resp.text[:300])


@pytest.mark.parametrize("value", [math.nan, math.inf, -math.inf])
def test_library_upsert_refuses_non_finite(value):
    with pytest.raises(ValueError, match="finite"):
        behavioral_monitor.upsert_threshold("cls-lib", "tool_calls", value)
    assert _stored("cls-lib") == []
