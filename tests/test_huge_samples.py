"""A finite but huge behavioural sample must not poison the stored baseline.

``record_sample`` keeps a running mean, standard deviation and p95 per agent and
metric. The variance update squares the distance from the mean, so a single finite
sample above about 1.3e154 (and the pair 1e308, -1e308 for the mean) overflowed to
inf. The stored ``stddev`` became inf, every later z-score was ``x / inf == 0`` so no
anomaly was ever raised again for that agent and metric, and every later
``POST /api/security/behavioral/sample`` returned 500 because the response carried
``Infinity``. Samples are now bounded (``|value| <= 1e15``, refused with 400 before
they touch the baseline), and a stored baseline that is already non-finite is
treated as invalid: it is logged and re-seeded instead of crashing later calls.
"""

from __future__ import annotations

import logging
import math
import secrets
from contextlib import closing

import pytest
from fastapi.testclient import TestClient

from app import db, main
from app.components import behavioral_monitor

ADMIN = secrets.token_urlsafe(24)
H = {"X-Security-Token": ADMIN, "Content-Type": "application/json"}
BOUND = 1e15
ANOMALY = "behavioral.anomaly.detected"


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(main, "SECURITY_ADMIN_TOKEN", ADMIN)
    with TestClient(main.app, raise_server_exceptions=False) as c:
        yield c


def _sample(client, agent: str, value: float, metric: str = "m"):
    body = '{"agent_id": "%s", "metric": "%s", "value": %r}' % (agent, metric, value)
    return client.post("/api/security/behavioral/sample", content=body, headers=H)


def _baseline(agent: str, metric: str = "m"):
    with closing(db.connect()) as conn:
        row = conn.execute(
            "SELECT mean, stddev, p95, sample_count FROM baselines WHERE agent_id = ? AND metric = ?",
            (agent, metric),
        ).fetchone()
    return None if row is None else tuple(row)


def _anomaly_events(agent: str) -> int:
    with closing(db.connect()) as conn:
        return conn.execute(
            "SELECT count(*) FROM forensic_events WHERE event_type = ? AND agent_id = ?",
            (ANOMALY, agent),
        ).fetchone()[0]


def _build(client, agent: str, n: int = 12) -> None:
    for i in range(n):
        resp = _sample(client, agent, 10.0 + (i % 3))
        assert resp.status_code == 200, resp.text[:300]


def _all_finite(row) -> bool:
    return row is not None and all(isinstance(v, (int, float)) and math.isfinite(v) for v in row)


def test_bound_is_the_documented_one():
    assert behavioral_monitor.MAX_SAMPLE_MAGNITUDE == BOUND


@pytest.mark.parametrize("huge", [1e155, -1e155, 1e308, -1e308, 1.3e154, BOUND * 10])
def test_huge_sample_is_400_and_leaves_the_baseline_untouched(client, huge):
    _build(client, "C")
    before = _baseline("C")
    resp = _sample(client, "C", huge)
    assert resp.status_code == 400, (huge, resp.status_code, resp.text[:300])
    assert "value" in resp.json()["detail"]
    assert _baseline("C") == before


def test_detection_still_works_after_a_refused_huge_sample(client):
    """Agent C: 12 normal samples, one 1e155, then 1000 and 1e9."""
    _build(client, "C")
    assert _sample(client, "C", 1e155).status_code == 400
    n0 = _anomaly_events("C")
    resp = _sample(client, "C", 1000.0)
    assert resp.status_code == 200, resp.text[:300]
    assert resp.json()["anomaly"] is True
    resp = _sample(client, "C", 1e9)
    assert resp.status_code == 200, resp.text[:300]
    assert resp.json()["anomaly"] is True
    assert _anomaly_events("C") == n0 + 2
    assert _all_finite(_baseline("C"))


def test_huge_first_samples_never_seed_a_baseline(client):
    """Agent A: 1e308, -1e308, 1e308 used to store mean -inf."""
    for v in (1e308, -1e308, 1e308):
        assert _sample(client, "A", v).status_code == 400
    assert _baseline("A") is None


@pytest.mark.parametrize("value", [BOUND, -BOUND])
def test_values_at_the_bound_are_accepted(client, value):
    _build(client, "edge")
    resp = _sample(client, "edge", value)
    assert resp.status_code == 200, resp.text[:300]
    assert resp.json()["anomaly"] is True
    assert _all_finite(_baseline("edge"))


@pytest.mark.parametrize("value", [math.nextafter(BOUND, math.inf), math.nextafter(-BOUND, -math.inf)])
def test_values_just_past_the_bound_are_400(client, value):
    resp = _sample(client, "edge", value)
    assert resp.status_code == 400, (value, resp.status_code, resp.text[:300])
    assert _baseline("edge") is None


def test_many_values_at_the_bound_keep_the_baseline_finite(client):
    for i in range(300):
        resp = _sample(client, "many", BOUND if i % 2 else -BOUND)
        assert resp.status_code == 200, (i, resp.text[:300])
    row = _baseline("many")
    assert _all_finite(row)
    assert row[3] == 300
    listing = client.get("/api/security/behavioral/baselines", params={"agent_id": "many"}, headers=H)
    assert listing.status_code == 200, listing.text[:300]


@pytest.mark.parametrize("value", [1e155, -1e308, BOUND * 2])
def test_library_record_sample_refuses_out_of_range(value):
    with pytest.raises(ValueError, match="value"):
        behavioral_monitor.record_sample("lib", "m", value)
    assert _baseline("lib") is None


def _poison(agent: str, mean: float, stddev: float, p95: float, n: int = 15) -> None:
    with db.transaction() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO baselines (agent_id, metric, mean, stddev, p95, sample_count, last_updated) "
            "VALUES (?, 'm', ?, ?, ?, ?, '2026-11-04T00:00:00+00:00')",
            (agent, mean, stddev, p95, n),
        )


@pytest.mark.parametrize(
    "mean,stddev,p95",
    [
        (6.67e153, math.inf, 1e155),  # a stored row from that sequence
        (-math.inf, math.inf, 1e308),
        (10.0, 1.0, math.inf),
        (1e300, 0.5, 1e300),  # finite, but the next update overflows
    ],
)
def test_stored_non_finite_baseline_is_reset_and_logged(client, caplog, mean, stddev, p95):
    _poison("P", mean, stddev, p95)
    with caplog.at_level(logging.WARNING, logger="app.components.behavioral_monitor"):
        resp = _sample(client, "P", 11.0)
    assert resp.status_code == 200, resp.text[:300]
    assert resp.json()["active"] is False
    assert any("baseline" in r.getMessage() and "'P'" in r.getMessage() for r in caplog.records), [
        r.getMessage() for r in caplog.records
    ]
    assert _baseline("P") == (11.0, 0.0, 11.0, 1)
    # The baseline rebuilds and detection comes back.
    _build(client, "P", 11)
    resp = _sample(client, "P", 1000.0)
    assert resp.status_code == 200, resp.text[:300]
    assert resp.json()["anomaly"] is True


def test_listing_a_stored_non_finite_baseline_does_not_crash(client, caplog):
    _poison("L", -math.inf, math.inf, math.inf)
    with caplog.at_level(logging.WARNING, logger="app.components.behavioral_monitor"):
        resp = client.get("/api/security/behavioral/baselines", params={"agent_id": "L"}, headers=H)
    assert resp.status_code == 200, resp.text[:300]
    (row,) = resp.json()["baselines"]
    assert row["invalid"] is True
    assert row["mean"] is None and row["stddev"] is None and row["p95"] is None
    assert any("'L'" in r.getMessage() for r in caplog.records)


def test_evaluate_on_a_stored_non_finite_baseline_is_inactive(caplog):
    _poison("E", 10.0, math.inf, 12.0)
    with caplog.at_level(logging.WARNING, logger="app.components.behavioral_monitor"):
        result = behavioral_monitor.evaluate_sample("E", "m", 1000.0)
    assert result["active"] is False
    assert result["baseline_invalid"] is True
    assert any("'E'" in r.getMessage() for r in caplog.records)
