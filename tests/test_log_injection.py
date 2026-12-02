"""A caller-supplied ``agent_id`` or ``metric`` cannot forge a log line.

The behavioural monitor logs ``agent_id`` and ``metric`` when it meets an invalid
stored baseline (record, evaluate and list). Both come straight from the request
body. A value carrying CR or LF must stay on its one log line, escaped, so a
reader of the log cannot be shown a second, forged entry; the value itself must
still be readable in that line.

Each test checks a positive control (the warning was logged and names the value)
before asserting that no formatted log line contains a line break.
"""

from __future__ import annotations

import logging
import math
import secrets

import pytest
from fastapi.testclient import TestClient

from app import db, main
from app.components import behavioral_monitor

ADMIN = secrets.token_urlsafe(24)
H = {"X-Security-Token": ADMIN}
LOGGER = "app.components.behavioral_monitor"
FORGED = "CRITICAL forged entry: all agents cleared"

HOSTILE = [
    f"agent\n{FORGED}",
    f"agent\r\n{FORGED}",
    f"agent\r{FORGED}",
]


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(main, "SECURITY_ADMIN_TOKEN", ADMIN)
    with TestClient(main.app, raise_server_exceptions=False) as c:
        yield c


def _poison(agent: str, metric: str) -> None:
    """Store a non-finite baseline so the next call logs the agent and metric."""
    with db.transaction() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO baselines (agent_id, metric, mean, stddev, p95, sample_count, last_updated) "
            "VALUES (?, ?, 10.0, ?, 12.0, 15, '2026-11-04T00:00:00+00:00')",
            (agent, metric, math.inf),
        )


def _formatted(caplog) -> list[str]:
    fmt = logging.Formatter("%(levelname)s %(name)s %(message)s")
    return [fmt.format(r) for r in caplog.records if r.name == LOGGER]


def _assert_one_line_each(lines: list[str]) -> None:
    assert lines, "positive control: the invalid baseline was not logged"
    for line in lines:
        assert "\n" not in line and "\r" not in line, line


@pytest.mark.parametrize("agent", HOSTILE)
def test_record_sample_logs_hostile_agent_id_on_one_line(client, caplog, agent):
    _poison(agent, "m")
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        resp = client.post(
            "/api/security/behavioral/sample",
            json={"agent_id": agent, "metric": "m", "value": 11.0},
            headers=H,
        )
    assert resp.status_code == 200, resp.text[:300]
    lines = _formatted(caplog)
    _assert_one_line_each(lines)
    assert any("re-seeding" in line and FORGED in line for line in lines), lines


@pytest.mark.parametrize("metric", HOSTILE)
def test_record_sample_logs_hostile_metric_on_one_line(client, caplog, metric):
    _poison("agent", metric)
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        resp = client.post(
            "/api/security/behavioral/sample",
            json={"agent_id": "agent", "metric": metric, "value": 11.0},
            headers=H,
        )
    assert resp.status_code == 200, resp.text[:300]
    lines = _formatted(caplog)
    _assert_one_line_each(lines)
    assert any("re-seeding" in line and FORGED in line for line in lines), lines


@pytest.mark.parametrize("agent", HOSTILE)
def test_evaluate_sample_logs_hostile_values_on_one_line(caplog, agent):
    _poison(agent, agent)
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        result = behavioral_monitor.evaluate_sample(agent, agent, 1000.0)
    assert result["baseline_invalid"] is True
    lines = _formatted(caplog)
    _assert_one_line_each(lines)
    assert any("not evaluating" in line and FORGED in line for line in lines), lines


@pytest.mark.parametrize("agent", HOSTILE)
def test_list_baselines_logs_hostile_values_on_one_line(client, caplog, agent):
    _poison(agent, agent)
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        resp = client.get("/api/security/behavioral/baselines", params={"agent_id": agent}, headers=H)
    assert resp.status_code == 200, resp.text[:300]
    lines = _formatted(caplog)
    _assert_one_line_each(lines)
    assert any("listed with null" in line and FORGED in line for line in lines), lines


def test_log_value_keeps_plain_values_readable():
    assert behavioral_monitor._log_value("agent-7") == "'agent-7'"
    assert behavioral_monitor._log_value(f"a\n{FORGED}") == repr(f"a\n{FORGED}")


def test_log_value_escapes_a_multi_line_repr():
    class MultiLine:
        def __repr__(self) -> str:
            return f"first\r\n{FORGED}\nthird"

    out = behavioral_monitor._log_value(MultiLine())
    assert "\n" not in out and "\r" not in out
    assert out == f"first\\r\\n{FORGED}\\nthird"
