"""A memory check without ``agent_id`` must not lose the guardian escalation.

``agent_id`` is optional on ``POST /api/security/memory/check``, but
``guardian_actions.agent_id`` is ``NOT NULL``. Every non-commit decision escalates
to the guardian, so a request without an agent id failed the insert and returned
HTTP 500, and the escalation was never recorded. The action is now recorded under
the agent id ``unknown``; a request with an agent id records that id.
"""

from __future__ import annotations

import secrets
from contextlib import closing

import pytest
from fastapi.testclient import TestClient

from app import db, main

ADMIN = secrets.token_urlsafe(24)
H = {"X-Security-Token": ADMIN}

# Scores: semantic 0.30 + fact 0.25 + anomaly 0.20 = 0.75 >= 0.7 with no provenance,
# so this write commits even without an agent id.
COMMIT_CONTENT = " ".join(f"word{i}" for i in range(40))
COMMIT_BODY = {"content": COMMIT_CONTENT, "fact_anchors": ["word1"], "centroid_distance": 0.0}


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(main, "SECURITY_ADMIN_TOKEN", ADMIN)
    with TestClient(main.app, raise_server_exceptions=False) as c:
        yield c


def _guardian_rows() -> list[tuple[str, str]]:
    with closing(db.connect()) as conn:
        return [
            (r["agent_id"], r["reason"])
            for r in conn.execute("SELECT agent_id, reason FROM guardian_actions ORDER BY id")
        ]


@pytest.mark.parametrize("content,decision", [("x", "reject"), ("short note here", "quarantine")])
def test_non_commit_without_agent_id_is_recorded_as_unknown(client, content, decision):
    resp = client.post("/api/security/memory/check", json={"content": content}, headers=H)
    assert resp.status_code == 200, (resp.status_code, resp.text[:300])
    assert resp.json()["decision"] == decision
    rows = _guardian_rows()
    assert len(rows) == 1, rows
    assert rows[0][0] == "unknown"
    assert rows[0][1].endswith("MEMORY_POISONING")


def test_commit_without_agent_id_is_200_and_not_escalated(client):
    resp = client.post("/api/security/memory/check", json=COMMIT_BODY, headers=H)
    assert resp.status_code == 200, (resp.status_code, resp.text[:300])
    assert resp.json()["decision"] == "commit"
    assert _guardian_rows() == []


def test_non_commit_with_agent_id_records_that_id(client):
    resp = client.post(
        "/api/security/memory/check", json={"content": "x", "agent_id": "agent-7"}, headers=H
    )
    assert resp.status_code == 200, (resp.status_code, resp.text[:300])
    assert resp.json()["decision"] != "commit"
    rows = _guardian_rows()
    assert len(rows) == 1, rows
    assert rows[0][0] == "agent-7"
