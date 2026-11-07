"""The HTTP audit forwarder is optional and OFF by default.

A fresh install with no ``GOVERNANCE_AUDIT_INGEST_URL`` must never attempt an
outbound request, even when an HMAC secret happens to be set, and /health must
report the forwarder as disabled.
"""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
from pathlib import Path

from fastapi.testclient import TestClient

from app import audit, audit_forwarder, main
from app.config import Config

REPO = Path(__file__).resolve().parent.parent


def test_default_config_has_no_ingest_url(tmp_path):
    env = {
        k: v for k, v in os.environ.items() if not k.startswith("GOVERNANCE_AUDIT_INGEST_")
    }
    env["SQLITE_PATH"] = str(tmp_path / "rs.sqlite")
    env["AUDIT_DB_PATH"] = str(tmp_path / "bus.sqlite")
    code = (
        "import json; from app.config import Config; from app import audit_forwarder as f;"
        "print(json.dumps([Config.AUDIT_INGEST_URL, f.is_enabled(), f.disabled_reason()]))"
    )
    out = subprocess.run(
        [sys.executable, "-c", code], cwd=REPO, env=env, capture_output=True, text=True, check=True
    )
    assert json.loads(out.stdout.strip()) == ["", False, "ingest url not set"]


def test_empty_url_means_no_http_even_with_secret(ingest_server, monkeypatch):
    monkeypatch.setattr(Config, "AUDIT_INGEST_URL", "")
    monkeypatch.setattr(Config, "AUDIT_INGEST_HMAC_SECRET", secrets.token_hex(16))
    audit.emit("threat.injection.detected", severity="high", agent_id="a-1")
    result = audit.retry_undelivered()
    assert ingest_server.requests == []
    assert result.failed and result.error == "ingest url not set"
    assert audit_forwarder.STATUS["enabled"] is False


def test_health_reports_forwarder_disabled_by_default(monkeypatch):
    monkeypatch.setattr(Config, "AUDIT_INGEST_URL", "")
    audit.emit("threat.injection.detected", severity="high", agent_id="a-1")
    audit.retry_undelivered()
    body = TestClient(main.app).get("/health").json()
    assert body["audit_forwarder"]["enabled"] is False
    assert body["audit_forwarder"]["last_error"] == "ingest url not set"
    assert body["version"]
