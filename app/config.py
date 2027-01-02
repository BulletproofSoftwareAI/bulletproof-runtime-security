"""Runtime Security configuration — env-driven with sensible defaults per PRD 11."""

from __future__ import annotations

import math
import os
from pathlib import Path

# Guardian autonomy levels, least to most permissive.
GUARDIAN_AUTONOMY_LEVELS = ("advisory", "semi_autonomous", "fully_autonomous")


def _guardian_autonomy() -> str:
    """Read GUARDIAN_AUTONOMY; refuse to start on anything but an exact allowed value.

    An unknown value (a typo, other case, a hyphen, empty) used to fall through to the
    fully-autonomous branch, i.e. fail open to automatic suspend/revoke. It now stops
    the service at import time with an error naming the allowed values (fail closed).
    """
    value = os.environ.get("GUARDIAN_AUTONOMY", "advisory")
    if value not in GUARDIAN_AUTONOMY_LEVELS:
        raise ValueError(
            f"GUARDIAN_AUTONOMY={value!r} is not valid; allowed values (exact, lower case): "
            + ", ".join(GUARDIAN_AUTONOMY_LEVELS)
            + ". Unset means advisory."
        )
    return value


def _finite_float(name: str, raw: str) -> float:
    """Parse a float setting; refuse to start on nan or +/-inf (also 1e999, which overflows).

    Every threshold is used in a comparison (score < threshold, z > threshold). With nan
    every comparison is False and nothing exceeds inf, so a non-finite value silently
    switched isolation or spike detection off (fail open).
    """
    value = float(raw)
    if not math.isfinite(value):
        raise ValueError(f"{name}={raw!r} is not a finite number; set a finite value or unset it.")
    return value


def _positive_float(name: str, raw: str) -> float:
    """A finite float above 0; refuse to start otherwise (0 would switch a minimum off)."""
    value = _finite_float(name, raw)
    if value <= 0:
        raise ValueError(f"{name}={raw!r} is not valid; set a number greater than 0 or unset it.")
    return value


# 100 years. Also keeps the date arithmetic of the cutoff from overflowing.
RETENTION_DAYS_MAX = 36500


def _retention_days() -> int:
    """Read FORENSIC_DELETE_AFTER_DAYS: whole days, 0 (also empty or unset) keeps every event.

    Anything else stops the service at startup: a typo must neither delete events nor
    silently leave them.
    """
    value = os.environ.get("FORENSIC_DELETE_AFTER_DAYS", "").strip() or "0"
    if not (value.isascii() and value.isdigit() and len(value) <= 9 and int(value) <= RETENTION_DAYS_MAX):
        raise ValueError(
            f"FORENSIC_DELETE_AFTER_DAYS={value!r} is not valid; "
            f"use a whole number of days from 0 (keep everything) to {RETENTION_DAYS_MAX}."
        )
    return int(value)


class Config:
    # Storage
    SQLITE_PATH = Path(os.environ.get("SQLITE_PATH", "./data/runtime_security.sqlite"))
    AUDIT_DB_PATH = Path(os.environ.get("AUDIT_DB_PATH", "./data/audit_bus.sqlite"))

    # Optional HTTP audit forwarder (REQ-OBS-006): posts events to an external audit-ingest
    # receiver, e.g. the governance plugin's receiver at http://127.0.0.1:8127/v1/audit/events.
    # OFF by default: forwarding runs only when BOTH the URL and the HMAC secret are set.
    # While off, no HTTP is attempted and rows stay pending in the local outbox.
    AUDIT_INGEST_URL = os.environ.get("GOVERNANCE_AUDIT_INGEST_URL", "").strip()
    AUDIT_INGEST_HMAC_SECRET = os.environ.get("GOVERNANCE_AUDIT_INGEST_HMAC_SECRET", "")
    AUDIT_INGEST_KEY_ID = os.environ.get("GOVERNANCE_AUDIT_INGEST_KEY_ID", "runtime-security")
    # E-2 accepts 1..200 events per request.
    AUDIT_FORWARD_BATCH = max(1, min(200, int(os.environ.get("AUDIT_FORWARD_BATCH", "100"))))
    AUDIT_FORWARD_INTERVAL_SEC = _finite_float("AUDIT_FORWARD_INTERVAL_SEC", os.environ.get("AUDIT_FORWARD_INTERVAL_SEC", "10"))
    AUDIT_FORWARD_TIMEOUT_SEC = _finite_float("AUDIT_FORWARD_TIMEOUT_SEC", os.environ.get("AUDIT_FORWARD_TIMEOUT_SEC", "3.0"))

    # Behavioral baselines (REQ-SEC-001/002)
    BASELINE_MIN_SESSIONS = int(os.environ.get("BASELINE_MIN_SESSIONS", "10"))
    DEFAULT_ANOMALY_ZSCORE = _finite_float("DEFAULT_ANOMALY_ZSCORE", os.environ.get("DEFAULT_ANOMALY_ZSCORE", "2.5"))

    # Identity lifecycle (REQ-SEC-003/004/014)
    CREDENTIAL_TTL_HOURS_DEFAULT = int(os.environ.get("CREDENTIAL_TTL_HOURS_DEFAULT", "24"))
    JWT_SECRET = os.environ.get("RUNTIME_SECURITY_JWT_SECRET", "")
    JWT_ISSUER = os.environ.get("RUNTIME_SECURITY_JWT_ISSUER", "runtime-security")

    # Memory integrity (REQ-SEC-005/006/007)
    MEMORY_ANOMALY_THRESHOLD_SIGMA = _finite_float("MEMORY_ANOMALY_THRESHOLD_SIGMA", os.environ.get("MEMORY_ANOMALY_THRESHOLD_SIGMA", "4.5"))

    # Coordination (REQ-SEC-008/009)
    CSS_ISOLATION_THRESHOLD = _finite_float("CSS_ISOLATION_THRESHOLD", os.environ.get("CSS_ISOLATION_THRESHOLD", "0.2"))
    CSS_REVIEW_THRESHOLD = _finite_float("CSS_REVIEW_THRESHOLD", os.environ.get("CSS_REVIEW_THRESHOLD", "0.4"))
    TUE_WINDOW_SIZE = int(os.environ.get("TUE_WINDOW_SIZE", "50"))
    TUE_DEGRADED_THRESHOLD = _finite_float("TUE_DEGRADED_THRESHOLD", os.environ.get("TUE_DEGRADED_THRESHOLD", "0.35"))
    TUE_DEGRADED_WINDOWS = int(os.environ.get("TUE_DEGRADED_WINDOWS", "3"))

    # Guardian (REQ-SEC-010)
    GUARDIAN_AUTONOMY = _guardian_autonomy()  # advisory | semi_autonomous | fully_autonomous

    # Threat detection (REQ-SEC-011/013)
    DATA_EXFIL_VOLUME_SIGMA = _finite_float("DATA_EXFIL_VOLUME_SIGMA", os.environ.get("DATA_EXFIL_VOLUME_SIGMA", "3.0"))
    # Calls a minute below which a rate is never tool abuse, whatever its ratio to the baseline.
    TOOL_ABUSE_MIN_RATE = _positive_float("TOOL_ABUSE_MIN_RATE", os.environ.get("TOOL_ABUSE_MIN_RATE", "20"))
    OUTBOUND_HOST_ALLOWLIST = [
        h.strip() for h in os.environ.get("OUTBOUND_HOST_ALLOWLIST", "").split(",") if h.strip()
    ]

    # Forensic (REQ-SEC-017): days after which an event the audit receiver has accepted in full
    # is deleted. 0 (the default) keeps everything, so an upgrade alone deletes nothing. Events
    # not delivered, or delivered before 2.3.0, are never deleted (audit.prune_delivered).
    FORENSIC_DELETE_AFTER_DAYS = _retention_days()

    # Dashboard (REQ-SEC-015)
    # Reported as refresh_interval_sec by GET /api/security/dashboard; the bundled
    # HTML page polls on its own fixed 30 s timer.
    DASHBOARD_REFRESH_SEC = int(os.environ.get("DASHBOARD_REFRESH_SEC", "30"))

    # The bind address and port are uvicorn's --host / --port flags (Dockerfile CMD);
    # the app does not read HOST or PORT.


def ensure_dirs() -> None:
    Config.SQLITE_PATH.parent.mkdir(parents=True, exist_ok=True)
    Config.AUDIT_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
