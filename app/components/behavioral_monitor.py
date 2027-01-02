"""Behavioral Monitor — REQ-SEC-001/002/013.

Establishes per-agent baselines across configurable metrics, computes z-score
anomalies once 10+ samples are collected, and emits structured events.
"""

from __future__ import annotations

import logging
import math
from contextlib import closing
from datetime import datetime, timedelta, timezone
from typing import Any

import numpy as np

from ..audit import emit
from ..config import Config
from ..db import connect, transaction

log = logging.getLogger(__name__)

DEFAULT_METRICS = (
    "file_access_per_min",
    "tool_calls_per_min",
    "tokens_per_min",
    "api_calls_per_min",
)

# The metric whose samples also go to threat_detection.detect_tool_abuse.
TOOL_CALL_METRIC = "tool_calls_per_min"

# Largest accepted |sample|. The running variance squares the distance from the
# mean, so a single finite sample above about 1.3e154 overflowed the stored stddev
# to inf: every later z-score became 0 (detection off for that agent and metric)
# and every later response carried Infinity (HTTP 500). With |value| <= 1e15 the
# mean and p95 stay within 1e15 and the variance within 4e30, far from overflow.
MAX_SAMPLE_MAGNITUDE = 1e15

# Largest accepted outbound ``bytes_out`` (1 PB in one observation). An integer of
# 2^63 or more overflowed SQLite's INTEGER (HTTP 500), a negative one was stored,
# and one 2^63-1 observation raised the 24-hour mean and deviation so far that a
# later 1e12-byte spike was not flagged. Generous on purpose: refusing a real
# transfer would lose the very exfiltration event the check exists to raise.
MAX_BYTES_OUT = 10**15


def _check_sample(value: float) -> None:
    if not math.isfinite(value) or abs(value) > MAX_SAMPLE_MAGNITUDE:
        raise ValueError(
            f"value must be a finite number with magnitude at most {MAX_SAMPLE_MAGNITUDE:g}"
        )


def _finite_stats(*values: Any) -> bool:
    return all(isinstance(v, (int, float)) and math.isfinite(v) for v in values)


def _log_value(value: Any) -> str:
    """Render a caller-supplied value for a log line: its repr, on one line.

    ``agent_id`` and ``metric`` come straight from the request body. repr() quotes
    a string and escapes its line breaks and other control characters; CR and LF
    are escaped again explicitly so no value, whatever its type's __repr__, can end
    the log line and forge a second one.
    """
    return repr(value).replace("\r", "\\r").replace("\n", "\\n")


def record_sample(agent_id: str, metric: str, value: float) -> None:
    """Add a sample and update baseline when threshold reached.

    Raises ValueError, before anything is stored, when ``value`` is not finite or
    its magnitude exceeds MAX_SAMPLE_MAGNITUDE. A stored baseline that is not
    finite, or whose update would not be finite (written before the bound
    existed), is logged and re-seeded from this sample.
    """
    _check_sample(value)
    with transaction() as conn:
        row = conn.execute(
            "SELECT * FROM baselines WHERE agent_id = ? AND metric = ?",
            (agent_id, metric),
        ).fetchone()
        if row is not None:
            # Welford's online algorithm — running mean/variance
            n = row["sample_count"] + 1
            old_mean = row["mean"]
            old_stddev = row["stddev"]
            new_mean = new_stddev = new_p95 = math.nan
            if _finite_stats(old_mean, old_stddev, row["p95"]):
                new_mean = old_mean + (value - old_mean) / n
                # Approximate stddev update — for production use full Welford M2
                new_var = (
                    (n - 1) * old_stddev * old_stddev + (value - old_mean) * (value - new_mean)
                ) / n
                new_stddev = math.sqrt(max(0.0, new_var)) if math.isfinite(new_var) else math.inf
                # p95 update — keep approximate via momentum
                new_p95 = max(row["p95"], value) if n < 100 else row["p95"] * 0.99 + value * 0.01
            if not _finite_stats(new_mean, new_stddev, new_p95):
                log.warning(
                    "behavioral baseline for agent_id=%s metric=%s is invalid "
                    "(mean=%r stddev=%r p95=%r sample_count=%r); re-seeding it from this sample",
                    _log_value(agent_id),
                    _log_value(metric),
                    old_mean,
                    old_stddev,
                    row["p95"],
                    row["sample_count"],
                )
                conn.execute(
                    "DELETE FROM baselines WHERE agent_id = ? AND metric = ?", (agent_id, metric)
                )
                row = None
        if row is None:
            conn.execute(
                """
                INSERT INTO baselines (agent_id, metric, mean, stddev, p95, sample_count, last_updated)
                VALUES (?, ?, ?, 0, ?, 1, ?)
                """,
                (agent_id, metric, value, value, datetime.now(timezone.utc).isoformat()),
            )
            return
        conn.execute(
            """
            UPDATE baselines SET mean = ?, stddev = ?, p95 = ?, sample_count = ?, last_updated = ?
            WHERE agent_id = ? AND metric = ?
            """,
            (
                new_mean,
                new_stddev,
                new_p95,
                n,
                datetime.now(timezone.utc).isoformat(),
                agent_id,
                metric,
            ),
        )


def settled_mean(agent_id: str, metric: str) -> float | None:
    """The baseline mean, or None before BASELINE_MIN_SESSIONS samples or if it is invalid."""
    with closing(connect()) as conn:
        row = conn.execute(
            "SELECT mean, sample_count FROM baselines WHERE agent_id = ? AND metric = ?",
            (agent_id, metric),
        ).fetchone()
    if row is None or row["sample_count"] < Config.BASELINE_MIN_SESSIONS or not _finite_stats(row["mean"]):
        return None
    return row["mean"]


def evaluate_sample(
    agent_id: str,
    metric: str,
    value: float,
    agent_class: str = "default",
    session_id: str | None = None,
) -> dict[str, Any]:
    """Compute z-score for a sample. If baseline not yet established (< MIN_SESSIONS),
    return inactive=True. Otherwise compare against per-class threshold (REQ-SEC-002).
    """
    with closing(connect()) as conn:
        row = conn.execute(
            "SELECT * FROM baselines WHERE agent_id = ? AND metric = ?",
            (agent_id, metric),
        ).fetchone()
        if row is None or row["sample_count"] < Config.BASELINE_MIN_SESSIONS:
            samples_needed = Config.BASELINE_MIN_SESSIONS - (row["sample_count"] if row else 0)
            return {
                "active": False,
                "samples_needed": samples_needed,
                "agent_id": agent_id,
                "metric": metric,
            }
        if not _finite_stats(row["mean"], row["stddev"]):
            # A z-score against an inf stddev is always 0: report no baseline
            # instead of a silent "no anomaly" (record_sample re-seeds the row).
            log.warning(
                "behavioral baseline for agent_id=%s metric=%s is invalid (mean=%r stddev=%r); "
                "not evaluating against it",
                _log_value(agent_id),
                _log_value(metric),
                row["mean"],
                row["stddev"],
            )
            return {
                "active": False,
                "baseline_invalid": True,
                "samples_needed": Config.BASELINE_MIN_SESSIONS,
                "agent_id": agent_id,
                "metric": metric,
            }
        threshold_row = conn.execute(
            "SELECT zscore_threshold FROM threshold_config WHERE agent_class = ? AND metric = ?",
            (agent_class, metric),
        ).fetchone()
        threshold = (
            threshold_row["zscore_threshold"] if threshold_row else Config.DEFAULT_ANOMALY_ZSCORE
        )

    mean = row["mean"]
    stddev = row["stddev"] if row["stddev"] > 1e-9 else 1e-9
    z = (value - mean) / stddev

    anomaly = abs(z) >= threshold
    severity = "info"
    if anomaly:
        severity = "warning" if abs(z) < threshold * 1.5 else "critical"
        emit(
            "behavioral.anomaly.detected",
            severity=severity,
            agent_id=agent_id,
            session_id=session_id,
            payload={
                "metric": metric,
                "value": value,
                "mean": mean,
                "stddev": stddev,
                "zscore": z,
                "threshold": threshold,
                "agent_class": agent_class,
            },
        )

    return {
        "active": True,
        "agent_id": agent_id,
        "metric": metric,
        "value": value,
        "mean": mean,
        "stddev": stddev,
        "zscore": z,
        "threshold": threshold,
        "anomaly": anomaly,
        "severity": severity,
    }


# Prior observations (same agent, last 24 h) needed before a volume z-score is
# computed. It was 5 counting the new sample, so the first scored call is unchanged.
MIN_VOLUME_BASELINE = 4


def detect_volume_spike(
    session_id: str,
    agent_id: str,
    bytes_out: int,
    destination_host: str,
    data_type: str | None = None,
) -> dict[str, Any]:
    """REQ-SEC-013: outbound volume + new-host detection.

    Raises ValueError, before anything is stored, unless 0 <= bytes_out <=
    MAX_BYTES_OUT.
    """
    if isinstance(bytes_out, bool) or not isinstance(bytes_out, int) or not 0 <= bytes_out <= MAX_BYTES_OUT:
        raise ValueError(f"bytes_out must be an integer from 0 to {MAX_BYTES_OUT}")
    # Cutoffs in the same isoformat() form as the stored timestamps. SQLite's
    # datetime('now', ...) uses a space separator, and on the same UTC day every
    # stored 'T' timestamp sorted after it, so the windows never closed.
    now = datetime.now(timezone.utc)
    day_ago = (now - timedelta(days=1)).isoformat()
    hour_ago = (now - timedelta(hours=1)).isoformat()
    with transaction() as conn:
        # The baseline is read BEFORE this observation is stored. With the sample
        # inside its own baseline, one outlier among n rows can score at most
        # sqrt(n-1) sigma whatever its size, so nothing fired below 11 rows.
        rows = conn.execute(
            """
            SELECT bytes_out FROM outbound_observations
            WHERE agent_id = ? AND timestamp >= ?
            """,
            (agent_id, day_ago),
        ).fetchall()
        conn.execute(
            """
            INSERT INTO outbound_observations
                (session_id, agent_id, destination_host, bytes_out, data_type, timestamp)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                session_id,
                agent_id,
                destination_host,
                bytes_out,
                data_type,
                now.isoformat(),
            ),
        )
        host_seen = conn.execute(
            """
            SELECT 1 FROM outbound_observations
            WHERE agent_id = ? AND destination_host = ? AND timestamp < ?
            LIMIT 1
            """,
            (agent_id, destination_host, hour_ago),
        ).fetchone()

    new_host = host_seen is None
    in_allowlist = destination_host in Config.OUTBOUND_HOST_ALLOWLIST

    findings: list[str] = []
    severity = "info"
    if new_host and not in_allowlist:
        findings.append("new_host_outside_allowlist")
        severity = "critical"
        emit(
            "threat.exfil.new_host",
            severity="critical",
            agent_id=agent_id,
            session_id=session_id,
            payload={
                "destination_host": destination_host,
                "bytes_out": bytes_out,
                "data_type": data_type,
            },
        )

    if len(rows) >= MIN_VOLUME_BASELINE:
        values = np.array([r["bytes_out"] for r in rows], dtype=float)
        mean_v = float(values.mean())
        # A flat baseline has no deviation to measure against. Use a tenth of the
        # mean (at least one byte) so a real jump is flagged and jitter is not.
        stddev_v = float(values.std()) if values.std() > 1e-9 else max(1.0, 0.1 * abs(mean_v))
        z = (bytes_out - mean_v) / stddev_v
        if z > Config.DATA_EXFIL_VOLUME_SIGMA:
            findings.append(f"volume_spike_{z:.1f}sigma")
            severity = "critical" if severity == "critical" else "high"
            emit(
                "threat.exfil.volume_spike",
                severity="high",
                agent_id=agent_id,
                session_id=session_id,
                payload={
                    "bytes_out": bytes_out,
                    "mean": mean_v,
                    "stddev": stddev_v,
                    "zscore": z,
                    "destination_host": destination_host,
                },
            )

    return {
        "agent_id": agent_id,
        "session_id": session_id,
        "destination_host": destination_host,
        "bytes_out": bytes_out,
        "new_host": new_host,
        "in_allowlist": in_allowlist,
        "findings": findings,
        "severity": severity,
    }


def upsert_threshold(agent_class: str, metric: str, zscore_threshold: float) -> None:
    """REQ-SEC-002: operator-configurable thresholds per class+metric.

    A non-finite threshold is refused: no z-score exceeds inf, and every comparison
    with nan is False, so either would silently turn the class's detection off.
    """
    if not math.isfinite(zscore_threshold):
        raise ValueError(f"zscore_threshold must be a finite number, got {zscore_threshold!r}")
    with transaction() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO threshold_config (agent_class, metric, zscore_threshold)
            VALUES (?, ?, ?)
            """,
            (agent_class, metric, zscore_threshold),
        )


def list_baselines(agent_id: str | None = None) -> list[dict[str, Any]]:
    with closing(connect()) as conn:
        if agent_id:
            rows = conn.execute(
                "SELECT * FROM baselines WHERE agent_id = ? ORDER BY metric",
                (agent_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM baselines ORDER BY agent_id, metric"
            ).fetchall()
    out: list[dict[str, Any]] = []
    for r in rows:
        item = dict(r)
        if not _finite_stats(item["mean"], item["stddev"], item["p95"]):
            # JSON has no Infinity: report the row as invalid instead of failing the list.
            log.warning(
                "behavioral baseline for agent_id=%s metric=%s is invalid "
                "(mean=%r stddev=%r p95=%r); listed with null statistics",
                _log_value(item["agent_id"]),
                _log_value(item["metric"]),
                item["mean"],
                item["stddev"],
                item["p95"],
            )
            for key in ("mean", "stddev", "p95"):
                if not _finite_stats(item[key]):
                    item[key] = None
            item["invalid"] = True
        out.append(item)
    return out
