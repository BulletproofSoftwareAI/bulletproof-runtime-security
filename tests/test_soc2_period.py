"""The SOC 2 report period is validated and normalised, or the request is a 400.

Stored timestamps are ``datetime.isoformat()`` strings in UTC and the report selects
rows with a text ``BETWEEN``. A period bound in any other form compared as text and
silently left events out with HTTP 200: a date-only end with a trailing space, tab or
newline sorted before every event of that day, and an offset such as ``+05:30`` was
compared character by character instead of as a time. Both bounds are now parsed
strictly (``YYYY-MM-DD``, or a date and time with ``Z`` or a ``±HH:MM`` offset),
converted to UTC in the stored form, and checked to be in order; anything else is a 400.
"""

from __future__ import annotations

import secrets
from contextlib import closing
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app import audit, compliance, db, main

ADMIN = secrets.token_urlsafe(24)
H = {"X-Security-Token": ADMIN}
EVENT = "identity.state.transitioned"


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(main, "SECURITY_ADMIN_TOKEN", ADMIN)
    with TestClient(main.app, raise_server_exceptions=False) as c:
        yield c


def _event() -> datetime:
    """Emit one forensic event and return its stored timestamp."""
    event_id = audit.emit(EVENT, agent_id="agent-period")
    with closing(db.connect()) as conn:
        ts = conn.execute("SELECT timestamp FROM forensic_events WHERE event_id = ?", (event_id,)).fetchone()[0]
    return datetime.fromisoformat(ts)


def _soc2(client, start: str, end: str):
    return client.post(
        "/api/security/compliance/soc2", params={"period_start": start, "period_end": end}, headers=H
    )


def _types(resp) -> set[str]:
    assert resp.status_code == 200, (resp.status_code, resp.text[:300])
    return {r["event_type"] for r in resp.json()["audit_events_summary"]}


WHITESPACE = [" ", "\t", "\n", "\r\n", "\r"]


@pytest.mark.parametrize("ws", WHITESPACE, ids=["space", "tab", "lf", "crlf", "cr"])
def test_date_only_end_with_trailing_whitespace_is_400(client, ws):
    day = _event().date().isoformat()
    resp = _soc2(client, day, day + ws)
    assert resp.status_code == 400, (resp.status_code, resp.text[:300])
    assert "period_end" in resp.json()["detail"]


@pytest.mark.parametrize("ws", WHITESPACE, ids=["space", "tab", "lf", "crlf", "cr"])
def test_start_with_leading_or_trailing_whitespace_is_400(client, ws):
    day = _event().date().isoformat()
    for start in (day + ws, ws + day):
        resp = _soc2(client, start, day)
        assert resp.status_code == 400, (start, resp.status_code, resp.text[:300])
        assert "period_start" in resp.json()["detail"]


GARBAGE = [
    "",
    "yesterday",
    "2026-13-01",
    "2026-02-30",
    "2026-11-04T25:00:00+00:00",
    "20261104",
    "2026-W45-3",
    "2026-11-04 10:00:00+00:00",
    "2026-11-04T10:00:00",  # no timezone: ambiguous
    "2026-11-04T10:00:00+25:00",
    "2026-11-04T10:00:00 +00:00",
    "2026-11-04' OR '1'='1",
    "２０２６-11-04",  # fullwidth digits
    "0001-01-01T00:00:00+05:00",  # before the UTC epoch of datetime
    # Offset minutes 60-99: fromisoformat reads +05:60 as +06:00 and +05:99 as +06:39.
    "2026-11-04T10:00+05:60",
    "2026-11-04T10:00:00+05:99",
    "2026-11-04T10:00:00-05:60",
    "2026-11-04T10:00:00+00:60",
]


@pytest.mark.parametrize("offset", ["+05:59", "-05:59", "+23:59", "-23:59", "+00:00"])
def test_offsets_with_valid_minutes_are_accepted(client, offset):
    resp = _soc2(client, f"2026-01-01T00:00:00{offset}", f"2026-12-31T00:00:00{offset}")
    assert resp.status_code == 200, (offset, resp.status_code, resp.text[:300])


@pytest.mark.parametrize("bad", GARBAGE)
def test_garbage_end_is_400(client, bad):
    resp = _soc2(client, "2026-01-01", bad)
    assert resp.status_code == 400, (bad, resp.status_code, resp.text[:300])


@pytest.mark.parametrize("bad", GARBAGE)
def test_garbage_start_is_400(client, bad):
    resp = _soc2(client, bad, "2026-12-31")
    assert resp.status_code == 400, (bad, resp.status_code, resp.text[:300])


def test_reversed_range_is_400(client):
    day = _event().date()
    resp = _soc2(client, (day + timedelta(days=1)).isoformat(), day.isoformat())
    assert resp.status_code == 400, (resp.status_code, resp.text[:300])
    resp = _soc2(client, f"{day}T12:00:00Z", f"{day}T11:59:59Z")
    assert resp.status_code == 400, (resp.status_code, resp.text[:300])


def test_no_report_is_written_for_a_refused_period(client):
    before = len(compliance.list_reports())
    assert _soc2(client, "2026-01-01", "2026-01-01 ").status_code == 400
    assert len(compliance.list_reports()) == before


def test_date_only_period_covers_the_whole_day(client):
    day = _event().date().isoformat()
    resp = _soc2(client, day, day)
    assert EVENT in _types(resp)
    assert resp.json()["period"] == {"start": f"{day}T00:00:00+00:00", "end": f"{day}T23:59:59.999999+00:00"}


@pytest.mark.parametrize("suffix", ["Z", "+00:00", "-00:00"])
def test_utc_spellings_are_the_same_bound(client, suffix):
    day = _event().date().isoformat()
    resp = _soc2(client, f"{day}T00:00:00{suffix}", f"{day}T23:59:59.999999{suffix}")
    assert EVENT in _types(resp)
    assert resp.json()["period"]["end"] == f"{day}T23:59:59.999999+00:00"


def test_offsets_are_compared_as_times_not_text(client):
    ts = _event()
    # The same instants, written in two other zones: the event lies inside.
    start = (ts - timedelta(minutes=1)).astimezone(timezone(timedelta(hours=5, minutes=30)))
    end = (ts + timedelta(minutes=1)).astimezone(timezone(timedelta(hours=-4)))
    resp = _soc2(client, start.isoformat(), end.isoformat())
    assert EVENT in _types(resp), (start.isoformat(), end.isoformat())
    assert resp.json()["period"]["start"].endswith("+00:00")
    # And a window that ends before the event, written with a positive offset, excludes it.
    early_end = (ts - timedelta(seconds=1)).astimezone(timezone(timedelta(hours=9)))
    resp = _soc2(client, start.isoformat(), early_end.isoformat())
    assert EVENT not in _types(resp)


def test_an_event_exactly_on_a_bound_is_inside(client):
    ts = _event()
    resp = _soc2(client, ts.isoformat(), ts.isoformat())
    assert EVENT in _types(resp)


def test_library_call_refuses_too():
    with pytest.raises(ValueError, match="period_end"):
        compliance.generate_soc2_report("2026-01-01", "2026-01-01\n")
