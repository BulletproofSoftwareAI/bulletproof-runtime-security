"""Runtime Security & Identity — PRD 11 main FastAPI app.

Orchestrates 6 components: Behavioral Monitor, Identity Lifecycle, Memory Integrity,
Coordination Scorer, Threat Detection, Guardian Agent.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import math
import os
import sqlite3
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import AfterValidator, BaseModel, BeforeValidator, Field

from . import __version__, audit, audit_forwarder, compliance, db, health_v1
from .audit_forwarder import ForwardResult
from .components import (
    behavioral_monitor,
    coordination_scorer,
    guardian_agent,
    identity_lifecycle,
    memory_integrity,
    threat_detection,
)
from .config import Config, ensure_dirs
from .log_redaction import install_log_redaction
from .signin import BrowserSignin, signin_enabled


# --- Pydantic models ---

def _refuse_bool(value: Any) -> Any:
    # pydantic's lax int mode turns JSON true/false into 1/0: a bytes_out of
    # true was stored as one byte, window_size true became a window of 1.
    if isinstance(value, bool):
        raise ValueError("must be an integer, not a boolean")
    return value


#: An integer body field that refuses JSON true/false.
JsonInt = Annotated[int, BeforeValidator(_refuse_bool)]


#: Arrays and objects inside one another. FastAPI's JSON encoder recurses once per level
#: and fails near 990, so what is stored or answered stays well below that.
MAX_JSON_DEPTH = 500


def _too_deep(value: Any) -> bool:
    # Walked with a stack, not recursion, so nesting depth cannot exhaust it.
    stack = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, (dict, list, tuple)):
            if depth > MAX_JSON_DEPTH:
                return True
            stack.extend((v, depth + 1) for v in (item.values() if isinstance(item, dict) else item))
    return False


def _refuse_non_finite(value: Any) -> Any:
    # Free-form JSON. Python's JSON parser reads NaN, Infinity and 1e400 as
    # non-finite floats: one nested anywhere in a session scope was stored as a
    # bare NaN literal, and every later read of the sessions answered 500.
    if _too_deep(value):
        raise ValueError(f"must not be nested more than {MAX_JSON_DEPTH} levels deep")
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, float) and not math.isfinite(item):
            raise ValueError("must not contain NaN or an infinite number")
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, (list, tuple)):
            stack.extend(item)
    return value


#: A free-form JSON object that refuses non-finite numbers at any depth, and too much depth.
FiniteJsonObject = Annotated[dict[str, Any], AfterValidator(_refuse_non_finite)]


class ProvisionSessionRequest(BaseModel):
    agent_id: str
    agent_class: str = "default"
    scope: FiniteJsonObject | None = None
    # Bounded: a negative TTL minted an expired token, a huge one overflowed (HTTP 500).
    ttl_hours: JsonInt | None = Field(
        default=None, ge=identity_lifecycle.TTL_HOURS_MIN, le=identity_lifecycle.TTL_HOURS_MAX
    )


class BehavioralSampleRequest(BaseModel):
    agent_id: str
    metric: str
    value: float
    agent_class: str = "default"
    session_id: str | None = None


class OutboundObservationRequest(BaseModel):
    session_id: str
    agent_id: str
    bytes_out: JsonInt
    destination_host: str
    data_type: str | None = None


class MemoryWriteRequest(BaseModel):
    content: str
    agent_id: str | None = None
    session_id: str | None = None
    namespace: str = "default"
    source_tool: str | None = None
    fact_anchors: list[str] | None = None
    centroid_distance: float | None = None


class CssRequest(BaseModel):
    agent_a: str
    agent_b: str
    score: float
    # Sessions of agent_a / agent_b an alarm may isolate. Only the ownership is checked, not
    # that they took part in what was scored.
    session_a: str | None = None
    session_b: str | None = None


class TueRequest(BaseModel):
    agent_id: str
    score: float
    window_size: JsonInt | None = None
    session_id: str | None = None


class InjectionCheckRequest(BaseModel):
    text: str
    agent_id: str | None = None
    session_id: str | None = None


class ScopeCheckRequest(BaseModel):
    session_id: str
    required_tool: str
    # An unknown class is a 422, not a ValueError (HTTP 500) inside the check.
    required_data_class: Literal["public", "internal", "confidential", "restricted"] = "internal"


class ThresholdRequest(BaseModel):
    agent_class: str
    metric: str
    zscore_threshold: float


class ReviewRequest(BaseModel):
    action: str  # "promote" | "reject"
    operator: str = "system"


# --- Background tasks ---

# The last SQLite error class a background worker hit, for GET /health (cleared by the
# worker's next success). /health itself never opens the database (E-4).
_STORE_ERROR: dict[str, str | None] = {"error": None}


async def _expiry_worker() -> None:
    while True:
        try:
            await asyncio.sleep(60)
            identity_lifecycle.expire_old_credentials()
            _STORE_ERROR["error"] = None
        except asyncio.CancelledError:
            return
        except Exception as exc:  # noqa: BLE001
            if isinstance(exc, sqlite3.Error):
                _STORE_ERROR["error"] = type(exc).__name__
            print(f"[expiry-worker] {exc}")


AUDIT_FORWARD_MAX_BACKOFF_SEC = 300.0


def _next_delay(current: float, result: ForwardResult) -> float:
    """Delay before the next forward attempt (REQ-OBS-006).

    Success: the configured interval, or 1 s after a full batch (keep draining).
    Failure: double (floor 1 s so a 0 interval cannot hot-loop), capped at 300 s,
    and never shorter than the receiver's Retry-After (C-3).
    """
    if not result.failed:
        if result.attempted >= Config.AUDIT_FORWARD_BATCH:
            return 1.0
        return float(Config.AUDIT_FORWARD_INTERVAL_SEC)
    doubled = min(max(float(current), 1.0) * 2, AUDIT_FORWARD_MAX_BACKOFF_SEC)
    return max(doubled, float(result.retry_after or 0.0))


PRUNE_INTERVAL_SEC = 3600.0


async def _prune_if_due(next_prune: float) -> float:
    """Run retention when it is due; returns when it is due again (monotonic seconds)."""
    if Config.FORENSIC_DELETE_AFTER_DAYS <= 0 or time.monotonic() < next_prune:
        return next_prune
    more = False
    try:
        more = await asyncio.to_thread(audit.prune_delivered)
    except Exception as exc:  # noqa: BLE001 - a failed prune must not stop forwarding
        print(f"[retention] {type(exc).__name__}: {exc}")
    return time.monotonic() + (0.0 if more else PRUNE_INTERVAL_SEC)


async def _audit_retry_worker() -> None:
    delay = float(Config.AUDIT_FORWARD_INTERVAL_SEC)
    next_prune = 0.0
    while True:
        try:
            await asyncio.sleep(delay)
            # Blocking SQLite + HTTP runs in a worker thread so /health never waits on it.
            result = await asyncio.to_thread(audit.retry_undelivered)
            delay = _next_delay(delay, result)
        except asyncio.CancelledError:
            return
        except Exception as exc:  # noqa: BLE001
            print(f"[audit-retry] {type(exc).__name__}: {exc}")
            delay = min(max(delay, 1.0) * 2, AUDIT_FORWARD_MAX_BACKOFF_SEC)
        try:
            # In this worker, after the mirror repair, so the two never run at once.
            next_prune = await _prune_if_due(next_prune)
        except asyncio.CancelledError:
            return


# --- WebSocket clients (REQ-SEC-015 ≤30s refresh) ---
_ws_clients: set[WebSocket] = set()


async def _broadcast(payload: dict[str, Any]) -> None:
    if not _ws_clients:
        return
    msg = json.dumps(payload, default=str)
    dead: set[WebSocket] = set()
    for ws in list(_ws_clients):
        try:
            await ws.send_text(msg)
        except Exception:
            dead.add(ws)
    _ws_clients.difference_update(dead)


@asynccontextmanager
async def lifespan(app: FastAPI):
    ensure_dirs()
    db.init()
    # Shipped as FORENSIC_RETENTION_DAYS=90 in the 1.0.0 example file, where it did nothing. A leftover
    # line must not start deleting events, so the old name only gets a warning.
    if os.environ.get("FORENSIC_RETENTION_DAYS", "").strip():
        print("[retention] WARNING: FORENSIC_RETENTION_DAYS has no effect and deletes nothing. "
              "To delete old delivered events, set FORENSIC_DELETE_AFTER_DAYS; otherwise remove the line.")
    if Config.FORENSIC_DELETE_AFTER_DAYS > 0 and not audit_forwarder.is_enabled():
        print("[retention] FORENSIC_DELETE_AFTER_DAYS is set but the audit forwarder is off: "
              "undelivered events are never deleted, so new events are kept")
    expiry = asyncio.create_task(_expiry_worker())
    audit_retry = asyncio.create_task(_audit_retry_worker())
    yield
    expiry.cancel()
    audit_retry.cancel()
    await asyncio.gather(expiry, audit_retry, return_exceptions=True)


app = FastAPI(title="Runtime Security & Identity", version=__version__, lifespan=lifespan)


def _finite_json(value: Any) -> Any:
    """Copy ``value`` with each NaN or infinity written as text (``"nan"``, ``"inf"``)."""
    if isinstance(value, float) and not math.isfinite(value):
        return repr(value)
    if isinstance(value, dict):
        return {k: _finite_json(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_finite_json(v) for v in value]
    return value


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
    # FastAPI's default handler echoes each refused input. Python's JSON parser
    # reads NaN, Infinity and 1e400 as non-finite floats, which JSONResponse
    # cannot render, so a non-finite value in any field the model refused
    # answered 500 instead of 422. An input nested too deep for the encoder did the
    # same, so it is not repeated. Same body shape, every input renderable.
    errors = [
        {**e, "input": "(nested too deep to repeat)"} if _too_deep(e.get("input")) else e
        for e in exc.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": _finite_json(jsonable_encoder(errors))})

# Credential-like query parameters never reach uvicorn's access/handshake logs.
install_log_redaction()


# --- Authentication -------------------------------------------------------
#
# Every route below was reachable unauthenticated. This API provisions,
# rotates and revokes the agent credentials this service exists to govern, so
# an anonymous caller could mint itself a session with any scope — defeating
# the control entirely.
#
# Send the token as `Authorization: Bearer <token>` or `X-Security-Token`.
# Unset token => the service refuses everything (fail closed).
SECURITY_ADMIN_TOKEN = os.environ.get("RUNTIME_SECURITY_ADMIN_TOKEN", "")
_PUBLIC_PATHS = {"/health", "/healthz", "/readyz", "/metrics"}
# A browser cannot send the header; app/signin.py gives it a form and a session cookie.
SIGNIN = BrowserSignin("runtime-security", "Runtime Security", "RUNTIME_SECURITY_ADMIN_TOKEN",
                       enabled=signin_enabled())


def _admin_token_ok(presented: str) -> bool:
    # Compare bytes, not str: hmac.compare_digest raises TypeError on a str with
    # non-ASCII characters, which turned a header such as "café" into an HTTP 500
    # with a traceback instead of a 401. "surrogatepass" makes every str encodable.
    if not presented:
        return False
    return hmac.compare_digest(
        presented.encode("utf-8", "surrogatepass"),
        SECURITY_ADMIN_TOKEN.encode("utf-8", "surrogatepass"),
    )


@app.middleware("http")
async def require_admin_token(request: Request, call_next):
    path = request.url.path
    if path in _PUBLIC_PATHS or path.startswith("/static/"):
        return await call_next(request)
    if not SECURITY_ADMIN_TOKEN:
        return JSONResponse(
            {"detail": "RUNTIME_SECURITY_ADMIN_TOKEN is not set; the service refuses requests until it is configured."},
            status_code=503,
        )
    header = request.headers.get("authorization", "")
    presented = (
        header[7:] if header.lower().startswith("bearer ") else ""
    ) or request.headers.get("x-security-token", "")
    if not presented:
        return await SIGNIN.answer(request, os.fsencode(SECURITY_ADMIN_TOKEN), call_next)
    if not _admin_token_ok(presented):
        return JSONResponse({"detail": "Unauthorized"}, status_code=401)
    return await call_next(request)

STATIC_DIR = Path(__file__).parent / "static"
TEMPLATES_DIR = Path(__file__).parent / "templates"
STATIC_DIR.mkdir(parents=True, exist_ok=True)
TEMPLATES_DIR.mkdir(parents=True, exist_ok=True)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


# --- Health / dashboard ---

@app.get("/health")
async def health() -> JSONResponse:
    """health/v1 (app/health_v1.py), from in-memory state only: no database access on the
    health path (E-4). The store is required; the admin token and the audit forwarder are
    optional. The older fields are kept."""
    checks = []
    if _STORE_ERROR["error"]:
        checks.append(health_v1.check("store", "down", _STORE_ERROR["error"]))
    else:
        checks.append(health_v1.check("store", "ok", "no store error seen"))
    checks.append(health_v1.check("api_token", "ok", "configured") if SECURITY_ADMIN_TOKEN else
                  health_v1.check("api_token", "off", "not configured; API routes refuse every request"))
    fwd = dict(audit_forwarder.STATUS)
    if audit_forwarder.disabled_reason() is not None:
        checks.append(health_v1.check("audit_forwarder", "off", "not configured"))
    elif fwd.get("last_error") and (not fwd.get("last_success_at")
                                    or str(fwd.get("last_error_at") or "") > str(fwd["last_success_at"])):
        checks.append(health_v1.check("audit_forwarder", "degraded",
                                      f"last forward failed; {int(fwd.get('pending_last_batch') or 0)} pending"))
    elif fwd.get("last_success_at"):
        checks.append(health_v1.check("audit_forwarder", "ok",
                                      f"last forward ok; {int(fwd.get('pending_last_batch') or 0)} pending"))
    else:
        checks.append(health_v1.check("audit_forwarder", "ok", "no forward yet"))
    body, code = health_v1.document("runtime-security", __version__, checks, extra={
        "service": "runtime-security",
        "components": [
            "behavioral_monitor",
            "identity_lifecycle",
            "memory_integrity",
            "coordination_scorer",
            "threat_detection",
            "guardian_agent",
        ],
        "autonomy": Config.GUARDIAN_AUTONOMY,
        # In-memory only (E-4); no database access on the health path.
        "audit_forwarder": fwd,
    })
    return JSONResponse(body, status_code=code, headers=health_v1.HEADERS)


@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    # Starlette 1.x signature: (request, name, context). The legacy (name, {"request": ...})
    # form was removed and raises TypeError inside jinja2's template cache.
    return templates.TemplateResponse(request, "dashboard.html", {})


# --- Identity Lifecycle (REQ-SEC-003/004/014) ---

@app.post("/api/security/sessions")
async def create_session(req: ProvisionSessionRequest):
    try:
        return identity_lifecycle.provision_session(
            agent_id=req.agent_id,
            agent_class=req.agent_class,
            scope=req.scope,
            ttl_hours=req.ttl_hours,
        )
    except RuntimeError as exc:
        raise HTTPException(503, str(exc))


def _showable(session: dict[str, Any]) -> dict[str, Any]:
    # An older version stored scopes of any depth; the JSON encoder fails on the deepest.
    return {**session, "scope": "(nested too deep to show)"} if _too_deep(session["scope"]) else session


@app.get("/api/security/sessions")
async def list_sessions():
    return {"sessions": [_showable(s) for s in identity_lifecycle.list_active_sessions()]}


@app.post("/api/security/sessions/{session_id}/rotate")
async def rotate_session(
    session_id: str,
    ttl_hours: int | None = Query(
        default=None, ge=identity_lifecycle.TTL_HOURS_MIN, le=identity_lifecycle.TTL_HOURS_MAX
    ),
):
    result = identity_lifecycle.rotate(session_id, ttl_hours=ttl_hours)
    if not result:
        raise HTTPException(404, "session not found")
    return _showable(result)


@app.post("/api/security/sessions/{session_id}/revoke")
async def revoke_session(session_id: str, reason: str = "operator_request"):
    ok = identity_lifecycle.revoke(session_id, reason=reason)
    if not ok:
        raise HTTPException(404, "session not found")
    return {"revoked": True, "session_id": session_id}


@app.post("/api/security/scope/check")
async def scope_check(req: ScopeCheckRequest):
    ok, reason = identity_lifecycle.check_scope(req.session_id, req.required_tool, req.required_data_class)
    if not ok:
        # REQ-SEC-014: scope violations escalate to Guardian as Critical
        sess = next((s for s in identity_lifecycle.list_active_sessions() if s["session_id"] == req.session_id), None)
        if sess:
            threat = threat_detection.detect_privilege_escalation(sess["agent_id"], req.session_id, reason)
            guardian_agent.evaluate(sess["agent_id"], req.session_id, "PRIVILEGE_ESCALATION", "critical", threat["threat_id"])
    return {"allowed": ok, "reason": reason}


def _require_finite(name: str, value: float | None) -> None:
    """400 on NaN or +/-Infinity (JSON accepts both).

    A non-finite score, sample or threshold makes every comparison False, so it
    silently skips isolation or anomaly detection; stored, it crashed the insert
    (NOT NULL, HTTP 500) or poisoned the baseline.
    """
    if value is not None and not math.isfinite(value):
        raise HTTPException(400, f"{name} must be a finite number")


#: ``?limit=`` ranges. Without a lower bound ``limit=-1`` became SQLite
#: ``LIMIT -1`` (no limit, so the documented maximum was bypassed) and a huge
#: negative value overflowed SQLite's INTEGER (HTTP 500).
LIST_LIMIT_MAX = 500
FORENSIC_LIMIT_MAX = 5000
#: ``?hours=`` range on /threats; ``hours=-100000000`` overflowed the date math (500).
THREAT_HOURS_MAX = 720


def _require_range(name: str, value: int, lo: int, hi: int) -> int:
    """400 unless ``lo <= value <= hi`` (an integer query parameter)."""
    if not lo <= value <= hi:
        raise HTTPException(400, f"{name} must be an integer from {lo} to {hi}")
    return value


# --- Behavioral Monitor (REQ-SEC-001/002/013) ---

@app.post("/api/security/behavioral/sample")
async def behavioral_sample(req: BehavioralSampleRequest):
    _require_finite("value", req.value)
    _require_own_session("session_id", req.session_id, req.agent_id)
    # Read before the sample is stored: inside its own baseline a burst hides itself.
    usual_rate = (
        behavioral_monitor.settled_mean(req.agent_id, req.metric)
        if req.metric == behavioral_monitor.TOOL_CALL_METRIC
        else None
    )
    try:
        # Also refuses |value| > MAX_SAMPLE_MAGNITUDE, whose variance would overflow.
        behavioral_monitor.record_sample(req.agent_id, req.metric, req.value)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None
    eval_ = behavioral_monitor.evaluate_sample(
        req.agent_id, req.metric, req.value, req.agent_class, req.session_id
    )
    if eval_.get("anomaly"):
        guardian_agent.evaluate(req.agent_id, req.session_id, "BEHAVIORAL_ANOMALY", eval_["severity"])
    if usual_rate is not None:
        abuse = threat_detection.detect_tool_abuse(req.agent_id, req.session_id, req.value, usual_rate)
        if abuse:
            guardian_agent.evaluate(
                req.agent_id, req.session_id, "TOOL_ABUSE", abuse["severity"], abuse["threat_id"]
            )
            eval_["tool_abuse"] = abuse
    return eval_


@app.post("/api/security/behavioral/threshold")
async def update_threshold(req: ThresholdRequest):
    _require_finite("zscore_threshold", req.zscore_threshold)
    behavioral_monitor.upsert_threshold(req.agent_class, req.metric, req.zscore_threshold)
    return {"updated": True, "agent_class": req.agent_class, "metric": req.metric}


@app.get("/api/security/behavioral/baselines")
async def list_baselines(agent_id: str | None = None):
    return {"baselines": behavioral_monitor.list_baselines(agent_id)}


@app.post("/api/security/behavioral/outbound")
async def outbound_observation(req: OutboundObservationRequest):
    try:
        # Refuses bytes_out outside 0..MAX_BYTES_OUT before anything is stored.
        result = behavioral_monitor.detect_volume_spike(
            req.session_id, req.agent_id, req.bytes_out, req.destination_host, req.data_type
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None
    if result.get("severity") == "critical":
        guardian_agent.evaluate(req.agent_id, req.session_id, "DATA_EXFILTRATION", "critical")
    elif result.get("severity") == "high":
        guardian_agent.evaluate(req.agent_id, req.session_id, "DATA_EXFILTRATION", "high")
    return result


# --- Memory Integrity (REQ-SEC-005/006/007/012) ---

@app.post("/api/security/memory/check")
async def memory_check(req: MemoryWriteRequest):
    _require_finite("centroid_distance", req.centroid_distance)
    result = memory_integrity.evaluate_write(
        req.content,
        req.agent_id,
        req.session_id,
        req.namespace,
        req.source_tool,
        req.fact_anchors,
        req.centroid_distance,
    )
    poisoning = threat_detection.detect_memory_poisoning(
        result["write_id"], req.agent_id, req.session_id, result
    )
    if poisoning:
        # agent_id is optional here but guardian_actions.agent_id is NOT NULL: a missing
        # id failed the insert (HTTP 500) and the escalation was lost.
        guardian_agent.evaluate(
            req.agent_id or "unknown",
            req.session_id,
            "MEMORY_POISONING",
            poisoning["severity"],
            poisoning["threat_id"],
        )
    return result


@app.get("/api/security/quarantine")
async def list_quarantined(limit: int = Query(default=100)):
    _require_range("limit", limit, 1, LIST_LIMIT_MAX)
    return {"quarantine_count": memory_integrity.quarantine_count(), "items": memory_integrity.list_quarantined(limit)}


@app.post("/api/security/quarantine/{write_id}/review")
async def review_quarantined(write_id: str, req: ReviewRequest):
    result = memory_integrity.review_quarantined(write_id, req.action, req.operator)
    if not result["success"]:
        raise HTTPException(400, result["reason"])
    return result


# --- Coordination Scorer (REQ-SEC-008/009) ---

def _require_own_session(name: str, session_id: str | None, agent_id: str) -> None:
    """400 unless the session, if given, was issued to this agent.

    The alarm can suspend the session, so a wrong id must not reach another agent's.
    """
    if session_id is not None and identity_lifecycle.session_agent(session_id) != agent_id:
        raise HTTPException(400, f"{name} is not a session of the agent it is given for")


@app.post("/api/security/coordination/css")
async def coordination_css(req: CssRequest):
    _require_finite("score", req.score)
    _require_own_session("session_a", req.session_a, req.agent_a)
    _require_own_session("session_b", req.session_b, req.agent_b)
    res = coordination_scorer.record_css(req.agent_a, req.agent_b, req.score, req.session_a, req.session_b)
    if res.get("action") == "isolate":
        guardian_agent.evaluate(req.agent_a, req.session_a, "COORDINATION_FAILURE", "critical")
        guardian_agent.evaluate(req.agent_b, req.session_b, "COORDINATION_FAILURE", "critical")
    elif res.get("action") == "review":
        guardian_agent.evaluate(req.agent_a, req.session_a, "COORDINATION_DEGRADED", "warning")
    return res


@app.post("/api/security/coordination/tue")
async def coordination_tue(req: TueRequest):
    _require_finite("score", req.score)
    _require_own_session("session_id", req.session_id, req.agent_id)
    try:
        # Refuses window_size outside 1..MAX_WINDOW_SIZE before anything is stored.
        res = coordination_scorer.record_tue(req.agent_id, req.score, req.window_size, req.session_id)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None
    if res.get("flagged"):
        guardian_agent.evaluate(req.agent_id, req.session_id, "TUE_DEGRADED", "warning")
    return res


@app.get("/api/security/scores/{agent_id}")
async def get_scores(agent_id: str):
    return {
        "agent_id": agent_id,
        "css_recent": coordination_scorer.trends(agent_id, "css", 50),
        "tue_recent": coordination_scorer.trends(agent_id, "tue", 50),
        "baselines": behavioral_monitor.list_baselines(agent_id),
    }


# --- Threat Detection (REQ-SEC-011) ---

@app.post("/api/security/threats/check")
async def threats_check(req: InjectionCheckRequest):
    result = threat_detection.detect_prompt_injection(req.text, req.agent_id, req.session_id)
    if result.get("block"):
        guardian_agent.evaluate(
            req.agent_id or "unknown",
            req.session_id,
            "PROMPT_INJECTION",
            result.get("severity", "high"),
            result.get("threat_id"),
        )
    return result


@app.get("/api/security/threats")
async def list_threats(limit: int = Query(default=100), hours: int = Query(default=24)):
    _require_range("limit", limit, 1, LIST_LIMIT_MAX)
    _require_range("hours", hours, 1, THREAT_HOURS_MAX)
    return {"threats": threat_detection.list_recent_threats(limit, hours)}


# --- Guardian (REQ-SEC-010) ---

@app.get("/api/security/guardian/actions")
async def guardian_actions(agent_id: str | None = None, limit: int = Query(default=100)):
    _require_range("limit", limit, 1, LIST_LIMIT_MAX)
    return {"actions": guardian_agent.history(agent_id, limit)}


# --- Forensic & Compliance (REQ-SEC-017/018) ---

@app.get("/api/security/forensic/session/{session_id}")
async def forensic_session(session_id: str, since: str | None = None):
    return {"session_id": session_id, "events": audit.replay_session(session_id, since)}


@app.get("/api/security/forensic/agent/{agent_id}")
async def forensic_agent(agent_id: str, since: str | None = None, limit: int = Query(default=1000)):
    _require_range("limit", limit, 1, FORENSIC_LIMIT_MAX)
    return {"agent_id": agent_id, "events": audit.replay_agent(agent_id, since, limit)}


@app.post("/api/security/compliance/soc2")
async def compliance_soc2(period_start: str, period_end: str, fmt: str = "json", operator_id: str = "system"):
    if fmt not in ("json", "txt"):
        raise HTTPException(400, "fmt must be json or txt")
    try:
        period_start, period_end = compliance.parse_period(period_start, period_end)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None
    return compliance.generate_soc2_report(period_start, period_end, fmt, operator_id)


@app.get("/api/security/compliance/reports")
async def compliance_reports():
    return {"reports": compliance.list_reports()}


# --- WebSocket (REQ-SEC-015) ---

BEARER_SUBPROTOCOL = "bearer"


def _subprotocol_token(ws: WebSocket) -> str:
    """Token offered as ``Sec-WebSocket-Protocol: bearer, <token>``.

    Browsers cannot set headers on a WebSocket, but they can offer subprotocols:
    ``new WebSocket(url, ["bearer", token])``. Unlike a ``?token=`` query parameter,
    the subprotocol header is not written to the server's access log.
    """
    offered = ws.scope.get("subprotocols") or []
    if len(offered) == 2 and offered[0].lower() == BEARER_SUBPROTOCOL:
        return offered[1]
    return ""


@app.websocket("/api/security/ws")
async def ws_endpoint(ws: WebSocket):
    # HTTP middleware does not run for websocket handshakes, so the token is
    # checked here. This stream carries live security telemetry.
    # A `?token=` query parameter is deliberately NOT accepted: query strings are
    # written to access logs (uvicorn's included), which would leak the admin token.
    if not SECURITY_ADMIN_TOKEN:
        await ws.close(code=1011, reason="RUNTIME_SECURITY_ADMIN_TOKEN not configured")
        return
    authorization = ws.headers.get("authorization", "")
    presented = (
        ws.headers.get("x-security-token")
        or (authorization[7:] if authorization.lower().startswith("bearer ") else "")
        or _subprotocol_token(ws)
    )
    by_session = not presented and SIGNIN.socket_ok(ws, os.fsencode(SECURITY_ADMIN_TOKEN))
    if not by_session and not _admin_token_ok(presented):
        await ws.close(code=1008, reason="Unauthorized")
        return
    # A client that offered ["bearer", token] must get "bearer" back, or the
    # browser drops the connection.
    await ws.accept(subprotocol=BEARER_SUBPROTOCOL if _subprotocol_token(ws) else None)
    _ws_clients.add(ws)
    if by_session:
        try:
            await SIGNIN.hold(ws, os.fsencode(SECURITY_ADMIN_TOKEN))
        finally:
            _ws_clients.discard(ws)
        return
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        _ws_clients.discard(ws)


# --- Aggregate dashboard data ---

@app.get("/api/security/dashboard")
async def dashboard_data():
    sessions = identity_lifecycle.list_active_sessions()
    threats = threat_detection.list_recent_threats(50, 24)
    quarantined = memory_integrity.list_quarantined(20)
    actions = guardian_agent.history(None, 50)
    return {
        "active_sessions": len(sessions),
        "sessions_sample": [_showable(s) for s in sessions[:25]],
        "recent_threats_24h": threats,
        "quarantine_count": memory_integrity.quarantine_count(),
        "quarantine_sample": quarantined,
        "guardian_actions_recent": actions,
        "autonomy_level": Config.GUARDIAN_AUTONOMY,
        "refresh_interval_sec": Config.DASHBOARD_REFRESH_SEC,
    }
