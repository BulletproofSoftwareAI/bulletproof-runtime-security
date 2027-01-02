# How to use

This service exposes a JSON API under `/api/security/*` on port **8093**, an
authenticated WebSocket that sends no messages in this release, and an HTML dashboard
at `/` that polls the JSON API every 30 s. All request/response bodies are
JSON. Endpoints below are grouped by component; the FastAPI source of truth is
`app/main.py`.

Interactive API docs are available at <http://localhost:8093/docs> (FastAPI
Swagger UI) — like every non-public route, they require the admin token.

## Authentication

Every route except `/health` (and `/healthz`, `/readyz`, `/metrics` if added) and
`/static/*` requires the admin token configured in `RUNTIME_SECURITY_ADMIN_TOKEN`:

| Situation | Response |
|-----------|----------|
| `RUNTIME_SECURITY_ADMIN_TOKEN` unset on the server | **503** for every protected route (fail closed) |
| Token missing or wrong | **401** `{"detail": "Unauthorized"}`; a browser without a token gets 401 with the sign-in form |
| Token correct | the route's normal response |

Send it as either header:

```bash
curl -s -H "Authorization: Bearer $RUNTIME_SECURITY_ADMIN_TOKEN" http://localhost:8093/api/security/sessions
curl -s -H "X-Security-Token: $RUNTIME_SECURITY_ADMIN_TOKEN"     http://localhost:8093/api/security/sessions
```

The WebSocket (`/api/security/ws`) accepts the same headers. A browser cannot set
headers on a WebSocket, so it can offer the token as a subprotocol instead, and the
server answers with the `bearer` subprotocol:

```js
const ws = new WebSocket("wss://security.example.com/api/security/ws", ["bearer", token]);
```

The token must then contain only URL-safe characters (`secrets.token_urlsafe(32)`
produces such tokens). A `?token=` query parameter is **not** accepted: query strings are
written to access logs, so the token would leak there. As a second line of defence the
service redacts credential-like query parameters (`token`, `access_token`, `api_key`,
`key`, `secret`, `password`) from uvicorn's access and handshake logs. Without a valid
token the socket closes with code 1008 (1011 if the server has no token configured). The HTML
dashboard at `/` is protected too; a browser [signs in with a form](#sign-in-with-a-browser).

FastAPI's documentation routes need the token as well: `/openapi.json`, `/docs`,
`/docs/oauth2-redirect` and `/redoc` answer 401 without it (503 when the server has no
token). The OpenAPI schema maps every control endpoint, so it is deliberately not public.
Fetch it with the header (`curl -H "X-Security-Token: ..." .../openapi.json`) or open
`/docs` in a signed-in browser.

All `curl` examples below omit the header for brevity; add it to every call.

Integer parameters have the ranges given below (`?limit=`, `?hours=`, `bytes_out`,
`window_size`). A value outside its range is a 400 naming the parameter, and nothing is
recorded; `ttl_hours` alone answers 422. A value for an integer body field (`bytes_out`,
`window_size`, `ttl_hours`) that is not a whole number (`1.5`, `"abc"`, `true` / `false`,
or a non-finite number: `NaN`, `Infinity`, `-Infinity`, `1e400`) is a 422, and nothing is
recorded; `1.0` and `"5"` are read as 1 and 5. A non-finite number in a float field is a
400 (see [Behavioral monitor](#behavioral-monitor)). A non-finite number anywhere in a
session `scope`, at any depth, is a 422, and no session is created. In every 422 a
non-finite input is written as text (`"nan"`, `"inf"`, `"-inf"`), so the body is strict
JSON.

### Sign-in with a browser

Open `http://localhost:8093/` and the service shows a form. Enter the value of `RUNTIME_SECURITY_ADMIN_TOKEN`. The browser then
holds a session cookie, and a **Sign out** button appears on the page. Scripts keep sending the
token in a header; nothing changes for them.

What holds for a session:

- It opens what its token opens, for 12 hours at most. It ends at sign-out, when the token
  changes and when the service restarts (sessions are kept in memory; run one worker process).
  At most 200 sessions exist; the oldest goes first.
- The cookie `bp_runtime_security_session` is `HttpOnly` and `SameSite=Lax`, and `Secure` when the page is served over
  HTTPS. It holds a random value, not the token.
- A `POST`, `PUT`, `PATCH` or `DELETE` with the cookie needs proof that a page of this service sent
  it (`Sec-Fetch-Site: same-origin`, or an `Origin` equal to `Host`). Otherwise the answer is 403.
- Five wrong tokens from one address within five minutes: the form answers 429 until the time is
  up, also for the right token.
- The WebSocket accepts the cookie only from the service's own page, and closes at most five seconds
  after the session ends.

`BROWSER_SIGNIN=0` switches the form and the cookie off. They are also off inside the
bulletproofsoftware suite (it sets `BP_SERVICE`), which has its own sign-in.

What this does not cover:

- There is one shared token, so there are no personal accounts and no record of who signed in.
- Over plain HTTP the token and the cookie can be read on the network. Use HTTPS for anything but
  loopback. A proxy should pass `Host` on unchanged and set `X-Forwarded-Proto`.
- Wrong tokens in a **header** are not limited. Use a long random token.
- Behind a proxy, and usually in Docker, all people arrive from one address, so they share the limit
  on wrong tokens.
- The limit uses the address that uvicorn reports. Where uvicorn trusts `X-Forwarded-For` (by default
  from loopback; see `--forwarded-allow-ips`), a sender there can name a new address for each try and
  so avoid the limit. It remembers 1024 addresses; then the oldest goes.
- A browser sends cookies to every port of a host name. Another service on the same host name
  can receive this cookie.
- The API pages `/docs` and `/redoc` load a script from a public CDN without an integrity check. Opened
  while you are signed in, that script can do what the admin token can.

## Service

| Method | Path | Purpose |
|--------|------|---------|
| `GET` | `/health` | Public health in the suite's [health/v1](https://github.com/BulletproofSoftwareAI/bulletproof-marketplace/blob/main/contracts/health-v1.md) shape: `contract`, `name`, `version`, `status` (`ok`/`degraded`/`down`) and `checks`: `store` (required; `down` and HTTP 503 after a background SQLite error, until the worker's next success), `api_token` (`off` while `RUNTIME_SECURITY_ADMIN_TOKEN` is unset, so every other route answers 503) and `audit_forwarder` (`off` unless configured, `degraded` after a failed forward). From in-memory state only. The older component list, autonomy level and `audit_forwarder` block are kept. |
| `GET` | `/` | HTML dashboard (polls `/api/security/dashboard` every 30 s). |
| `GET`, `POST` | `/signin` | Sign-in form for a browser. No token. |
| `POST` | `/signout` | End the browser session. |
| `GET` | `/api/security/dashboard` | Aggregated dashboard JSON (active sessions, recent threats, quarantine, guardian actions, autonomy, `refresh_interval_sec` from `DASHBOARD_REFRESH_SEC`, which the bundled page does not use). |
| `WS` | `/api/security/ws` | Authenticated connection only: the server sends no messages in this release (no push). The dashboard reloads the page if it drops. |

## Identity lifecycle

| Method | Path | Purpose |
|--------|------|---------|
| `POST` | `/api/security/sessions` | Provision a session. Body: `agent_id`, `agent_class`, `scope`, `ttl_hours` (1-720, else 422; omitted = `CREDENTIAL_TTL_HOURS_DEFAULT`). Returns `session_id`, `token` (returned once), `expires_at`, `scope`. Requires `RUNTIME_SECURITY_JWT_SECRET` (else 503). |
| `GET` | `/api/security/sessions` | List active (non-revoked) sessions. |
| `POST` | `/api/security/sessions/{session_id}/rotate` | Issue a new credential with the same scope and revoke the old one at once (optional `ttl_hours` query param, 1-720). |
| `POST` | `/api/security/sessions/{session_id}/revoke` | Revoke a session immediately (`reason` query param). |
| `POST` | `/api/security/scope/check` | Enforce scope for a tool/data-class. Body: `session_id`, `required_tool`, `required_data_class` (`public` \| `internal` \| `confidential` \| `restricted`, else 422). A session whose stored `data_classification` is not one of these is denied. A violation escalates to the guardian as **critical** (privilege escalation). |

### Example: provision, then scope-check

```bash
# Provision
curl -s -X POST http://localhost:8093/api/security/sessions \
  -H 'Content-Type: application/json' \
  -d '{"agent_id":"agent-42","agent_class":"research","scope":{"tools":["search"],"data_classification":"internal"},"ttl_hours":8}'

# Scope check (out-of-scope tool -> allowed:false + critical escalation)
curl -s -X POST http://localhost:8093/api/security/scope/check \
  -H 'Content-Type: application/json' \
  -d '{"session_id":"<from above>","required_tool":"delete_prod_db","required_data_class":"restricted"}'
```

## Behavioral monitor

Numeric scores and samples (`value` here, `centroid_distance` under memory integrity, `score` under the coordination scorer, and `zscore_threshold`) must be finite: JSON `NaN`, `Infinity` or `-Infinity` is a 400. A sample `value` must also lie between `-1e15` and `1e15`; a larger magnitude would overflow the running baseline statistics, so it is a 400 and is not recorded. A stored baseline whose statistics are not finite (possible only in a database written before 2.0.4) is logged as a warning and re-seeded from the next sample, so that agent and metric start a new warm-up; `GET /api/security/behavioral/baselines` lists such a row with `invalid: true` and `null` statistics.

> **One in-bound sample can widen a baseline.** The baseline is a running mean and standard deviation over every sample, so one extreme sample inside the bound (for example `1e15` after samples of 10 to 12) is itself flagged, but it then widens the deviation so far that later anomalies for that agent and metric score near zero: in a measurement, `1e9` was not flagged even 200 normal samples later, because the effect shrinks only as 1/n. The sample bound prevents overflow, not this. To reset the baseline, delete its row with `DELETE FROM baselines WHERE agent_id = ? AND metric = ?` against `SQLITE_PATH` (see ADMINISTRATOR.md); the next sample for that agent and metric starts a new warm-up of `BASELINE_MIN_SESSIONS` samples.

| Method | Path | Purpose |
|--------|------|---------|
| `POST` | `/api/security/behavioral/sample` | Record a metric sample and evaluate it. Body: `agent_id`, `metric`, `value`, `agent_class`, `session_id`. A z-score anomaly escalates to the guardian with the severity returned in `severity`: `warning` from the threshold up to 1.5 times it, `critical` from there (`info` when there is no anomaly). Until `BASELINE_MIN_SESSIONS` samples exist, returns `active:false` with `samples_needed`. |
| `POST` | `/api/security/behavioral/threshold` | Set a per-class, per-metric z-score threshold. Body: `agent_class`, `metric`, `zscore_threshold` (a finite number; `NaN` or `Infinity` is a 400). |
| `GET` | `/api/security/behavioral/baselines` | List baselines (optionally `?agent_id=`). |
| `POST` | `/api/security/behavioral/outbound` | Record an outbound observation. Body: `session_id`, `agent_id`, `bytes_out` (an integer from 0 to `1000000000000000`, 1 PB; outside that range is a 400 and nothing is recorded), `destination_host`, `data_type`. The volume check compares `bytes_out` with the agent's last 24 hours of observations, so one very large in-range observation can hide smaller later spikes until it is 24 hours old. New host outside the allowlist → **critical**; volume spike beyond `DATA_EXFIL_VOLUME_SIGMA` → **high**; both escalate to the guardian as data exfiltration. |

Default tracked metrics include `file_access_per_min`, `tool_calls_per_min`,
`tokens_per_min`, `api_calls_per_min`.

A `tool_calls_per_min` sample is also checked for **tool abuse**: once the baseline has
`BASELINE_MIN_SESSIONS` samples, a rate of at least 5 times the agent's mean before this
sample is a `high` threat and from 10 times a `critical` one. Rates below
`TOOL_ABUSE_MIN_RATE` (20 calls a minute) never count. It is listed under
`/api/security/threats` as `TOOL_ABUSE`, escalates to the guardian in addition to a z-score
anomaly, and the answer carries `tool_abuse` with `threat_id`, `severity` and `ratio`. Send
`session_id` so that the guardian can act on the session.

For every metric, a `session_id` that is not a session of `agent_id` is a 400 and nothing
is recorded.

## Memory integrity

| Method | Path | Purpose |
|--------|------|---------|
| `POST` | `/api/security/memory/check` | Evaluate a memory write through the 4-stage pipeline. Body: `content`, `agent_id`, `session_id`, `namespace`, `source_tool`, `fact_anchors`, `centroid_distance`. Returns a `decision` of `commit`, `quarantine`, or `reject`. Non-commit decisions raise a memory-poisoning threat and escalate to the guardian. `agent_id` is optional; when it is missing, the guardian action is recorded under the agent id `unknown`. |
| `GET` | `/api/security/quarantine` | List quarantined writes (`?limit=` 1-500, default 100) + count. |
| `POST` | `/api/security/quarantine/{write_id}/review` | Operator decision. Body: `action` = `promote` or `reject`, `operator`. |

## Coordination scorer

| Method | Path | Purpose |
|--------|------|---------|
| `POST` | `/api/security/coordination/css` | Record a Component Synergy Score for a pair. Body: `agent_a`, `agent_b`, `score`, and optionally `session_a`, `session_b`. Below `CSS_ISOLATION_THRESHOLD` → `action: isolate` and a critical guardian escalation for both agents; below `CSS_REVIEW_THRESHOLD` → review (warning). Under `fully_autonomous` a critical escalation suspends the sessions given; without them the guardian records its decision but isolates nothing. A session that was not issued to its agent is a 400 and nothing is recorded; whether it took part in what was scored is not checked. |
| `POST` | `/api/security/coordination/tue` | Record a Tool Utilization Efficacy score. Body: `agent_id`, `score`, `window_size` (optional, 1-1000000 tool calls; omitted = `TUE_WINDOW_SIZE`; outside that range is a 400 and nothing is recorded), `session_id` (optional; recorded with the alarm, which never suspends; not a session of the agent is a 400). Flagged when below `TUE_DEGRADED_THRESHOLD` for `TUE_DEGRADED_WINDOWS` consecutive windows. |
| `GET` | `/api/security/scores/{agent_id}` | Recent CSS + TUE trends and baselines for an agent. |

## Threat detection

| Method | Path | Purpose |
|--------|------|---------|
| `POST` | `/api/security/threats/check` | Prompt-injection check. Body: `text`, `agent_id`, `session_id`. Signature match → `block:true` + threat id; escalates to the guardian (`high`, or `critical` on multiple signatures). |
| `GET` | `/api/security/threats` | Recent threats (`?limit=` 1-500, default 100; `?hours=` 1-720, default 24). |

## Guardian

| Method | Path | Purpose |
|--------|------|---------|
| `GET` | `/api/security/guardian/actions` | Guardian action history (`?agent_id=`, `?limit=` 1-500, default 100). |

Guardian actions are driven by a decision matrix keyed on `(severity,
threat_type)` and gated by the configured autonomy level (see
[OVERVIEW](OVERVIEW.md#guardian-autonomy-levels)). An action that needs a session but
had none, or whose state change was refused, is listed as `not_executed:<action>`.
`operator_notified` is always 0: the service sends no notifications.

## Forensic & compliance

| Method | Path | Purpose |
|--------|------|---------|
| `GET` | `/api/security/forensic/session/{session_id}` | Replay a session's event timeline (`?since=`). |
| `GET` | `/api/security/forensic/agent/{agent_id}` | Replay an agent's events (`?since=`, `?limit=` 1-5000, default 1000). |
| `POST` | `/api/security/compliance/soc2` | Generate a SOC 2 Type II evidence report. Query: `period_start`, `period_end`, each either `YYYY-MM-DD` or a date and time with `Z` or a `±HH:MM` offset (minutes `00`-`59`; `+05:60` is a 400), like `2026-11-30T12:00:00+00:00` (converted to UTC). A date-only start begins at 00:00 UTC and a date-only end covers that whole UTC day. Any other form (surrounding whitespace, no offset, a space instead of `T`), or a start after the end, is a 400 and no report is written. `fmt` (`json`\|`txt`), `operator_id`. Reports are not signed (`signed` is 0). |
| `GET` | `/api/security/compliance/reports` | List generated compliance reports. |

The SOC 2 report counts forensic events, guardian actions, and threats for the
period and lists the controls `CC6.1, CC6.3, CC6.7, CC7.1, CC7.2, CC7.3, CC9.1`.
It does not link single events to controls.

---

Apache-2.0 © 2026 bulletproofsoftware-ai. See [LICENSE](../LICENSE) and [NOTICE](../NOTICE).
