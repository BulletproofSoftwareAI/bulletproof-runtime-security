# Executive Briefing: bulletproof-runtime-security 2.0.9

This document describes bulletproof-runtime-security 2.0.9 in Bulletproof suite v1.0.0, released 2026-11-28, public at github.com/BulletproofSoftwareAI/bulletproof-runtime-security, open for anyone to install.

---

## Executive Summary

**bulletproof-runtime-security** is a single Python 3.12 FastAPI service (listening on port 8093) published by Bulletproof Software under the Apache-2.0 license. It provides runtime monitoring, threat detection, and SOC 2-style evidence generation for AI agents. The application manages agent identity lifecycles, monitors and baselines behavioral metrics, detects security threats (including prompt injections and data exfiltration), verifies memory integrity, scores multi-agent coordination, and maintains an append-only forensic audit log. 

Fronting the platform is an automated guardian agent operating under a configured autonomy policy (`advisory`, `semi_autonomous`, or `fully_autonomous`). In version 2.0.9, severe behavioral anomalies (`|z| >= 1.5 * threshold`) trigger direct session suspensions when running under full autonomy. Control endpoints require mandatory bearer token authentication via `RUNTIME_SECURITY_ADMIN_TOKEN`, failing closed with HTTP 503 if the token is unconfigured on the server. The application persists state locally using SQLite databases and supports an optional HTTP forwarder to transmit HMAC-signed audit events to an external ingest service.

---

## Detailed System Analysis

### 1. System Architecture and Core Purpose (What It Is)

The application monitors AI agent operations at runtime and generates structured forensic evidence required for security governance programs. It exposes a RESTful JSON API under `/api/security/*`, an authenticated WebSocket endpoint at `/api/security/ws` (which maintains connection state without server push messages), and an HTML dashboard served at `/` that polls the aggregate dashboard API every 30 seconds.

The system comprises six core functional components operating alongside an audit event bus, a SOC 2 compliance reporting module, and SQLite database storage:

*   **Identity Lifecycle**: Issues and revokes short-lived JWT credentials, holding stored hashes of tokens to validate active agent sessions.
*   **Behavioral Monitor**: Tracks operational metrics, generates per-agent baseline statistics (mean, standard deviation, p95), flags z-score anomalies, and detects outbound data exfiltration volume spikes or unauthorized host connections.
*   **Threat Detection**: Scans inputs for prompt injections via normalized pattern matching, detects memory poisoning attempts, and identifies privilege escalation through scope checks.
*   **Memory Integrity**: Evaluates agent memory writes through a four-stage verification pipeline, quarantining or rejecting anomalous records.
*   **Coordination Scorer**: Evaluates multi-agent Component Synergy Scores (CSS) and individual Tool Utilization Efficacy (TUE) to detect degradation or multi-agent collusion risks.
*   **Guardian Agent**: Evaluates security escalations across components against a central decision matrix, executing or recommending operational containment actions based on the configured autonomy level.

---

### 2. Operational Mechanics and Component Capabilities (How It Works)

#### Identity Lifecycle & Scope Enforcement
Agents request sessions via `POST /api/security/sessions`, specifying `agent_id`, `agent_class`, `scope`, and optional `ttl_hours` (bounded from 1 to 720 hours; defaults to `CREDENTIAL_TTL_HOURS_DEFAULT`). If `RUNTIME_SECURITY_JWT_SECRET` is unset, credential generation returns HTTP 503. Session states transition through provisioned, authorized, suspended, and revoked phases. Rotation (`POST /api/security/sessions/{session_id}/rotate`) issues a fresh credential with identical scope while revoking the former token immediately.

Tool access and data classifications (`public`, `internal`, `confidential`, `restricted`) are validated via `POST /api/security/scope/check`. Out-of-scope access attempts escalate to the guardian agent as a critical privilege escalation threat. Tokens are reusable until expiration or revocation; individual token nonces are not checked and no dedicated endpoint verifies agent tokens directly.

#### Behavioral Monitoring & Data Exfiltration
Behavioral metrics (such as `file_access_per_min`, `tool_calls_per_min`, `tokens_per_min`, and `api_calls_per_min`) are ingested via `POST /api/security/behavioral/sample`. Baselines are calculated using Welford-style running updates. Evaluation begins after accumulating `BASELINE_MIN_SESSIONS` (default 10). Per-class and per-metric z-score thresholds can be customized via `POST /api/security/behavioral/threshold`, overriding `DEFAULT_ANOMALY_ZSCORE` (default 2.5).

Outbound network observations are logged via `POST /api/security/behavioral/outbound`. Exfiltration checks operate on two rules:
1.  **Destination Check**: Outbound connections to hosts not listed in `OUTBOUND_HOST_ALLOWLIST` trigger a critical data exfiltration threat event.
2.  **Volume Spike Check**: Payload volumes (`bytes_out`) are evaluated against the prior 24 hours of observations for that agent. Spikes exceeding `DATA_EXFIL_VOLUME_SIGMA` (default 3.0) trigger a high-severity exfiltration event.

#### Prompt Injection & Threat Detection
Inputs submitted to `POST /api/security/threats/check` are evaluated against base64-encoded signature patterns. To restrict evasion techniques, inputs undergo NFKC normalization and invisible character removal. Searches are executed across two variations: one preserving line breaks and one collapsing consecutive whitespace. The detection patterns accept variable whitespace between words, up to three intervening determiners, expanded instruction terminology, and turn markers after blank lines. Signature matches flag the payload, returning `block: true` and escalating to the guardian agent.

#### Memory Integrity Pipeline
Memory writes evaluated at `POST /api/security/memory/check` pass through four sequential stages: semantic consistency, fact verification, provenance check, and anomaly scoring based on `MEMORY_ANOMALY_THRESHOLD_SIGMA` (default 4.5). If an `agent_id` is omitted in the request, the guardian records the decision under the agent identifier `unknown`. Non-commit decisions quarantine or reject the write and escalate a memory-poisoning threat to the guardian. Quarantined records can be reviewed by operators via `POST /api/security/quarantine/{write_id}/review` to promote or reject them.

#### Multi-Agent Coordination Scoring
Component Synergy Scores for agent pairs are ingested via `POST /api/security/coordination/css`. Scores falling below `CSS_ISOLATION_THRESHOLD` (default 0.2) trigger a critical isolation breach escalation for both agents, while scores below `CSS_REVIEW_THRESHOLD` (default 0.4) trigger a review warning. Tool Utilization Efficacy is ingested via `POST /api/security/coordination/tue` over a window size defined by `TUE_WINDOW_SIZE` (default 50 tool calls). TUE is flagged as degraded when scores remain below `TUE_DEGRADED_THRESHOLD` (default 0.35) for `TUE_DEGRADED_WINDOWS` (default 3) consecutive evaluation windows.

#### Audit Trail, Replay, and SOC 2 Reporting
All component events write to a local primary table (`forensic_events`) in SQLite (`SQLITE_PATH`) and mirror to an internal audit bus database (`AUDIT_DB_PATH`). Event histories can be replayed chronologically by session or agent identifier. The compliance module generates SOC 2 Type II evidence reports via `POST /api/security/compliance/soc2` for specified UTC time windows, mapping recorded events to Trust Services Criteria controls CC6.1, CC6.3, CC6.7, CC7.1, CC7.2, CC7.3, and CC9.1.

---

### 3. Design Properties, Safety Controls, and System Limits

#### Guardian Autonomy Mechanics
The execution of containment actions is governed by `GUARDIAN_AUTONOMY`:

*   **`advisory`** (default): Every escalation is logged to `guardian_actions`; containment actions require manual operator intervention.
*   **`semi_autonomous`**: Low-impact actions (`observe`, `warn`, `throttle`) execute automatically. High-impact containment actions (`suspend`, `isolate`, `block_session`) are recorded as recommendations for operator action.
*   **`fully_autonomous`**: Decision matrix containment actions execute automatically against active sessions (`suspend` and `isolate` transition sessions to `SUSPEND`; `block_session` revokes the credential).

If a request lacks a `session_id` (such as coordination route breaches) or targets an already revoked session, the guardian records the outcome as `not_executed:<action>` with `executed: false`. `GUARDIAN_AUTONOMY` must match one of the three lowercase strings exactly; invalid inputs halt application startup.

#### Input Validation and Numeric Boundaries
The service enforces strict type and range boundaries to prevent service crashes and baseline corruption:

*   **Non-Finite Values**: JSON values of `NaN`, `Infinity`, `-Infinity`, or overflowing numbers in float fields (such as sample magnitude, centroid distance, or scores) return HTTP 400. In integer fields (`bytes_out`, `window_size`, `ttl_hours`), non-finite numbers or boolean values (`true`/`false`) return HTTP 422 with validation errors rendered as strict JSON strings (`"nan"`, `"inf"`, `"-inf"`). Non-finite numbers in session scope dictionaries return HTTP 422 and prevent session creation. Decimal environment settings must be finite numbers or the service halts on startup.
*   **Sample Magnitudes**: Behavioral sample values must remain within the range of `-1e15` to `1e15`. Magnitudes exceeding this bound return HTTP 400.
*   **Outbound Byte Quantities**: `bytes_out` must be an integer between `0` and `1,000,000,000,000,000` (1 PB). Values outside this range return HTTP 400.
*   **Query Pagination Limits**: Query parameter limits for quarantine list, threats, and guardian actions are bounded between `1` and `500`. Forensic replay limits are bounded between `1` and `5000`. Historical query windows (`hours`) are bounded between `1` and `720`. Parameter values outside these bounds return HTTP 400.
*   **Nested Structure Depth**: Request bodies nested deeper than approximately 990 levels trigger a recursion error in the JSON encoder, returning HTTP 500.

#### Limits of Controls and System Constraints
*   **Outbound Destination Allowlisting**: Allowlist evaluation is restricted to host string comparison. IP-level network filtering is not enforced by the service.
*   **Baseline Inflation Vulnerability**: One extreme sample within allowed bounds (e.g., `1e15`) increases standard deviation significantly, causing subsequent anomalies for that agent metric to yield near-zero z-scores. The deviation effect decreases slowly ($1/n$), requiring manual SQL deletion of the baseline row to reset warm-up.
*   **Outbound Volume Masking**: A single large in-range outbound byte observation elevates the agent's 24-hour mean and deviation, which can mask smaller volume spikes for up to 24 hours.
*   **Coordination Escalation Unenforced Boundaries**: CSS breach escalations carry no session reference. In `fully_autonomous` mode, the guardian logs `not_executed:suspend` without isolating the agents.
*   **Prompt Injection Detection Boundaries**: Detection relies entirely on signature pattern matching. Paraphrased prompt injections that do not match existing signatures are not flagged.
*   **Throttling Action Enforcement**: The `throttle` action is recorded as an operational decision log intended for upstream API gateways. The service itself does not rate-limit agent requests.
*   **Database Growth**: The `forensic_events` table does not automatically prune historical records. Table retention must be managed by external scheduled jobs.
*   **WebSocket Capabilities**: The WebSocket connection authenticates clients but does not push live server events. Dashboard updates rely on HTTP polling every 30 seconds.
*   **Vector Store Integration**: Memory integrity evaluations rely on caller-provided centroid distances and internal heuristics. External vector database connections are not utilized.

---

### 4. Installation and Deployment Requirements

#### System Prerequisites & Dependencies
*   **Runtime**: Python 3.12 or Docker.
*   **Pinned Python Dependencies**: `fastapi` (0.140.7), `starlette` (1.3.1), `uvicorn[standard]` (0.34.0), `httpx` (0.28.1), `anyio` (4.15.1, requiring floor `>=4.14.2`), `pyyaml` (6.0.2), `jinja2` (3.1.6), `pydantic` (2.10.4), `qdrant-client` (1.12.1), `numpy` (2.2.1), `PyJWT` (2.15.0), and `cryptography` (50.0.0).

#### Deployment Procedures
*   **From Source**:
    1. Install requirements: `pip install -r requirements.txt`
    2. Create configuration file: `cp .env.example .env`
    3. Start Uvicorn: `uvicorn app.main:app --env-file .env --host 127.0.0.1 --port 8093`
*   **Container Deployment**:
    1. Build container image: `docker build -t bulletproof-runtime-security .`
    2. Prepare volume storage directory owned by non-root container user `appuser` (uid 10001): `mkdir -p data && sudo chown -R 10001:10001 data`
    3. Run container mounting host directory to `/security`:
       `docker run --rm -p 127.0.0.1:8093:8093 -e RUNTIME_SECURITY_ADMIN_TOKEN="$RUNTIME_SECURITY_ADMIN_TOKEN" -e RUNTIME_SECURITY_JWT_SECRET="$RUNTIME_SECURITY_JWT_SECRET" -v "$(pwd)/data:/security" bulletproof-runtime-security`

---

### 5. Usage, Configuration, and Administration

#### Authentication Mechanisms
All routes except `/health` require administrative token authentication. Requests missing or presenting invalid tokens return HTTP 401. If `RUNTIME_SECURITY_ADMIN_TOKEN` is unset on the server, all protected endpoints return HTTP 503.

Clients send credentials using either `Authorization: Bearer <token>` or `X-Security-Token: <token>`. WebSocket connections authenticate via the same HTTP headers or via the subprotocol header pair `Sec-WebSocket-Protocol: bearer, <token>`. Query string token authentication (`?token=`) is prohibited and rejected with WebSocket close code 1008 to prevent credential exposure in access logs. The service redacts sensitive query parameters (`token`, `access_token`, `api_key`, `key`, `secret`, `password`) from server access logs.

#### Complete Environment Configuration Reference

| Environment Variable | Default Value | Administrative Notes |
| :--- | :--- | :--- |
| `RUNTIME_SECURITY_ADMIN_TOKEN` | *(empty)* | **Required.** Control API bearer token. Unset returns HTTP 503 on protected routes. |
| `RUNTIME_SECURITY_JWT_SECRET` | *(empty)* | **Required to issue credentials.** HS256 key used to sign JWT tokens. |
| `RUNTIME_SECURITY_JWT_ISSUER` | `runtime-security` | `iss` claim inserted into issued tokens and validated during decoding. |
| `OUTBOUND_HOST_ALLOWLIST` | *(empty)* | Comma-separated list of authorized destination domains for guarded agents. |
| `GUARDIAN_AUTONOMY` | `advisory` | Autonomy policy (`advisory`, `semi_autonomous`, `fully_autonomous`). Invalid strings stop boot. |
| `BASELINE_MIN_SESSIONS` | `10` | Minimum behavioral samples required before flagging z-score anomalies. |
| `DEFAULT_ANOMALY_ZSCORE` | `2.5` | Default z-score threshold for behavioral anomaly detection. |
| `CREDENTIAL_TTL_HOURS_DEFAULT` | `24` | Default session credential TTL in hours when omitted in provisioning requests. |
| `MEMORY_ANOMALY_THRESHOLD_SIGMA` | `4.5` | Standard deviation threshold for quarantining anomalous memory writes. |
| `CSS_ISOLATION_THRESHOLD` | `0.2` | Component Synergy Score threshold below which critical isolation triggers. |
| `CSS_REVIEW_THRESHOLD` | `0.4` | Component Synergy Score threshold below which review warnings trigger. |
| `TUE_WINDOW_SIZE` | `50` | Evaluation window size (tool call count) for Tool Utilization Efficacy. |
| `TUE_DEGRADED_THRESHOLD` | `0.35` | TUE score threshold for marking agent efficacy degraded. |
| `TUE_DEGRADED_WINDOWS` | `3` | Required consecutive degraded windows before issuing TUE alert. |
| `DATA_EXFIL_VOLUME_SIGMA` | `3.0` | Standard deviation threshold for flagging 24-hour outbound volume spikes. |
| `DASHBOARD_REFRESH_SEC` | `30` | Refresh interval hint returned in dashboard aggregate JSON response. |
| `SQLITE_PATH` | `./data/runtime_security.sqlite` | SQLite database path for primary application state (container sets `/security/runtime_security.sqlite`). |
| `AUDIT_DB_PATH` | `./data/audit_bus.sqlite` | SQLite database path for mirrored governance audit bus (container sets `/security/audit_bus.sqlite`). |
| `GOVERNANCE_AUDIT_INGEST_URL` | *(empty — off)* | External HTTP audit receiver endpoint URL (e.g., `http://127.0.0.1:8127/v1/audit/events`). |
| `GOVERNANCE_AUDIT_INGEST_HMAC_SECRET` | *(empty — off)* | Shared secret key for signing outbound HTTP audit batch requests. |
| `GOVERNANCE_AUDIT_INGEST_KEY_ID` | `runtime-security` | Audit producer identifier transmitted in `X-Audit-Key-Id` HTTP header. |
| `AUDIT_FORWARD_INTERVAL_SEC` | `10` | Frequency in seconds for the background audit retry worker loop. |
| `AUDIT_FORWARD_BATCH` | `100` | Maximum number of forensic events posted per forwarder HTTP request batch. |
| `AUDIT_FORWARD_TIMEOUT_SEC` | `3.0` | Network request timeout in seconds for audit forwarding POST requests. |

#### HTTP Audit Forwarder Subsystem Mechanics
Forwarding is enabled only when both `GOVERNANCE_AUDIT_INGEST_URL` and `GOVERNANCE_AUDIT_INGEST_HMAC_SECRET` are configured. It converts local forensic log events to governance event types prefixed with `security.*` and delivers them over HTTP.

*   **Delivery Guarantees**: Delivery operates at-least-once from the container to the remote receiver. Events begin in `forensic_events` with status `delivered = 0`. Upon successful HTTP 200 receipt, records update to `delivered = 1`. Permanently rejected events update to `delivered = 2`.
*   **Backoff and Retry Strategy**: Successful full-batch transmissions (100+ events) continue draining with a 1-second delay. Partial batches wait for the configured `AUDIT_FORWARD_INTERVAL_SEC` (default 10s). On failure, worker retries double the delay interval up to a maximum forwarder backoff cap of 300 seconds. HTTP 429 rate-limit responses observe the `Retry-After` header value (parsed as finite seconds, defaulting to 5 seconds if unparsable or non-finite, capped at a maximum Retry-After cap of 300 seconds).
*   **Poison Event Quarantine**: If an ingest request returns HTTP 400 with an explicit error field reading `"invalid json"`, the forwarder bisects the batch into smaller sub-batches to isolate the offending record. An isolated bad event updates to `delivered = 2` (quarantine) only if a sibling event in the same batch is acknowledged by a request sent *after* the failing attempt (the sibling-acknowledgement rule). If no subsequent sibling acknowledgement exists, or if isolated events exceed the maximum per-cycle quarantine cap of 10 events, the isolated records remain at `delivered = 0` and trigger standard exponential backoff.

---

### 6. Version 2.0.9 Changes and Release Evolution

#### What Is New in Version 2.0.9
Released on 2026-11-14, version 2.0.9 modifies the guardian agent's evaluation of behavioral anomalies based on security review triage:

1.  **Severe Anomaly Containment**: Behavioral anomalies with a z-score magnitude of `|z| >= 1.5 * threshold` escalate with `critical` severity (previously logged as `high`). Under `fully_autonomous` mode, this escalation causes the guardian to suspend the agent session immediately (recording `not_executed:suspend` if the request lacks a session identifier). Under `semi_autonomous` mode, it records `recommend:suspend`. Under `advisory` mode, it logs the event.
2.  **Moderate Anomaly Escalation**: Behavioral anomalies between threshold and 1.5 times threshold (`threshold <= |z| < 1.5 * threshold`) escalate with `warning` severity (previously `high`). Under `semi_autonomous` and `fully_autonomous` modes, the guardian records `warn`.
3.  **Fallback High Severity Handling**: High-severity signals lacking dedicated decision matrix rows (such as single-signature prompt injections from `POST /api/security/threats/check`) evaluate to `throttle` under semi-autonomous and fully-autonomous modes.
4.  **Audit Field Updates**: Event severity and decision reasons in `guardian_actions` log entries now record `warning` or `critical` instead of `high` for behavioral anomalies.
5.  **API Response Field Addition**: `POST /api/security/behavioral/sample` responses include an additive `severity` field (`info`, `warning`, or `critical`) once the baseline is active.

#### Recent Release Evolution Summary (2.0.0 through 2.0.8)
*   **2.0.8**: Implemented input normalization for prompt injection checks (NFKC, invisible character removal, whitespace collapse). Fixed exfiltration baseline calculations so the active observation is excluded from its own baseline standard deviation.
*   **2.0.7 & 2.0.6**: Enforced strict 422 JSON validation for non-finite numbers and boolean types in integer request body fields. Expanded non-finite number filtering to deeply nested dictionary structures within session scope fields.
*   **2.0.5**: Bounded integer query parameters and body fields (`bytes_out` capped at 1 PB; `ttl_hours` bounded between 1 and 720; query limits bounded between 1 and 500/5000). Rejection of negative byte values.
*   **2.0.4**: Enforced sample magnitude limits (`-1e15` to `1e15`). Added auto-recovery for baseline rows corrupted with non-finite statistics, logging warnings and re-seeding baselines from subsequent samples. Enforced strict minute parsing (00–59) in SOC 2 timezone offset strings.
*   **2.0.3**: Handled memory check calls missing `agent_id` gracefully by assigning actions to `unknown` rather than failing SQLite operations.
*   **2.0.2**: Added startup validation refusing non-finite configuration thresholds. Enforced strict UTC parsing for SOC 2 period query strings.
*   **2.0.1**: Fixed `GUARDIAN_AUTONOMY` validation to prevent invalid configuration strings from defaulting to full autonomy. Removed unused configuration variables. Updated Docker execution to non-root user `appuser` (uid 10001).
*   **2.0.0**: Introduced the optional HTTP audit forwarder subsystem, removed WebSocket query-string authentication, pinned minimum security floors for PyJWT and cryptography, and transitioned container builds to non-root execution.

---

## Important Quotes with Context

1.  > *"Under fully_autonomous, a client that can post samples for an agent can now get that agent's session suspended by sending a sample 1.5 x the z-score threshold from the baseline."*
    
    **Context**: From the 2.0.9 CHANGELOG notes under "Changed behaviour." This highlights the operational impact of re-rating severe behavioral anomalies to critical severity. Administrators upgrading to 2.0.9 while running under full autonomy must ensure sample submission endpoints are secured against unauthorized caller input.

2.  > *"UNSET admin token -> every route except /health returns 503 (fail closed); wrong/missing -> 401."*
    
    **Context**: From the authentication specification in `docs/HOW-TO-USE.md`. Highlights the fail-closed security design implemented in version 2.0.0, ensuring control endpoints cannot be accessed accidentally without explicit token setup.

3.  > *"WebSocket ?token= removed. The admin token in a query string was written to the uvicorn log in cleartext... The socket now takes the token from X-Security-Token, Authorization: Bearer, or the subprotocol pair..."*
    
    **Context**: From `CHANGELOG.md` for version 2.0.0. Explains the security rationale for eliminating query-string credentials, avoiding log leakage in application proxies and Uvicorn log files.

4.  > *"Prompt-injection signatures are matched against normalised text... two forms of the input, both NFKC-normalised with invisible characters removed: one keeping line breaks and one with every whitespace run collapsed to a space."*
    
    **Context**: From `CHANGELOG.md` for version 2.0.8. Outlines the dual-form text normalization mechanism implemented to detect obfuscated prompt injection attempts.

5.  > *"Every decimal setting above... must be a finite number: nan, inf, -inf (or a value that overflows...) stops the service at startup... because a non-finite threshold makes every comparison false and silently switches the control off."*
    
    **Context**: From `docs/ADMINISTRATOR.md` under "Detection thresholds." Explains the technical necessity of checking finite numbers during application initialization to prevent silent security bypasses.

6.  > *"At-least-once from container, exactly-once in host store."*
    
    **Context**: From `docs/audit-forwarder.md` under "Delivery Semantics." Clarifies the precise transactional guarantees provided by the HTTP audit forwarder background worker when relaying security events to external governance receivers.

---

## Actionable Insights

### For Security Engineers and Administrators

1.  **Review Autonomy Settings Prior to 2.0.9 Upgrades**: Before deploying version 2.0.9, review deployments running `GUARDIAN_AUTONOMY=fully_autonomous`. Confirm that agent sample submission routes (`POST /api/security/behavioral/sample`) are restricted to authorized telemetry sources, as samples exceeding 1.5 times the z-score threshold will suspend active agent sessions.
2.  **Enforce HTTP Headers for WebSockets and Proxies**: Configure reverse proxies serving the dashboard or API endpoints to append the `X-Security-Token` header. Ensure WebSocket clients use standard header injection or the `["bearer", token]` subprotocol string, avoiding deprecated query parameters.
3.  **Populate Outbound Host Allowlists**: Define explicit allowed hostnames in `OUTBOUND_HOST_ALLOWLIST`. Unlisted outbound destination hostnames trigger immediate critical exfiltration alerts and session containment under full autonomy.
4.  **Establish External Audit Pruning Procedures**: Because the SQLite database layer does not prune historical forensic logs automatically, implement a scheduled maintenance task (such as a periodic SQL delete query against `SQLITE_PATH` for records where `delivered = 1`) to manage disk capacity.
5.  **Configure Container Storage Permissions**: When mounting persistent volume storage to `/security` in Docker deployments, update host directory permissions to user ID `10001` (`chown -R 10001:10001 <host_dir>`) to support non-root execution.
6.  **Verify Audit Forwarder Setup**: To enable external audit event streaming, ensure both `GOVERNANCE_AUDIT_INGEST_URL` and `GOVERNANCE_AUDIT_INGEST_HMAC_SECRET` are defined. Monitor forwarder health and delivery errors via `GET /health`.
7.  **Manage Baseline Inflation Operational Reset**: If an agent baseline is corrupted by a single large bounded sample, remove the affected baseline record directly (`DELETE FROM baselines WHERE agent_id = ? AND metric = ?`) to re-trigger baseline warm-up over `BASELINE_MIN_SESSIONS` samples.