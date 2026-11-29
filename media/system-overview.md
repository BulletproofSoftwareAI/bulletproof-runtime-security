# Comprehensive Briefing Document: bulletproof-runtime-security 2.0.9

This document describes bulletproof-runtime-security 2.0.9 in Bulletproof suite v1.0.0, released 2026-11-28, public at github.com/BulletproofSoftwareAI/bulletproof-runtime-security, open for anyone to install.

---

## Executive Summary

**bulletproof-runtime-security** is a dedicated runtime security monitoring and SOC 2 evidence-generation engine designed for artificial intelligence agents. Implemented as a Python 3.12 FastAPI service listening on port `8093`, the platform provides real-time oversight across six core operational domains: **Identity Lifecycle**, **Behavioral Monitoring**, **Threat Detection**, **Memory Integrity**, **Coordination Scoring**, and **Guardian Autonomous Action**.

The system operates on a fail-closed architecture, enforcing strict administrative authentication, payload validation, and non-root container isolation. Every security-relevant action, baseline calculation, and detected threat is recorded in an append-only forensic event store. This store can be mirrored locally, queried for SOC 2 Type II compliance reports, or streamed over HTTP via an HMAC-signed audit forwarder to an external governance collector.

Version **2.0.9** (released 2026-11-14 as part of Bulletproof suite v1.0.0 on 2026-11-28) resolves a critical escalation vulnerability identified during security triage (Issue #4 / Triage row 16). In previous releases, high-severity behavioral anomalies lacked a specific row in the Guardian decision matrix and fell through to an passive `observe` state. In release 2.0.9, severe behavioral anomalies trigger session suspension under `fully_autonomous` execution mode, while unmapped high-severity threat signals default to `throttle`.

---

## Detailed Analysis of Key Themes

### 1. System Purpose and Core Role (What It Is)
bulletproof-runtime-security acts as an active runtime guardrail and forensic audit recorder for AI agent workloads. AI agents executing complex multi-step processes present unique attack surfaces, including prompt injection, privilege escalation, vector memory poisoning, unauthorized data exfiltration, and abnormal agent-to-agent coordination.

To mitigate these risks, the service:
* **Issues and tracks time-bound credentials** for active agent sessions.
* **Establishes statistical baselines** of behavioral metrics (such as tool usage rates and outbound data volume) to detect statistical anomalies using z-scores.
* **Inspects incoming prompts and memory writes** for malicious patterns, structural deviations, and fact-anchoring inconsistencies.
* **Evaluates agent security events against a Guardian Agent**, which applies configured autonomy rules (`advisory`, `semi_autonomous`, or `fully_autonomous`) to log, warn, throttle, suspend, or revoke compromised sessions.
* **Generates audit trails and compliance reports**, rendering structured SOC 2 Type II evidence covering Trust Services Criteria CC6.1, CC6.3, CC6.7, CC7.1, CC7.2, CC7.3, and CC9.1.

---

### 2. System Architecture and Component Mechanics (How It Works)

The software architecture consists of six functional modules in `app/components/`, supported by a core audit bus (`app/audit.py`), database interface (`app/db.py`), and compliance generator (`app/compliance.py`).

```
                              +----------------------------------+
                              |         Control API / Web        |
                              |        FastAPI (Port 8093)       |
                              +----------------------------------+
                                                |
        +---------------------------------------+---------------------------------------+
        |               |                       |                       |               |
+---------------+---------------+       +---------------+---------------+       +---------------+---------------+
|    Identity Lifecycle         |       |      Behavioral Monitor       |       |       Threat Detection        |
|  - JSON Web Tokens (1-720h)   |       |  - Baseline Statistics        |       |  - NFKC Prompt Injection      |
|  - Scope Enforcement          |       |  - Outbound Volume Spikes     |       |  - Privilege Escalation       |
|  - Session Rotation & Revoke  |       |  - Host Allowlisting          |       |  - Memory Poisoning           |
+---------------+---------------+       +---------------+---------------+       +---------------+---------------+
        |                                       |                                       |
        +---------------------------------------+---------------------------------------+
                                                |
                                                v
                              +----------------------------------+
                              |          Guardian Agent          |
                              |  - Advisory / Semi / Fully       |
                              |  - Decision Matrix Evaluation    |
                              +----------------------------------+
                                                |
        +---------------------------------------+---------------------------------------+
        |                                                                               |
        v                                                                               v
+---------------+---------------+                                       +---------------+---------------+
|      SQLite Forensic Store    |                                       |     HTTP Audit Forwarder      |
|  - runtime_security.sqlite    |                                       |  - HMAC Ingest Stream         |
|  - audit_bus.sqlite           |                                       |  - Retry & Bisection Logic    |
+-------------------------------+                                       +-------------------------------+
```

#### Core Components Overview

| Component | Key Module | Primary Responsibilities & Behavior |
| :--- | :--- | :--- |
| **Identity Lifecycle** | `identity_lifecycle.py` | Provisions short-lived JWT session credentials with configurable TTL (1 to 720 hours; default 24h). Enforces scope (`required_tool`, `required_data_class`) via `POST /api/security/scope/check`. Valid data classifications are `public`, `internal`, `confidential`, and `restricted`. State transitions move from `PROVISION` to `AUTHORIZE`, `SUSPEND`, or `REVOKE`. Session rotation revokes the old credential and issues a new one immediately. |
| **Behavioral Monitor** | `behavioral_monitor.py` | Uses Welford's algorithm to calculate running metrics (mean, standard deviation, p95). Requires a warm-up of 10 sessions (`BASELINE_MIN_SESSIONS`). Evaluates sample values against z-score thresholds (`DEFAULT_ANOMALY_ZSCORE` default 2.5). Monitors outbound network traffic against `OUTBOUND_HOST_ALLOWLIST` and volume spikes (`DATA_EXFIL_VOLUME_SIGMA` default 3.0). |
| **Threat Detection** | `threat_detection.py` | Scans input strings for prompt injection signatures across dual NFKC-normalised representations. Logs privilege escalation when out-of-scope data or tools are requested. Detects memory-poisoning signals. |
| **Memory Integrity** | `memory_integrity.py` | Executes a 4-stage verification pipeline (semantic consistency, fact verification, provenance check, anomaly scoring). Operates on caller-provided `centroid_distance` values. Decisions yield `commit`, `quarantine`, or `reject`. Quarantined items are managed by operators via `POST /api/security/quarantine/{write_id}/review`. |
| **Coordination Scorer** | `coordination_scorer.py` | Measures inter-agent collaboration via Component Synergy Score (CSS) and agent efficacy via Tool Utilization Efficacy (TUE). CSS below `CSS_ISOLATION_THRESHOLD` (0.2) triggers isolation escalations; CSS below `CSS_REVIEW_THRESHOLD` (0.4) issues warnings. TUE triggers alerts when scores remain below `TUE_DEGRADED_THRESHOLD` (0.35) for `TUE_DEGRADED_WINDOWS` (3) consecutive windows of size `TUE_WINDOW_SIZE` (50). |
| **Guardian Agent** | `guardian_agent.py` | Central enforcement engine. Receives threat and anomaly escalations and executes decisions based on `GUARDIAN_AUTONOMY`. Maps signal severities and threat types against a configured decision matrix. |
| **Audit Bus** | `audit.py` | Append-only event sink. Writes events locally to SQLite `forensic_events` and mirrors them into an `audit_bus.sqlite` store. Powers event replay APIs and SOC 2 evidence generation. |
| **Compliance Engine** | `compliance.py` | Compiles recorded forensic events into SOC 2 Type II evidence reports over specified time windows. |

---

### 3. Design, Safety, and Security Properties

#### Fail-Closed Authentication & Access Control
* **Admin Token Control**: Access to all endpoints except `/health` and `/static/*` requires `RUNTIME_SECURITY_ADMIN_TOKEN`. If this token is unset on the server, the application fails closed: all protected routes immediately return HTTP **503**. Missing or incorrect tokens return HTTP **401**.
* **Header & Protocol Options**: Requests must supply credentials via `Authorization: Bearer <token>` or `X-Security-Token: <token>`.
* **WebSocket Hardening**: The WebSocket route (`/api/security/ws`) accepts authentication via headers or the subprotocol `["bearer", token]`. Authentication via `?token=` query parameters is explicitly removed to prevent secret leakage in access logs. A built-in log redaction filter (`app/log_redaction.py`) strips credential-like query string parameters from server access logs.
* **JWT Security**: Session credentials are signed using HMAC-SHA256 (`HS256`) via PyJWT 2.15.0 and cryptography 50.0.0. The application stores token hashes rather than raw tokens. Missing `RUNTIME_SECURITY_JWT_SECRET` prevents credential issuance (returns HTTP **503**).

#### Numeric Validation and Strict Input Boundaries
To prevent denial-of-service vectors, variance pollution, and silent detection bypasses, strict numeric bounds are enforced across all endpoints:
* **Query & Limit Bounds**: Limit parameters (`?limit=`) are restricted to ranges of 1–500 (quarantine, threats, guardian actions) or 1–5000 (forensic replay). Time parameters (`?hours=`) are restricted to 1–720. Out-of-bounds requests return HTTP **400**.
* **Boolean Rejection**: JSON booleans (`true`/`false`) passed to integer body fields (`bytes_out`, `window_size`, `ttl_hours`) are rejected with HTTP **422**.
* **Non-Finite Number Trapping**: Non-finite numbers (`NaN`, `Infinity`, `-Infinity`) in integer body fields, session scope dicts, or `ttl_hours` yield HTTP **422** formatted with strict string representations (`"nan"`, `"inf"`, `"-inf"`). Non-finite values in float fields or decimal settings return HTTP **400** or prevent application startup with a `ValueError`.
* **Sample Magnitude Limits**: Behavioral metric samples are bounded to magnitudes between $-1\times 10^{15}$ and $+1\times 10^{15}$ (`MAX_SAMPLE_MAGNITUDE`). Values exceeding this bound return HTTP **400**, preserving statistical baseline integrity.
* **Outbound Volume Cap**: Outbound byte tracking (`bytes_out`) is capped at $1\times 10^{15}$ bytes (1 Petabyte; `MAX_BYTES_OUT`). Negative values or values exceeding 1 PB return HTTP **400**.

#### Text Normalization for Threat Signatures
Prompt injection signature detection searches against two normalized representations of incoming text:
1. NFKC-normalized text with zero-width, bidirectional, and compatibility characters removed while retaining line breaks.
2. NFKC-normalized text with all consecutive whitespace runs collapsed to a single space.

Signatures permit up to three determiners between words, accept alternative terms (e.g., "earlier", "preceding", "prompt", "instruction"), and detect turn markers following blank lines or literal `\n\n` sequences.

#### Operational Autonomy Integrity
The environment variable `GUARDIAN_AUTONOMY` must match one of three exact lowercase strings: `advisory`, `semi_autonomous`, or `fully_autonomous`. Any missing, empty, or misformatted string (such as `Advisory` or `fully-autonomous`) causes the application to crash immediately on boot with a `ValueError`, eliminating fail-open risks present in legacy software.

#### Resilient HTTP Audit Forwarder
When `GOVERNANCE_AUDIT_INGEST_URL` and `GOVERNANCE_AUDIT_INGEST_HMAC_SECRET` are configured, a background worker (`app/audit_forwarder.py`) transmits pending forensic events to an external receiver:
* **At-Least-Once Delivery**: Events originate in `forensic_events` with `delivered = 0`. Upon successful delivery (HTTP 200), events transition to `delivered = 1`.
* **Exponential Backoff**: Retries cycle every 10 seconds (`AUDIT_FORWARD_INTERVAL_SEC`), doubling on failure up to a hard cap of 300 seconds (`AUDIT_FORWARD_MAX_BACKOFF_SEC`).
* **Poison Event Bisection & Quarantine**: If a receiver returns HTTP 400 with the exact error message `"invalid json"`, the forwarder bisects the event batch to isolate the bad payload. An isolated event is marked `delivered = 2` (quarantined) only if a sibling event in the batch was acknowledged by a request sent *after* the failing request. Up to 10 events can be quarantined per cycle (`MAX_QUARANTINE_PER_CYCLE`).

---

### 4. Installation and Deployment Models

#### Requirements and Dependency Floors
The system runs on Python 3.12. Eleven direct dependencies are pinned in `requirements.txt`, accompanied by critical security floors:
* `fastapi` == 0.140.7
* `starlette` == 1.3.1
* `uvicorn[standard]` == 0.34.0
* `httpx` == 0.28.1
* `anyio` >= 4.14.2 (Security floor resolving to 4.15.1)
* `pyyaml` == 6.0.2
* `jinja2` == 3.1.6
* `pydantic` == 2.10.4
* `qdrant-client` == 1.12.1
* `numpy` == 2.2.1
* `PyJWT` == 2.15.0 (Upgraded from 2.13.0 to resolve GHSA-ffc3-869f-jxw9)
* `cryptography` == 50.0.0 (Upgraded from 48.0.1 to resolve CVE-2026-69247 and CVE-2026-69249)

#### Deployment Option A: Running from Source
```bash
pip install -r requirements.txt
cp .env.example .env
# Configure RUNTIME_SECURITY_ADMIN_TOKEN and RUNTIME_SECURITY_JWT_SECRET in .env
uvicorn app.main:app --env-file .env --host 127.0.0.1 --port 8093
```

#### Deployment Option B: Containerization (Docker)
The service provides a non-root `Dockerfile` based on `python:3.12-slim`. It upgrades system packages, installs Python requirements, uninstalls `pip` to eliminate unused dependency vulnerabilities, and executes as `appuser` (UID 10001).

```bash
# Build container image
docker build -t bulletproof-runtime-security .

# Create host storage directory and grant non-root permissions
mkdir -p data && sudo chown -R 10001:10001 data

# Run container
docker run --rm -p 127.0.0.1:8093:8093 \
  -e RUNTIME_SECURITY_ADMIN_TOKEN="$RUNTIME_SECURITY_ADMIN_TOKEN" \
  -e RUNTIME_SECURITY_JWT_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')" \
  -e OUTBOUND_HOST_ALLOWLIST="api.anthropic.com,api.openai.com" \
  -v "$(pwd)/data:/security" \
  bulletproof-runtime-security
```

---

### 5. API Usage, Configuration, and Administration

#### Summary of Essential Configuration Parameters

| Environment Variable | Default Value | Administrative Description |
| :--- | :--- | :--- |
| `RUNTIME_SECURITY_ADMIN_TOKEN` | *(empty)* | **Required.** Primary control API token. Unset state returns HTTP 503 for all non-health routes. |
| `RUNTIME_SECURITY_JWT_SECRET` | *(empty)* | **Required.** 64-character hex key for signing session JWTs. Unset state disables session creation. |
| `OUTBOUND_HOST_ALLOWLIST` | *(empty)* | Comma-separated allowlist of domain names destination endpoints guarded agents may contact. |
| `GUARDIAN_AUTONOMY` | `advisory` | System autonomy setting. Must strictly match `advisory`, `semi_autonomous`, or `fully_autonomous`. |
| `GOVERNANCE_AUDIT_INGEST_URL` | *(empty)* | Target HTTP URL for the external audit forwarder. Forwarding is disabled when empty. |
| `GOVERNANCE_AUDIT_INGEST_HMAC_SECRET` | *(empty)* | Shared secret key used to compute HMAC signatures on forwarded audit payloads. |
| `BASELINE_MIN_SESSIONS` | `10` | Minimum sample count required before a behavioral baseline becomes active. |
| `DEFAULT_ANOMALY_ZSCORE` | `2.5` | Standard deviation threshold multiplier for flagging behavioral anomalies. |
| `DATA_EXFIL_VOLUME_SIGMA` | `3.0` | Standard deviation threshold multiplier for flagging outbound volume spikes. |
| `CSS_ISOLATION_THRESHOLD` | `0.2` | Component Synergy Score threshold below which isolation actions escalate. |
| `CSS_REVIEW_THRESHOLD` | `0.4` | Component Synergy Score threshold below which review warnings trigger. |
| `TUE_DEGRADED_THRESHOLD` | `0.35` | Tool Utilization Efficacy threshold for flagging degraded performance. |

#### Complete API Endpoint Reference

##### Health & Live Dashboard
* `GET /health`: Public health probe returning service name, version (`2.0.9`), component list, active autonomy level, and audit forwarder status.
* `GET /`: Serves the static single-page HTML monitoring dashboard (polls `/api/security/dashboard` every 30 seconds).
* `GET /api/security/dashboard`: Returns aggregated metrics including active session counts, recent threats, quarantine queues, and active autonomy settings.
* `WS /api/security/ws`: Authenticated WebSocket connection endpoint.

##### Identity & Session Lifecycle
* `POST /api/security/sessions`: Provisions an agent session. Accepts `agent_id`, `agent_class`, `scope` dict, and optional `ttl_hours` (1–720). Returns `session_id`, raw token string (shown once), `expires_at`, and `scope`.
* `GET /api/security/sessions`: Returns all active, non-revoked session records.
* `POST /api/security/sessions/{session_id}/rotate`: Immediately revokes the specified session and returns a new session credential sharing the original scope.
* `POST /api/security/sessions/{session_id}/revoke`: Immediately revokes a target session with a specified query reason.
* `POST /api/security/scope/check`: Validates whether a session has access to a `required_tool` or `required_data_class`. Out-of-scope requests return `allowed: false` and trigger critical privilege escalation events.

##### Behavioral Monitoring & Network Safety
* `POST /api/security/behavioral/sample`: Submits a metric sample (`agent_id`, `metric`, `value`, `agent_class`, `session_id`). Evaluates z-scores and returns calculated severity (`info`, `warning`, `critical`).
* `POST /api/security/behavioral/threshold`: Defines a custom per-class, per-metric `zscore_threshold`.
* `GET /api/security/behavioral/baselines`: Lists stored agent metric baselines (accepts optional `?agent_id=`).
* `POST /api/security/behavioral/outbound`: Logs outbound network activity (`session_id`, `agent_id`, `bytes_out`, `destination_host`, `data_type`). Flagged for new host violations or volume spikes.

##### Memory Integrity & Quarantine Operations
* `POST /api/security/memory/check`: Evaluates proposed agent memory writes using `content`, `namespace`, `source_tool`, `fact_anchors`, and `centroid_distance`. Returns `commit`, `quarantine`, or `reject`. Omitted `agent_id` defaults to `unknown`.
* `GET /api/security/quarantine`: Retrieves quarantined memory writes (supports `?limit=` 1–500).
* `POST /api/security/quarantine/{write_id}/review`: Applies an operator action (`promote` or `reject`) to a quarantined write.

##### Coordination & Multi-Agent Scoring
* `POST /api/security/coordination/css`: Submits a Component Synergy Score for an agent pair (`agent_a`, `agent_b`, `score`).
* `POST /api/security/coordination/tue`: Submits a Tool Utilization Efficacy score for an agent (`agent_id`, `score`, optional `window_size`).
* `GET /api/security/scores/{agent_id}`: Retrieves combined CSS and TUE historical trends for a specified agent.

##### Threat Detection & Guardian Operations
* `POST /api/security/threats/check`: Evaluates `text` input against prompt injection signatures.
* `GET /api/security/threats`: Lists recently detected threats (supports `?limit=` and `?hours=`).
* `GET /api/security/guardian/actions`: Retrieves recorded guardian enforcement actions.

##### Forensics & Compliance Evidence
* `GET /api/security/forensic/session/{session_id}`: Reconstructs a chronologically ordered event timeline for a specific session.
* `GET /api/security/forensic/agent/{agent_id}`: Reconstructs an agent's complete event history.
* `POST /api/security/compliance/soc2`: Generates a SOC 2 Type II audit report for a specified UTC period (`period_start`, `period_end`). Acceptable formats: `YYYY-MM-DD` or full ISO-8601 strings with explicit `Z` or `±HH:MM` offsets.
* `GET /api/security/compliance/reports`: Returns a list of all previously compiled SOC 2 evidence reports.

---

### 6. Version 2.0.9 Enhancements and Behavioral Changes

Release 2.0.9 directly addresses Triage row 16 / Issue #4 from the internal security review. The update changes how behavioral anomalies and unmapped threat signals are evaluated by the Guardian agent.

```
+-------------------------------------------------------------------------------------------------------+
|                                    GUARDIAN ACTION COMPARISON MATRIX                                   |
+----------------------------------------------------+---------------+------------------+---------------+
| Evaluated Signal & Condition                       | Mode: Advisory| Semi-Autonomous  | Fully-Auto    |
+----------------------------------------------------+---------------+------------------+---------------+
| Mild Anomaly: threshold <= |z| < 1.5x threshold    | logged        | warn             | warn          |
| Severe Anomaly: |z| >= 1.5x threshold              | logged        | recommend:suspend| SUSPEND       |
| Unmapped High Signal (e.g., Single Prompt Inject)  | logged        | throttle         | throttle      |
+----------------------------------------------------+---------------+------------------+---------------+
```

#### Detailed Behavioral Matrix Matrix (2.0.8 vs 2.0.9)

| Signal / Condition | 2.0.8 Action (Advisory / Semi / Fully) | 2.0.9 Advisory | 2.0.9 Semi-Autonomous | 2.0.9 Fully-Autonomous |
| :--- | :--- | :--- | :--- | :--- |
| **Behavioral Anomaly**<br>$\text{threshold} \le \|z\| < 1.5 \times \text{threshold}$<br>*(Sent as warning; was high)* | logged / observe / observe | logged | `warn` | `warn` |
| **Behavioral Anomaly**<br>$\|z\| \ge 1.5 \times \text{threshold}$<br>*(Sent as critical; was high)* | logged / observe / observe | logged | `recommend:suspend` | **`suspend`**<br>*(Session moves to SUSPEND; `not_executed:suspend` if missing session_id)* |
| **Unmapped High Signal**<br>*(e.g., single-signature prompt injection from POST `/api/security/threats/check`)* | logged / observe / observe | logged | `throttle` | `throttle` |

#### Architectural Fix Details
1. **Decision Matrix Update**: Added `("high", "*") -> "throttle"` to `DECISION_MATRIX` in `app/components/guardian_agent.py`. This ensures that any threat signal assigned a `high` severity that lacks a dedicated matrix row will default to `throttle` rather than falling through to `observe`.
2. **Behavioral Monitor Signal Escalation**: `evaluate_sample` in `app/components/behavioral_monitor.py` now explicitly passes its computed anomaly severity (`warning` or `critical`) directly to the main API route in `app/main.py`, which routes the corrected signal to the Guardian agent.
3. **Additive Response Field**: `POST /api/security/behavioral/sample` responses now contain an explicit `severity` field (`info`, `warning`, or `critical`) once the baseline warm-up phase is complete.
4. **Audit Log Severity Update**: Audit events (`guardian.action.taken`) and the `reason` column for behavioral anomalies now record `warning` or `critical` instead of the legacy `high` string.
5. **CI Runner Control**: CI workflows introduce support for the repository variable `BP_RUNNER_LINUX`. When set, `ci` and `CodeQL gate` jobs execute on self-hosted infrastructure; when unset, they default to `ubuntu-latest`.

---

## Important Quotes with Context

### 1. Severe Behavioral Anomaly Enforcement
> *"Under fully_autonomous, a client that can post samples for an agent can now get that agent's session suspended by sending a sample 1.5 x the z-score threshold from the baseline."*
* **Source**: `CHANGELOG.md` (Version 2.0.9)
* **Context & Significance**: Highlights the operational implications of upgrading to 2.0.9 under `fully_autonomous` execution mode. Because a sample exceeding $1.5\times$ the configured z-score threshold triggers automated session suspension, administrators must ensure that metric submission paths are properly authenticated and protected against accidental or unauthorized sample submission.

### 2. Resolution of Fall-Through Vulnerability
> *"Triage row 16: severity high with no row of its own was weaker than warning. It fell through to observe, below the warn given to warning..."*
* **Source**: `CHANGELOG.md` (Version 2.0.9)
* **Context & Significance**: Explains the root cause of Issue #4. In prior releases, an anomaly marked as `high` logic-wise received less defensive enforcement than one marked as `warning` because it lacked a matching entry in the Guardian's lookup matrix. Adding `("high", "*") -> "throttle"` fixes this discrepancy.

### 3. Fail-Closed Authentication Mandate
> *"RUNTIME_SECURITY_ADMIN_TOKEN — required; every route except /health refuses requests until it is set (fail closed: HTTP 503), and answers 401 without it."*
* **Source**: `README.md` & `docs/ADMINISTRATOR.md`
* **Context & Significance**: Emphasizes the security-first design of the FastAPI control plane. The software refuses to process administrative, monitoring, or compliance commands unless an administrator explicitly supplies a non-empty bearer token.

### 4. Normalized Prompt Injection Matching
> *"Prompt-injection signatures are matched against normalised text. The signatures were searched in the text as sent, so a full-width or other compatibility form, a zero-width or bidi character inside a word... was not detected."*
* **Source**: `CHANGELOG.md` (Version 2.0.8)
* **Context & Significance**: Describes the multi-stage text normalization pipeline introduced in version 2.0.8 to counter evasion techniques involving Unicode obfuscation, invisible characters, and structural whitespace variations.

### 5. Removal of Secret Leakage Vectors
> *"WebSocket ?token= removed. The admin token in a query string was written to the uvicorn log in cleartext... The socket now takes the token from X-Security-Token, Authorization: Bearer, or the subprotocol pair Sec-WebSocket-Protocol: bearer, <token>..."*
* **Source**: `CHANGELOG.md` (Version 2.0.0) & `docs/HOW-TO-USE.md`
* **Context & Significance**: Documents the complete elimination of URI query parameter credentials across real-time WebSocket channels, enforcing cleaner logging standards and eliminating credential leaks in access logging infrastructure.

### 6. Autonomy Configuration Hardening
> *"GUARDIAN_AUTONOMY no longer fails open. Any value other than exactly advisory, semi_autonomous or fully_autonomous... used to fall into the fully-autonomous branch... The service now refuses to start with ValueError..."*
* **Source**: `CHANGELOG.md` (Version 2.0.1) & `docs/ADMINISTRATOR.md`
* **Context & Significance**: Details the elimination of accidental escalation to automated session revocation due to typographical errors in environment variables.

---

## Actionable Insights

### Operational Recommendation 1: Audit Autonomy Configurations Prior to Upgrading
Deployments currently running in `fully_autonomous` mode must review all automated metric ingestion pipelines before deploying version 2.0.9. Because samples exceeding $1.5\times$ the configured z-score threshold now trigger active session suspension (`SUSPEND`), untrusted input pipelines could be leveraged to initiate automated denial-of-service against active agents. If sample sources are non-deterministic, maintain the deployment in `advisory` mode until baseline parameters are verified.

### Operational Recommendation 2: Mandate Strict Administrative Credentials
Ensure `RUNTIME_SECURITY_ADMIN_TOKEN` and `RUNTIME_SECURITY_JWT_SECRET` are generated using cryptographically secure random sources prior to container instantiation:
```bash
export RUNTIME_SECURITY_ADMIN_TOKEN=$(python3 -c "import secrets; print(secrets.token_urlsafe(32))")
export RUNTIME_SECURITY_JWT_SECRET=$(python3 -c "import secrets; print(secrets.token_hex(32))")
```
Never deploy the container with missing token variables; doing so locks out access to all control and monitoring endpoints with HTTP 503 responses.

### Operational Recommendation 3: Enforce Docker File Permissions for Non-Root Execution
When mounting host volumes into the container at `/security`, update directory permissions to match the non-root execution user `appuser` (UID 10001):
```bash
mkdir -p data && sudo chown -R 10001:10001 data
```
Failure to update ownership rights on persistent volumes will cause SQLite initialization failures upon application boot.

### Operational Recommendation 4: Manage Baseline Pollution and Execute Manual Resets
Extreme out-of-band behavioral samples (even those within the allowable magnitude limit of $\pm 1\times 10^{15}$) expand standard deviation calculations, artificially dampening z-scores for subsequent calls. To recover from baseline pollution, manually purge the affected baseline record from the SQLite store:
```sql
DELETE FROM baselines WHERE agent_id = 'target-agent-id' AND metric = 'target_metric';
```
The subsequent sample submitted for that agent and metric will automatically initiate a clean warm-up sequence of 10 samples (`BASELINE_MIN_SESSIONS`).

### Operational Recommendation 5: Configure Outbound Host Allowlists
Populate `OUTBOUND_HOST_ALLOWLIST` with explicit, fully qualified domain names for all legitimate third-party APIs that managed agents are authorized to contact (e.g., `api.openai.com,api.anthropic.com`). Any connection attempted to a destination host omitted from this list immediately triggers a `critical` exfiltration threat.

### Operational Recommendation 6: Establish SQLite Retention Pruning Schedules
Because `runtime_security.sqlite` and `audit_bus.sqlite` do not automatically prune historic audit rows, system administrators must implement external database maintenance routines to prevent storage exhaustion:
```sql
DELETE FROM forensic_events WHERE timestamp < datetime('now', '-90 days') AND delivered = 1;
```
Always verify that `delivered = 1` is included in deletion filters when the HTTP audit forwarder is active to prevent destroying unforwarded security records.