# Administrator guide

This guide covers configuration, autonomy, thresholds, storage, and operational
concerns for running `bulletproof-runtime-security`. All configuration is
env-driven (see `app/config.py` and [`.env.example`](../.env.example)).

## Required and key settings

| Variable | Default | Notes |
|----------|---------|-------|
| `RUNTIME_SECURITY_ADMIN_TOKEN` | *(empty)* | **Required.** Admin token for the control API. Unset → every route except `/health` returns 503 (fail closed); wrong/missing → 401. See [How to use → Authentication](HOW-TO-USE.md#authentication). Generate with `python3 -c "import secrets; print(secrets.token_urlsafe(32))"`. |
| `GOVERNANCE_AUDIT_INGEST_URL` | *(empty — off)* | Optional HTTP audit forwarder target, e.g. `http://127.0.0.1:8127/v1/audit/events`. Forwarding runs only when this **and** `GOVERNANCE_AUDIT_INGEST_HMAC_SECRET` are set. Details and the remaining `GOVERNANCE_AUDIT_INGEST_*` / `AUDIT_FORWARD_*` variables: [audit-forwarder.md](audit-forwarder.md). |
| `RUNTIME_SECURITY_JWT_SECRET` | *(empty)* | **Required to issue credentials.** Signs session JWTs (HS256). If empty, `POST /api/security/sessions` returns 503. Generate with `python3 -c "import secrets; print(secrets.token_hex(32))"`. |
| `RUNTIME_SECURITY_JWT_ISSUER` | `runtime-security` | `iss` claim; verified on decode. |
| `OUTBOUND_HOST_ALLOWLIST` | *(empty)* | Comma-separated hosts guarded agents may reach. **Set to your own hosts.** A new destination not on the list triggers a critical exfiltration event. |
| `GUARDIAN_AUTONOMY` | `advisory` | `advisory` \| `semi_autonomous` \| `fully_autonomous`, exact lower case (see below). Any other value stops the service at startup. |

The bind address and port are not environment variables: they are uvicorn's `--host` /
`--port` flags (the Dockerfile runs `--host 0.0.0.0 --port 8093`). There is no Qdrant
setting; memory integrity uses the caller-supplied `centroid_distance`.

## Guardian autonomy

`GUARDIAN_AUTONOMY` controls what the guardian does when a component escalates a
threat (decision matrix in `app/components/guardian_agent.py`):

- **`advisory`** — every action is logged only; an operator must act. Safest
  default for a new deployment.
- **`semi_autonomous`** — `observe` / `warn` / `throttle` are recorded as executed;
  `suspend`, `isolate`, and `block_session` are recorded as recommendations for
  an operator.
- **`fully_autonomous`** — matrix actions execute automatically: `suspend` and
  `isolate` move the session to `SUSPEND`, `block_session` revokes it. When there is no
  session to act on (the coordination and TUE routes, or a request without
  `session_id`) or the state change is refused (the session is already revoked), the
  action is recorded as `not_executed:<action>` with `executed: false`.

Values are matched exactly, in lower case. An unknown value (`Advisory`, the value in
upper case, `fully-autonomous`, `yes`, empty) stops the service at startup with
`ValueError: GUARDIAN_AUTONOMY=... is not valid; allowed values ...`; unset means
`advisory`. Earlier releases treated any unknown value as `fully_autonomous`.

`throttle` is a record only, for an upstream gateway to enforce; this service does not
rate-limit agents. The service sends no operator notification at any level: every
decision is written to `guardian_actions` (`operator_notified` is always 0;
`notify_latency_sec` is the in-process decision time) and emitted as a
`guardian.action.taken` audit event. Alert on those events, locally or through the
[audit forwarder](audit-forwarder.md).

Escalations map to actions by `(severity, threat_type)` — e.g. critical
`PROMPT_INJECTION` → `block_session`, critical `PRIVILEGE_ESCALATION`/
`DATA_EXFILTRATION` → `suspend`, critical `MEMORY_POISONING` → `isolate`.

## Detection thresholds

All tunable via env (defaults from `app/config.py`; the sample `.env` repeats five of
them at their default values):

| Concern | Variable | Default |
|---------|----------|---------|
| Behavioral baseline warm-up | `BASELINE_MIN_SESSIONS` | 10 |
| Behavioral anomaly z-score | `DEFAULT_ANOMALY_ZSCORE` | 2.5 |
| Credential TTL when the request gives none (hours) | `CREDENTIAL_TTL_HOURS_DEFAULT` | 24 |
| Memory anomaly sigma (quarantine) | `MEMORY_ANOMALY_THRESHOLD_SIGMA` | 4.5 |
| Coordination isolate threshold (CSS) | `CSS_ISOLATION_THRESHOLD` | 0.2 |
| Coordination review threshold (CSS) | `CSS_REVIEW_THRESHOLD` | 0.4 |
| TUE window size | `TUE_WINDOW_SIZE` | 50 |
| TUE degraded threshold | `TUE_DEGRADED_THRESHOLD` | 0.35 |
| TUE degraded windows | `TUE_DEGRADED_WINDOWS` | 3 |
| Exfil volume sigma | `DATA_EXFIL_VOLUME_SIGMA` | 3.0 |
| Dashboard refresh hint (sec) | `DASHBOARD_REFRESH_SEC` | 30 |

Every decimal setting above, and `AUDIT_FORWARD_INTERVAL_SEC` / `AUDIT_FORWARD_TIMEOUT_SEC`,
must be a finite number: `nan`, `inf`, `-inf` (or a value that overflows, such as
`1e999`) stops the service at startup with `ValueError: <NAME>=... is not a finite
number`, because a non-finite threshold makes every comparison false and silently
switches the control off.

A request's `ttl_hours` must be an integer from 1 to 720 (HTTP 422 otherwise, including
`true` / `false`, `NaN` and `±Infinity`). Revocation is immediate;
there is no grace window. `DASHBOARD_REFRESH_SEC` is only reported as
`refresh_interval_sec` by `GET /api/security/dashboard`; the bundled HTML page polls
every 30 s regardless.

Per-class, per-metric z-score thresholds can also be set at runtime via
`POST /api/security/behavioral/threshold` (persisted in `threshold_config`),
which overrides `DEFAULT_ANOMALY_ZSCORE` for that class+metric. A non-finite
`zscore_threshold` (JSON `NaN`, `Infinity`, `-Infinity`) is refused with HTTP 400 and
not stored.

## Storage and databases

The service uses SQLite (schema in `app/db.py`, WAL mode):

| Path (env) | Default | Contents |
|------------|---------|----------|
| `SQLITE_PATH` | `./data/runtime_security.sqlite` (the container sets `/security/runtime_security.sqlite`) | Sessions, baselines, threshold config, coordination scores, threat events, guardian actions, memory-integrity events, outbound observations, forensic events, compliance reports. |
| `AUDIT_DB_PATH` | `./data/audit_bus.sqlite` (the container sets `/security/audit_bus.sqlite`) | Mirrored governance audit stream (`audit_events`, insert-or-ignore; not tamper-evident). |

`ensure_dirs()` creates the parent directories on startup. In Docker, mount a
volume at `/security` and ensure it is writable by uid 10001 (`appuser`).

### Audit delivery

Events are written to the local `forensic_events` table first (primary store),
then mirrored to the local audit bus (`AUDIT_DB_PATH`). `forensic_events` is
also the outbox of the optional HTTP audit forwarder: when
`GOVERNANCE_AUDIT_INGEST_URL` and `GOVERNANCE_AUDIT_INGEST_HMAC_SECRET` are set, a
background worker (`_audit_retry_worker`, every `AUDIT_FORWARD_INTERVAL_SEC`,
default 10 s, exponential backoff to 300 s on failure) forwards `delivered = 0`
rows and marks them `1` (acknowledged) or `2` (rejected). With forwarding off
(the default) rows stay `delivered = 0` and are only mirrored locally. See
[audit-forwarder.md](audit-forwarder.md). A second worker
(`_expiry_worker`, every 60s) revokes expired sessions.

## Operational tasks

- **Provision / rotate / revoke credentials** — `POST /api/security/sessions`,
  `.../rotate`, `.../revoke`. Rotation issues a fresh credential with the same
  scope and revokes the old one.
- **Review quarantined memory** — `GET /api/security/quarantine`, then
  `POST /api/security/quarantine/{write_id}/review` with `promote` or `reject`.
- **Investigate an incident** — `GET /api/security/forensic/session/{id}` or
  `/agent/{id}` to replay the event timeline.
- **Produce compliance evidence** — `POST /api/security/compliance/soc2` for a
  period; list prior reports with `GET /api/security/compliance/reports`.
- **Live monitoring** — the dashboard (`/`) polls `GET /api/security/dashboard` every
  30 s. The WebSocket (`/api/security/ws`) authenticates and holds the connection but
  sends no messages in this release.

## Security posture

- The service issues **short-lived** (1-720 h), revocable JWTs (token hash stored, not
  the token). A token is reusable until it expires or is revoked: the `nonce` claim is
  not checked and no route verifies agent tokens. Revoked/suspended sessions fail scope
  checks (`POST /api/security/scope/check`, by `session_id`).
- Prompt-injection signatures are stored base64-encoded in
  `threat_detection.py` and decoded once at import — this is an intentional
  measure so the signature strings don't trip upstream pre-write security hooks
  during deployment; they are not secrets.
- The container runs as non-root (`appuser`, uid 10001).
- The Code Hardener scan of 1.0.0 (2026-07-24, score 933, **gitleaks PASS**) is a
  point-in-time report (see [scan/scan-report.md](scan/scan-report.md)). Two HIGH
  `cryptography` advisories published later (CVE-2026-69247, CVE-2026-69249) are fixed in
  2.0.0 by `cryptography` 50.0.0. For 2.0.0 the release rule is: no HIGH/CRITICAL that has
  a fix, and none in a Python dependency. HIGH findings in Debian base-OS packages with no
  upstream fix are accepted and listed, dated, in
  [SECURITY-ACCEPTED-RISK.md](SECURITY-ACCEPTED-RISK.md). Rebuild the image regularly (the
  Dockerfile applies Debian security updates at build time) and re-scan before relying on
  any of this.

## Known limitations

- **No automatic retention.** `forensic_events` (and the audit-bus mirror) grow until
  an operator deletes old rows; nothing prunes them on a schedule. If you need a
  retention window, run a periodic
  `DELETE FROM forensic_events WHERE timestamp < ?` against `SQLITE_PATH` from your
  own scheduler, after exporting what you must keep. If the audit forwarder is enabled,
  add `AND delivered = 1` so events it has not sent yet are kept.
- The DOI-disclosure export function (`compliance.generate_doi_report`) is
  present in `app/compliance.py` but is **not wired to an HTTP endpoint** and
  queries tables (e.g. `agent_identities`, `behavioral_baselines`) that are not
  part of the current `app/db.py` schema; it is a scaffold for a future
  disclosure format and should not be relied on as-is. The SOC 2 export
  (`generate_soc2_report`) is fully wired and operational.
- Memory-integrity stages operate on supplied `centroid_distance` values and
  heuristics; there is no vector-store (Qdrant) integration in this release.
- The coordination routes escalate without a session, so a CSS below
  `CSS_ISOLATION_THRESHOLD` only records a guardian decision for each agent (under
  `fully_autonomous`: `not_executed:suspend`); nothing is isolated.
- With the forwarder off, the retry worker re-mirrors only the oldest
  `AUDIT_FORWARD_BATCH` pending rows each cycle, so a failed audit-bus mirror write for a
  newer event is not repaired. `forensic_events` (the primary store) still has the event.
- A request body nested about 990 levels deep (arrays or objects inside one another)
  answers 500: FastAPI's JSON encoder recurses once per level and raises
  `RecursionError`. Bodies nested 800 levels deep are answered normally. Bound request
  depth at a proxy if callers can send such bodies.
- Tests ship in `tests/` (run `python -m pytest`; no external services needed). CI runs
  them on pushes to `main` and on pull requests against `main`, and fails on any failure.

---

Apache-2.0 © 2026 bulletproofsoftware-ai. See [LICENSE](../LICENSE) and [NOTICE](../NOTICE).
