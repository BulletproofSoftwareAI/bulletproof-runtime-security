# Administrator guide

This guide covers configuration, autonomy, thresholds, storage, and operational
concerns for running `bulletproof-runtime-security`. All configuration is
env-driven (see `app/config.py` and [`.env.example`](../.env.example)).

## Required and key settings

| Variable | Default | Notes |
|----------|---------|-------|
| `RUNTIME_SECURITY_ADMIN_TOKEN` | *(empty)* | **Required.** Admin token for the control API. Unset → every route except `/health` returns 503 (fail closed); wrong/missing → 401. See [How to use → Authentication](HOW-TO-USE.md#authentication). Generate with `python3 -c "import secrets; print(secrets.token_urlsafe(32))"`. |
| `BROWSER_SIGNIN` | `1` | `0` switches the [sign-in with a browser](HOW-TO-USE.md#sign-in-with-a-browser) off. |
| `GOVERNANCE_AUDIT_INGEST_URL` | *(empty — off)* | Optional HTTP audit forwarder target, e.g. `http://127.0.0.1:8127/v1/audit/events`. Forwarding runs only when this **and** `GOVERNANCE_AUDIT_INGEST_HMAC_SECRET` are set. Details and the remaining `GOVERNANCE_AUDIT_INGEST_*` / `AUDIT_FORWARD_*` variables: [audit-forwarder.md](audit-forwarder.md). |
| `RUNTIME_SECURITY_JWT_SECRET` | *(empty)* | **Required to issue credentials.** Signs session JWTs (HS256). If empty, `POST /api/security/sessions` returns 503. Generate with `python3 -c "import secrets; print(secrets.token_hex(32))"`. |
| `RUNTIME_SECURITY_JWT_ISSUER` | `runtime-security` | `iss` claim of the issued tokens. |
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
  session to act on (a request without `session_id`, or a coordination score without
  `session_a` / `session_b`) or the state change is refused (the session is already revoked), the
  action is recorded as `not_executed:<action>` with `executed: false`.

The reason is recorded with the session: its state change in the forensic timeline says,
for example, `guardian:suspend: critical COORDINATION_FAILURE`, and the `reason` column of
`guardian_actions` holds the same cause. No API route lifts a suspension. A suspended
session can be revoked and a new one provisioned, or reinstated on the host with
`identity_lifecycle.transition_state(session_id, "AUTHENTICATE", reason="...")`. This is the
same for every cause.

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
`DATA_EXFILTRATION`/`COORDINATION_FAILURE`/`TOOL_ABUSE` → `suspend`, critical
`MEMORY_POISONING` → `isolate`, high `TOOL_ABUSE` → `throttle`.

Tool abuse is found in `tool_calls_per_min` samples: a sample of at least 5 times the
agent's mean before that sample is `high`, from 10 times it is `critical`. It starts after
`BASELINE_MIN_SESSIONS` samples; the two factors are fixed. A rate below
`TOOL_ABUSE_MIN_RATE` is never tool abuse. Its default is 20 calls a minute, because one
call every three seconds is still ordinary work, even for an agent that was idle before. A
value of 0 or less stops the service at startup. The minimum applies to tool abuse only: the
z-score check has none, and can suspend a session for a single call after a quiet baseline.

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
| Tool-abuse minimum rate (calls a minute) | `TOOL_ABUSE_MIN_RATE` | 20 |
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
(the default) rows stay `delivered = 0` and are only mirrored locally. In both cases the
same worker repairs the mirror: each run copies the newest events the mirror does not
have and then the next 50 batches (`AUDIT_FORWARD_BATCH` each) of a pass over
all of `forensic_events`, which starts again when it is through. So a failed mirror
write, or an emptied or replaced mirror, is made good over the following runs; with
forwarding off these are up to 300 s apart. To remove an event from the mirror for
good, delete it from `forensic_events` too. See
[audit-forwarder.md](audit-forwarder.md). A second worker
(`_expiry_worker`, every 60s) revokes expired sessions.

### Retention

`FORENSIC_DELETE_AFTER_DAYS` (whole days, 0 to 36500; anything else stops the service at
startup) deletes old events from `forensic_events` and from the audit-bus mirror.

- **The default is `0`: every event is kept.** An upgrade therefore never deletes an
  existing history. To switch retention off again, set `0` or remove the variable and
  restart; what was deleted does not come back.
- **The old name `FORENSIC_RETENTION_DAYS` has no effect.** The `.env.example` of 1.0.0 set it
  to 90, but no version ever deleted anything because of it. If it is still set, the
  service prints a warning at startup and deletes nothing; remove the line.
- **Only events the audit receiver has accepted in full, from 2.3.0 or later, are deleted**, by
  the time of the event. The table `forensic_acknowledged` lists them. Pending events
  (`delivered = 0`) and events the receiver rejected (`2`) are never deleted, however old.
- **Events delivered before 2.3.0 are never deleted automatically.** `delivered = 1` does not prove
  that a receiver has them: 1.0.0 set it without sending anything. This also applies to events
  that 2.2.0 delivers after you went back to it. An event that was still pending at the upgrade
  counts like a new one once 2.3.0 has delivered it.
- **The record does not say which receiver accepted an event.** After a switch to another receiver,
  retention also deletes events that only the old one has; they are not sent again. If you still
  need them, set `FORENSIC_DELETE_AFTER_DAYS=0` and restart before you switch, and turn retention on
  again only when the old receiver's events are copied or no longer needed. To keep them here for
  good instead, stop the service before the switch and run `DELETE FROM forensic_acknowledged;` on
  `SQLITE_PATH`: retention then never deletes the events accepted so far.
- **Events that were sent shortened are never deleted either.** When the details of an
  event exceed 16384 bytes, the receiver gets only their hash and size, so the full text
  exists only here. The same goes for details with a number that is not finite, which is sent as
  `null`. They stay until someone removes them by hand (see [Known limitations](#known-limitations)).
- The age is measured with the host's clock: a clock that jumps forward can remove
  acknowledged events early.
- So retention needs the [audit forwarder](audit-forwarder.md). While it is off
  nothing is deleted, not even events accepted earlier; the service says so at startup.
- It runs in the forwarder's worker, soon after the start and then about once an hour
  (later while the forwarder is backing off), at most 10000 events per run; a
  larger backlog continues in the worker's next cycle. Each run that deleted something
  records a `forensic.retention.pruned` event with the number and the cut-off time.
- A SOC 2 report or a forensic replay for a time before the cut-off counts only what is
  left. Create the reports you need first. The receiver was sent the deleted events in full, but
  this service cannot report on or replay its copy.
- SQLite reuses the space of deleted rows but does not make the file smaller. Run
  `VACUUM` with the service stopped for that.
- Other tables (threats, guardian actions, scores, outbound observations, memory checks,
  sessions) are not covered and keep growing. `forensic_acknowledged` gains one small row for each
  event accepted in full, also while the setting is `0`; the row goes when retention deletes the
  event.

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
  the token). A token is reusable until it expires or is revoked; the service does not
  check a token presented to it. Revoked/suspended sessions fail scope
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

- **Events are kept for ever unless retention is on, and it deletes only events that 2.3.0 or
  later delivered in full.** See [Retention](#retention). The other tables have no retention.
  To delete old events by hand, stop the service, export what you must keep and open
  `SQLITE_PATH` with `sqlite3`. Timestamps are compared as text, so write the limit like the
  stored ones, in UTC ISO format with a `T`:

  ```sql
  ATTACH '/security/audit_bus.sqlite' AS mirror;  -- your AUDIT_DB_PATH
  CREATE TEMP TABLE to_delete AS SELECT event_id FROM main.forensic_events
    WHERE
    delivered = 1 AND event_id IN (SELECT event_id FROM main.forensic_acknowledged) AND
    timestamp < '2026-01-01T00:00:00+00:00';
  SELECT count(*) FROM to_delete;  -- so many events go
  DELETE FROM mirror.audit_events WHERE event_id IN (SELECT event_id FROM to_delete);
  DELETE FROM main.forensic_events WHERE event_id IN (SELECT event_id FROM to_delete);
  DELETE FROM main.forensic_acknowledged WHERE event_id IN (SELECT event_id FROM to_delete);
  ```

  This selects events by the same rule as retention: accepted in full by the receiver, from 2.3.0
  or later. Without the line `delivered = 1 AND ...` it selects **every** event in
  `forensic_events` before the limit, including all those from before 2.3.0, pending and rejected
  ones, and the only full copy of those sent shortened. Leave that line out only if you have
  exported them or can do without them; if you never used the forwarder there is no other way,
  because no event is listed in `forensic_acknowledged`.

  Neither these commands nor retention delete an event that only the mirror has. After
  `SQLITE_PATH` was lost, recreated or restored from an older backup, that may be the only copy.
- Memory-integrity stages operate on supplied `centroid_distance` values and
  heuristics; there is no vector-store (Qdrant) integration in this release.
- A coordination alarm can suspend only the sessions the caller names (`session_a`,
  `session_b`), and only under `fully_autonomous`. The service checks that each session
  belongs to the named agent, not that it took part in what was scored.
- Tool abuse is measured from the rates callers send. An agent whose callers send no
  `tool_calls_per_min` samples, or whose usual rate is 0, is not covered by it, and neither
  is any rate below `TOOL_ABUSE_MIN_RATE`.
- Tests ship in `tests/` (run `python -m pytest`; no external services needed). CI runs
  them on pushes to `main` and on pull requests against `main`, and fails on any failure.

---

Apache-2.0 © 2026 bulletproofsoftware-ai. See [LICENSE](../LICENSE) and [NOTICE](../NOTICE).
