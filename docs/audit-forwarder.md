# Audit Event Forwarder

The audit forwarder is **optional and off by default**. When enabled, it sends runtime security events to an external audit-ingest receiver over HTTP — for example the receiver shipped with the Bulletproof governance plugin, which listens on `127.0.0.1:8127` by default. Events are always written to the local forensic store first; the forwarder only adds delivery to the receiver, queued locally and retried with exponential backoff if delivery fails.

Forwarding runs only when **both** `GOVERNANCE_AUDIT_INGEST_URL` and `GOVERNANCE_AUDIT_INGEST_HMAC_SECRET` are set. Typical values:

| Where the service runs | `GOVERNANCE_AUDIT_INGEST_URL` |
|---|---|
| Directly on the host (uvicorn) | `http://127.0.0.1:8127/v1/audit/events` |
| In Docker, receiver on the host | `http://host.docker.internal:8127/v1/audit/events` (add `extra_hosts: ["host.docker.internal:host-gateway"]` on Linux) |

## Configuration

| Environment Variable | Default | Purpose |
|---|---|---|
| `GOVERNANCE_AUDIT_INGEST_URL` | (empty — forwarding off) | Receiver endpoint URL |
| `GOVERNANCE_AUDIT_INGEST_HMAC_SECRET` | (empty — forwarding off) | Shared HMAC key for signing requests |
| `GOVERNANCE_AUDIT_INGEST_KEY_ID` | `runtime-security` | Producer identity (sent in `X-Audit-Key-Id` header) |
| `AUDIT_FORWARD_INTERVAL_SEC` | `10` | Retry worker loop interval (seconds) |
| `AUDIT_FORWARD_BATCH` | `100` | Events per batch POST request |
| `AUDIT_FORWARD_TIMEOUT_SEC` | `3.0` | HTTP request timeout |

## Event Types

The forwarder maps 18 local `forensic_events` row types to governance `EventType` values with the `security.*` prefix:

```
RS_EVENT_TYPE_MAP = {
    "identity.state.transitioned": "security.identity_transition",
    "identity.scope.violation": "security.escalation_blocked",
    "identity.state.transition_denied": "security.escalation_blocked",
    "identity.rotation.denied": "security.escalation_blocked",
    "threat.injection.detected": "security.threat_detected",
    "threat.poisoning.detected": "security.threat_detected",
    "threat.tool_abuse.detected": "security.tool_abuse",
    "threat.privilege_escalation.detected": "security.threat_detected",
    "threat.exfil.new_host": "security.exfiltration_alert",
    "threat.exfil.volume_spike": "security.exfiltration_alert",
    "behavioral.anomaly.detected": "security.behavioral_anomaly",
    "memory.integrity.quarantined": "security.quarantine_action",
    "memory.integrity.rejected": "security.memory_integrity",
    "memory.integrity.promoted": "security.quarantine_action",
    "guardian.action.taken": "security.guardian_action",
    "coordination.css.critical.breach": "security.coordination_alert",
    "coordination.css.threshold.breach": "security.coordination_alert",
    "coordination.tue.degraded": "security.coordination_alert",
}
```

Unknown event types fall back to `security.runtime_event`.

## Delivery Semantics

**At-least-once from container, exactly-once in host store.**

1. **Local mirror:** Events are inserted into the local `forensic_events` table with `delivered=0` (pending).
2. **Retry worker:** Background task attempts delivery every `AUDIT_FORWARD_INTERVAL_SEC` seconds.
3. **On HTTP 200 response:** Event marked `delivered=1` (done). Duplicate POST returns the same 200 status.
4. **On per-event "rejected" inside a 200 response:** Event marked `delivered=2` (permanently rejected). Not retried.
5. **On any non-200 response (401, 403, 404, 422, 429, 5xx):** Event stays `delivered=0`. Retried with exponential backoff (ForwardError exception). Logged with reason.

## Health / Monitoring

The forwarder exports status in the container health endpoint:

```
GET /health
{
  "status": "ok",
  "service": "runtime-security",
  "audit_forwarder": {
    "enabled": true,
    "pending_last_batch": 42,
    "last_success_at": "2026-10-07T17:12:00.456+00:00",
    "last_error": null,
    "last_error_at": null
  }
}
```

**Fields:**

- **`enabled`:** true if both the ingest URL and the ingest secret are configured; false if disabled.
- **`pending_last_batch`:** Count of events in the last batch attempted (0 = none pending).
- **`last_success_at`:** Timestamp of last successful POST.
- **`last_error`:** Last error message, e.g. `rate_limited`, `http 401`, `http 503 (retry-after 5)`, `transport: ConnectError`, `http 400 invalid json (2 held, not quarantined)`, `ingest url not set`, `ingest secret not set`. It is **not cleared** by a later success; compare `last_error_at` with `last_success_at` to tell whether it is current.
- **`last_error_at`:** When the error occurred.

## Retry Behavior

Backoff strategy (default `AUDIT_FORWARD_INTERVAL_SEC=10`):

1. **Success with a full batch (100+ events):** 1 second delay to keep draining
2. **Success with partial batch:** 10 seconds until next attempt
3. **Exponential backoff on failure:** Double the previous delay (floor 1 s), starting from the 10-second interval
   - 1st failure: 20 s
   - 2nd failure: 40 s
   - 3rd failure: 80 s
   - 4th failure: 160 s
   - 5th+ failure: 300 s (cap is the module constant `AUDIT_FORWARD_MAX_BACKOFF_SEC = 300.0` in `app/main.py`; not an environment variable)
4. **429 (rate-limited):** Backoff is at least the `Retry-After` value from the header
5. **Reset on success:** Back to the configured interval (10 s default)

## Disabling Delivery

Forwarding is disabled (the default) if `GOVERNANCE_AUDIT_INGEST_URL` or `GOVERNANCE_AUDIT_INGEST_HMAC_SECRET` is empty or unset:

- Forwarder disabled (status `enabled: false`)
- Events queued locally in `forensic_events` with `delivered=0` and mirrored to the local audit-bus SQLite (`AUDIT_DB_PATH`)
- No HTTP requests attempted
- Health endpoint shows `"last_error": "ingest url not set"` (or `"ingest secret not set"` when only the secret is missing)
- On every retry attempt while disabled **and at least one row is pending**, `last_error` is set and `last_error_at` is updated (an empty outbox records nothing)

To enable, set both variables and restart the service. Pending events are retried. A successful attempt sets `last_success_at`; it does not clear `last_error`.

## Event Payload Normalization

Before transmission, the forwarder normalizes numeric payloads:

- **Non-finite floats** (NaN, +/-Infinity, overflowing literals like `1e999`) are converted to `null` at any depth in the request
- **allow_nan=False** prevents the encoder from emitting bare NaN/Infinity literals in JSON

This prevents 400 "invalid json" responses from the receiver. Legacy events already stored with non-finite values **are** transmitted, with those values converted to `null` when the stored payload is parsed (`_parse_payload`).

## Poison Event Quarantine

If the receiver responds with HTTP 400 and the JSON body's `error` field is exactly `"invalid json"` (not a substring match):

1. The batch triggers **bisection**: the forwarder splits it in half and retries each half separately
2. The isolated bad event is located and logged
3. **Sibling-ack rule**: the isolated event is marked `delivered=2` (quarantine) only if a *sibling* event in the batch was acknowledged (`inserted`/`duplicate`) by a request sent **AFTER** that isolated event's own failing request. This proves the receiver accepted valid events after rejecting this one. If no such later ack exists (a 1-event outbox, every half drew 400, or the poison event was last), the receiver may be systemically broken rather than fed a bad event, so the rows stay `delivered=0`, the cycle reports a failure, and the worker backs off like any transient error
4. **Per-cycle cap**: at most `MAX_QUARANTINE_PER_CYCLE` (10) events are quarantined per cycle. Bisection stops once more than 10 events have been isolated, bounding the requests a broken receiver can draw; isolated events over the cap stay `delivered=0`, the cycle reports a failure, and they are retried next cycle
5. Results from earlier halves that were already acknowledged (200) are committed if a 429/transport error interrupts bisection
6. Log format: `[audit-forward] quarantined <event_id>: http 400 invalid json`; an isolated event left pending logs `[audit-forward] held <event_id>: http 400 invalid json, not quarantined (no sibling acknowledged after it | cap reached)`

Quarantined events are never retried. All other 400 responses keep rows at `delivered=0` and retry with backoff.

## Retry-After Header Handling

The `Retry-After` response header (if present and non-empty) is parsed as:

1. If the value parses as a non-negative finite number of seconds (decimals accepted), use it
2. If the header is missing, unparsable, non-finite (NaN, Infinity) or negative, default to 5 seconds
3. Cap the result at 300 seconds (`MAX_RETRY_AFTER_SEC` in `app/audit_forwarder.py`)

## Error Handling

| Error | Action |
|---|---|
| 200 | Mark `delivered=1` or `delivered=2` per per-event result. |
| 400 (invalid json) | Trigger bisection; quarantine an isolated poison event as `delivered=2` only if a sibling was acknowledged by a request sent AFTER the isolated event's own failing request (max 10 per cycle); otherwise rows stay `delivered=0` and back off. |
| 400 (other) | Transient error; retry with backoff (rows stay `delivered=0`). |
| 401, 403, 404 | Transient error; retry with backoff (may eventually be rejected by receiver). |
| 413 | Transient error; retry with backoff. `audit._fit_body` cuts each batch to the longest prefix that fits 524,288 bytes to avoid this. |
| 422 | Schema error; retried as a ForwardError (transient). |
| 429 | Rate-limited; retry with backoff using at least the `Retry-After` header value (parsed, non-finite→5s, capped at 300s). |
| 5xx | Transient; retry with backoff. |
| Timeout / network error | Transient; retry with backoff. |

## Local Storage

Pending events live in the container's local SQLite `forensic_events` table:

```
forensic_events
├── event_id (UUID, PK)
├── ... event fields ...
├── delivered (int)
│   ├── 0 = pending
│   ├── 1 = delivered to host
│   └── 2 = rejected (permanent)
└── ... timestamps ...
```

On container restart:
- Existing `delivered=0` rows are picked up by the retry worker
- `delivered=1` rows are not re-sent (idempotency key `event_id`)
- `delivered=2` rows stay rejected

By default all rows are kept. With `FORENSIC_DELETE_AFTER_DAYS` set, rows older than that are
deleted if they are also listed in the table `forensic_acknowledged`. Since 2.3.0 the forwarder
adds an event there when the receiver has accepted it in full. `delivered=1` alone is not enough:
1.0.0 set it without sending anything. Events whose details exceed 16384 bytes are not listed,
because the receiver gets only their hash and size. The table does not name the receiver: read the
administrator guide before you switch to another one
([Administrator guide → Retention](ADMINISTRATOR.md#retention)).

## Integration with Governance

Once an event is successfully POSTed (2xx response), the governance plugin's receiver writes it to its own audit database (`audit.db` in the governance plugin's data directory, which its own configuration sets) through the single-writer `AuditBus`. The forwarder tracks delivery status locally but never reads back from the host.

See the governance [audit-ingest receiver documentation](https://github.com/BulletproofSoftwareAI/bulletproof-governance-plugin/blob/main/docs/audit-ingest-receiver.md) for rate limits, validation rules, and rejection reasons.
