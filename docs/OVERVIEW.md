# Overview

`bulletproof-runtime-security` is a FastAPI service that watches AI agents at
runtime and produces the forensic evidence a security program needs. It
provisions short-lived agent identities, baselines and monitors behavior,
detects threats and data exfiltration, verifies memory-write integrity, scores
inter-agent coordination, and keeps an append-only audit trail — fronted by a
guardian agent that can act at an advisory, semi-autonomous, or fully-autonomous
level.

The service listens on port **8093** and exposes a JSON API under
`/api/security/*`, an authenticated WebSocket (`/api/security/ws`; it sends no messages
in this release), and an HTML dashboard at `/` that polls the JSON API every 30 s
(a browser signs in with the admin token).

## Components

The app orchestrates six components (see `app/components/`), backed by an audit
bus (`app/audit.py`), a compliance-report module (`app/compliance.py`), and a
SQLite persistence layer (`app/db.py`).

| Component | Module | Role |
|-----------|--------|------|
| **Identity lifecycle** | `identity_lifecycle.py` | Issues time-scoped JWT session credentials (reusable until expiry or revocation). Sessions move `PROVISION → AUTHORIZE → SUSPEND → REVOKE`; `AUTHENTICATE` and `MONITOR` are accepted state names that no code path enters. Rotation issues a new credential and revokes the old one at once. Scope (tools, data class) is enforced by `POST /api/security/scope/check`. |
| **Behavioral monitor** | `behavioral_monitor.py` | Builds per-agent baselines (mean/stddev/p95) via a running (Welford-style) update, then flags z-score anomalies once enough samples are collected. Also detects outbound volume spikes and new-host destinations. |
| **Memory integrity** | `memory_integrity.py` | Runs a 4-stage write pipeline (semantic consistency → fact verification → provenance → anomaly score). Writes that fail are **quarantined or rejected**, not silently dropped; operators promote or reject quarantined writes. |
| **Coordination scorer** | `coordination_scorer.py` | Records Component Synergy Score (CSS) for agent pairs and Tool Utilization Efficacy (TUE) per agent, and escalates to the guardian when thresholds are breached. A critical CSS alarm can suspend the sessions the caller names; without them it is only recorded. |
| **Threat detection** | `threat_detection.py` | Wired detectors: prompt injection (signature), memory poisoning, privilege escalation (scope), tool abuse (`tool_calls_per_min` samples against the agent's baseline); data exfiltration (volume + new host) is in the behavioral monitor. |
| **Guardian agent** | `guardian_agent.py` | Consumes signals from the other components and applies a decision matrix at the configured autonomy level. |
| **Audit** | `audit.py` | Append-only forensic event log mirrored (at-least-once, with retry) into a governance audit-bus database. Supports session/agent forensic replay. |
| **Compliance** | `compliance.py` | Generates SOC 2 Type II evidence reports from the recorded events. |

## Guardian autonomy levels

The guardian's behavior is set by `GUARDIAN_AUTONOMY`:

- **`advisory`** (default) — log only; an operator must review before any action
  is taken.
- **`semi_autonomous`** — low-impact actions (observe / warn / throttle) are recorded
  automatically; suspend / isolate / block are recommended but require an operator.
- **`fully_autonomous`** — suspend / isolate / block act on the session automatically.

Only these exact values are accepted; any other value stops the service at startup.
No operator notification is sent: decisions are recorded in `guardian_actions` and
emitted as `guardian.action.taken` audit events for your alerting to pick up.
`throttle` is a record for an upstream gateway; the service does not rate-limit agents.

## Data flow

1. A caller provisions a session for an agent → a JWT + `session_id` are issued.
2. As the agent runs, callers post behavioral samples, outbound observations,
   memory-write checks, coordination scores, and injection checks to the API.
3. Each detector emits structured events to the forensic log and, when a threat
   or anomaly is found, escalates to the **guardian**.
4. The guardian decides an action per its autonomy level and records it.
5. Every event is mirrored to the local audit bus (an insert-or-ignore copy; not
   tamper-evident) for later forensic replay or SOC 2 reporting. For tamper resistance,
   ship events with the HMAC-signed [audit forwarder](audit-forwarder.md) to a store
   you protect.

## Storage

- **SQLite** (`SQLITE_PATH`, default `./data/runtime_security.sqlite`; the container
  sets `/security/runtime_security.sqlite`) — all operational tables (sessions,
  baselines, threats, guardian actions, memory integrity events, coordination scores,
  forensic events, compliance reports). Schema is in `app/db.py`.
- **Audit bus SQLite** (`AUDIT_DB_PATH`, default `./data/audit_bus.sqlite`; the
  container sets `/security/audit_bus.sqlite`) — the mirrored governance event stream.
- There is no vector-store (Qdrant) connection: the memory-integrity stages operate on
  supplied `centroid_distance` values and heuristics.

See [OVERVIEW of endpoints and usage](HOW-TO-USE.md), [INSTALL](INSTALL.md), and
the [ADMINISTRATOR guide](ADMINISTRATOR.md).

---

Apache-2.0 © 2026 bulletproofsoftware-ai. See [LICENSE](../LICENSE) and [NOTICE](../NOTICE).
