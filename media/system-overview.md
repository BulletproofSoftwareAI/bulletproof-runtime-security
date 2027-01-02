# bulletproof-runtime-security 2.1.0: system overview

This page describes bulletproof-runtime-security 2.1.0, released 2026-12-19. The README and `docs/` say more about each
part.

## What it does

bulletproof-runtime-security is one service on port 8093. AI agents, or a gateway in front of them, tell it what
they do. It checks what they report, records what it finds, and can suspend or end an agent's session.

It only knows what callers send. An agent that reports nothing is not seen.

## The parts

| Part | What it does |
|---|---|
| Identity | Issues a credential to an agent for 1 to 720 hours, with a list of what it may use. Revoking works at once. |
| Behavior | Learns what is normal for each agent and measure, and reports values far from it. |
| Outbound traffic | Reports a new host that is not on your list, and a sudden rise in the amount sent. |
| Threats | Looks for known prompt-injection patterns in a text. |
| Memory | Checks a memory write before it is kept. A suspicious one is held for review or rejected. |
| Coordination | Records teamwork and tool-use scores that callers send, and flags low ones. |
| Guardian | Decides what follows from a finding. |
| Audit trail | Records findings, guardian decisions and credential changes, for replay and for SOC 2 reports. Normal reports are not in it. |

## What the guardian may do

You choose one of three levels with `GUARDIAN_AUTONOMY`. A wrong value stops the service at the start.

| Level | What happens |
|---|---|
| `advisory` (default) | Findings are recorded. A person acts. |
| `semi_autonomous` | Observe, warn and throttle are recorded as done. Suspend, isolate and block are only recommended. |
| `fully_autonomous` | The guardian also suspends the session or revokes its credential. |

- An unusual value gives a warning. From 1.5 times the threshold on, it is critical, and the guardian suggests to suspend.
- Without a session in the request the guardian cannot suspend anything. It then records `not_executed`.
- `throttle` is a note for your gateway. The service does not slow down agents.
- With full autonomy, anyone who can send samples for an agent can get its session suspended. Protect that route.

## Access

Every route except `/health` needs the admin token from `RUNTIME_SECURITY_ADMIN_TOKEN`. Without one on the server, those
routes answer 503. A missing or wrong token gets 401. Tokens in a query string are not accepted, because they
would be written to logs. A person opens the dashboard at `/`, enters the
token in a form and stays signed in for up to 12 hours. There are no personal accounts.

## Health

Since 2.1.0 `GET /health` follows health/v1, the suite's common format. It answers `ok`, `degraded` when the last
audit forward failed, or `down` with HTTP 503 when its store cannot be used. It never shows the token.

## Audit trail

Events are kept in SQLite. By default nothing is removed automatically. With `FORENSIC_DELETE_AFTER_DAYS` set, older events
are deleted once the audit receiver has accepted them in full; undelivered or shortened events, and events delivered before 2.3.0, never are. A SOC 2 report for a period lists
the controls CC6.1, CC6.3, CC6.7, CC7.1, CC7.2, CC7.3 and CC9.1 and counts the events. It does not say which event belongs
to which control.

The local copy is not tamper-evident. To keep events in a store you protect, set
`GOVERNANCE_AUDIT_INGEST_URL` and `GOVERNANCE_AUDIT_INGEST_HMAC_SECRET`. The service then sends them signed, and
tries again when the receiver is away. This is off by default.

## Install

Docker Compose is the shortest way. Copy `.env.example` to `.env` and set the two required values, the admin token and
`RUNTIME_SECURITY_JWT_SECRET`. The README has a command that fills in random ones.

```bash
docker compose up -d --wait
curl -s http://127.0.0.1:8093/health
```

The release image is signed and has a list of its parts (SBOM). It runs without root rights. It also runs from source
with Python 3.12. In the Bulletproof suite it is part of the installation.

## Known limits

- Prompt injection is found by patterns. A reworded attack is not found.
- Outbound hosts are compared by name. The service does not block network traffic.
- One very large value makes later unusual values of the same measure harder to see.
- It sends no notifications. Your own alerting can read the events.
- The WebSocket sends no messages. The dashboard asks again every 30 seconds.
- There is no connection to a vector database. The memory check uses the distance the caller gives.
- No route checks an agent's credential. Agents are checked by session with `POST /api/security/scope/check`.
