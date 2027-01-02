# bulletproof-runtime-security

**Runtime security and SOC2-style evidence for AI agents: identity, behavior, threats, and memory integrity.**

![bulletproof-runtime-security — overview](docs/media/infographic.png)

`bulletproof-runtime-security` watches AI agents at runtime and produces the
forensic evidence a security program needs. It provisions short-lived agent
identities, baselines and monitors behavior, detects threats and data exfiltration,
verifies memory integrity, and keeps an append-only audit trail — with a guardian
agent that can act at an advisory, semi-autonomous, or fully-autonomous level.

## Components

| Component | Role |
|-----------|------|
| **Identity lifecycle** | Issues + revokes short-lived agent credentials (TTL 1-720 h, immediate revocation) |
| **Behavioral monitor** | Baselines agent behavior and flags anomalies (z-score); outbound volume spikes and new hosts that are not on your list |
| **Threat detection** | Records prompt-injection (signature), memory-poisoning, privilege-escalation and tool-abuse (call rate) threats |
| **Memory integrity** | Verifies memory writes; quarantines/rejects anomalous ones |
| **Guardian agent** | Acts per configured autonomy: advisory, semi-autonomous, or fully-autonomous |
| **Coordination scorer** | Records coordination and tool-use scores that callers send, and flags low ones; a critical coordination score can suspend the sessions it names |
| **Audit** | Append-only forensic audit trail (kept for ever by default; a retention period for delivered events can be switched on) |

## Run it

```bash
pip install -r requirements.txt
cp .env.example .env       # set RUNTIME_SECURITY_ADMIN_TOKEN, RUNTIME_SECURITY_JWT_SECRET, OUTBOUND_HOST_ALLOWLIST
uvicorn app.main:app --env-file .env --host 127.0.0.1 --port 8093
curl -s http://127.0.0.1:8093/health                                  # public
curl -s -H "Authorization: Bearer $RUNTIME_SECURITY_ADMIN_TOKEN" \
     http://127.0.0.1:8093/api/security/dashboard                     # everything else needs the token
```

A dashboard is served at `/`. It needs the admin token like every route except `/health`,
and a browser does not send it by itself: put the dashboard behind a reverse proxy that adds
`X-Security-Token` ([How to use → Authentication](docs/HOW-TO-USE.md#authentication)).

### With Docker Compose

```bash
cp .env.example .env
sed -i.bak -e "s/^RUNTIME_SECURITY_JWT_SECRET=.*/RUNTIME_SECURITY_JWT_SECRET=$(openssl rand -hex 32)/" \
           -e "s/^RUNTIME_SECURITY_ADMIN_TOKEN=.*/RUNTIME_SECURITY_ADMIN_TOKEN=$(openssl rand -hex 32)/" .env && rm .env.bak
docker compose up -d --wait   # pulls the published 2.1.0 image (pinned by digest in compose.yaml)
curl -s http://127.0.0.1:8093/health
TOKEN=$(sed -n 's/^RUNTIME_SECURITY_ADMIN_TOKEN=//p' .env)
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8093/api/security/dashboard
```

[`compose.yaml`](compose.yaml) pulls the published 2.1.0 image (pinned by digest; non-root uid 10001),
reads `.env`, keeps both
SQLite databases on the named volume `security-data` (mounted at `/security`; these paths win
over `SQLITE_PATH` / `AUDIT_DB_PATH` in `.env`) and publishes `127.0.0.1:8093`
(`RUNTIME_SECURITY_PORT` in `.env` moves it). `docker compose down` stops it; `down -v` also
deletes the volume and the audit trail with it.

### With plain Docker

```bash
docker build -t bulletproof-runtime-security .
docker volume create bulletproof-runtime-security-data
docker run -d --name bulletproof-runtime-security --env-file .env \
  -e SQLITE_PATH=/security/runtime_security.sqlite -e AUDIT_DB_PATH=/security/audit_bus.sqlite \
  -v bulletproof-runtime-security-data:/security -p 127.0.0.1:8093:8093 bulletproof-runtime-security
curl -s http://127.0.0.1:8093/health
```

Ports follow the suite's shared table:
[bulletproof-marketplace/PORTS.md](https://github.com/BulletproofSoftwareAI/bulletproof-marketplace/blob/main/PORTS.md)
(runtime-security owns 8093).

The service only records what callers send it: agents (or a gateway in front of them) call its
API. The event router's bridge daemon can be one such feeder; the suite does not run it. See
[docs/HOW-TO-USE.md](docs/HOW-TO-USE.md).

## Configuration

Everything is env-driven — see [`.env.example`](.env.example). Some settings the code
reads are not in that file: `CSS_REVIEW_THRESHOLD`, `CSS_ISOLATION_THRESHOLD`,
`TUE_WINDOW_SIZE`, `TUE_DEGRADED_THRESHOLD`, `TUE_DEGRADED_WINDOWS`,
`DASHBOARD_REFRESH_SEC`, `RUNTIME_SECURITY_JWT_ISSUER`, `GOVERNANCE_AUDIT_INGEST_KEY_ID`
and the audit forwarder's `AUDIT_FORWARD_BATCH`, `AUDIT_FORWARD_INTERVAL_SEC` and
`AUDIT_FORWARD_TIMEOUT_SEC`. The [Administrator guide](docs/ADMINISTRATOR.md) and
[Audit forwarder](docs/audit-forwarder.md) list every one. Key settings:

- **`RUNTIME_SECURITY_ADMIN_TOKEN`** — required; every route except `/health` refuses
  requests until it is set (fail closed: HTTP 503), and answers 401 without it. Send it as
  `Authorization: Bearer <token>` or `X-Security-Token: <token>`. The WebSocket takes the
  same headers, or `Sec-WebSocket-Protocol: bearer, <token>` from a browser; it does **not**
  accept a `?token=` query parameter, because query strings are written to access logs
  (the service also redacts credential-like query parameters from uvicorn's logs). See
  [How to use → Authentication](docs/HOW-TO-USE.md#authentication).
- **`RUNTIME_SECURITY_JWT_SECRET`** — required; signs the API's JWTs.
- **`GOVERNANCE_AUDIT_INGEST_URL`** + **`GOVERNANCE_AUDIT_INGEST_HMAC_SECRET`** — optional,
  off by default: forward audit events over HTTP to an external audit-ingest receiver
  (e.g. the Bulletproof governance plugin on port 8127). See
  [Audit forwarder](docs/audit-forwarder.md).
- **`OUTBOUND_HOST_ALLOWLIST`** — comma-separated hosts guarded agents may reach.
  **Set this to your own allowed hosts.**
- **`GUARDIAN_AUTONOMY`** — `advisory` (log only; operator review required — the
  default) | `semi_autonomous` (observe/warn/throttle recorded automatically;
  suspend/isolate/block need an operator) | `fully_autonomous` (suspends or revokes the
  session itself). Exact lower-case values only: any other value (`Advisory`,
  `fully-autonomous`, empty) stops the service at startup with an error naming the
  allowed values. This service sends no operator notifications: every decision is
  recorded in `guardian_actions` and emitted as a `guardian.action.taken` audit event for
  your own alerting to consume. `throttle` is a record for an upstream gateway to
  enforce; the service does not rate-limit agents.
- **`FORENSIC_RETENTION_DAYS`** — `0` (the default) keeps every event. A number of days deletes
  older events once the audit-ingest receiver has acknowledged them; events it has not received
  are never deleted, nor are large ones it received shortened, so this needs the forwarder. See
  [Administrator guide → Retention](docs/ADMINISTRATOR.md#retention).
- Detection thresholds (z-scores, sigmas, TTLs) are all tunable via env.
- The bind address and port are uvicorn's `--host` / `--port` flags; the app reads no
  host or port variable.

### Not implemented

These were described in earlier docs but do not exist in this release:

- No Qdrant integration: memory integrity scores the caller-supplied
  `centroid_distance`; nothing connects to a vector store.
- No server push on the WebSocket: `/api/security/ws` authenticates and holds the
  connection but sends no messages. The dashboard refreshes by polling every 30 s.
- No operator notification channel: alert on `guardian.action.taken` events in your own
  alerting or SIEM, for example through the [audit forwarder](docs/audit-forwarder.md).
- No revocation grace window: revoke and rotate revoke the old credential at once.
- No agent-token verification: the service issues and revokes agent tokens but does not
  check one presented to it. Tokens are reusable until they expire or are revoked. Agents
  are checked through `POST /api/security/scope/check` by `session_id`.
- The audit bus mirror is a plain insert-or-ignore copy, not tamper-evident (no hash
  chain or signature). Use the HMAC-signed [audit forwarder](docs/audit-forwarder.md) to
  ship events to a store you protect.

## Place in the Bulletproof suite

[bulletproofsoftware](https://github.com/BulletproofSoftwareAI/bulletproofsoftware) runs
the Bulletproof tools as one Docker Compose stack.
[Bulletproof suite v1.1.0](https://github.com/BulletproofSoftwareAI/bulletproofsoftware/releases/tag/v1.1.0)
records:

- **Pinned release.** `components.lock` pins this repo at tag `v2.1.0`, commit
  `ae6be88fe10db6e5daa15f6042e73d3ffe97054e`, for the `python-services` image.
- **How it is built there.** `build/components/runtime-security.sh` installs the app under
  `/opt/bp/runtime-security` in a venv filled from a hash-pinned requirements file, on the
  image's Python 3.14. `build/components/runtime-security.overrides` changes three of
  v2.1.0's pins to releases with Python 3.14 wheels (`pydantic` 2.14.1, `pyyaml` 6.0.3,
  `numpy` 2.5.4) and leaves out `qdrant-client`, which `requirements.txt` pins but `app/`
  never imports. The build stops if the app's code names a module that was left out.
- **How it runs there.** It has its own container, `bulletproofsoftware-runtime-security`
  by default, from the `python-services` image. The service listens on `127.0.0.1:8093`
  inside it and is reached only through that container's relay on port 8180, by the front
  door and the home app. Its admin token and JWT secret come from its own secrets
  directory, and its SQLite databases and reports are on the `runtime-security-data`
  volume.
- **API access there.** The front door routes `/api/runtime-security/*` to this service
  only for a signed-in admin, and this service's own `RUNTIME_SECURITY_ADMIN_TOKEN` still
  applies.

Earlier suite releases: v1.0.0 pins `v2.0.9`, v1.0.1 to v1.0.6 pin `v2.0.10`; v1.0.7 and
[v1.0.8](https://github.com/BulletproofSoftwareAI/bulletproofsoftware/releases/tag/v1.0.8) pin `v2.1.0`.

## Development

```bash
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest
```

## Versions and updates

The release version lives in one place, `app/__init__.py` (`__version__`), and is
reported by `GET /health` and the OpenAPI metadata. Changes and any configuration
migration you must do when upgrading are listed in [CHANGELOG.md](CHANGELOG.md).

## Documentation

- [Overview](docs/OVERVIEW.md) — components, data flow, autonomy levels
- [Install](docs/INSTALL.md) — run from source or Docker
- [How to use](docs/HOW-TO-USE.md) — full API reference
- [Administrator guide](docs/ADMINISTRATOR.md) — configuration, thresholds, operations
- [SBOM](docs/SBOM.md) — software bill of materials ([CycloneDX](docs/bulletproof-runtime-security.cyclonedx.json))
- [Security scan report](docs/scan/scan-report.md) — Code Hardener scan of 1.0.0 on
  2026-07-24 (score 933). It is a point-in-time report: two HIGH advisories against the
  then-pinned `cryptography` 48.0.1 (CVE-2026-69247, CVE-2026-69249) were published later
  and are fixed in 2.0.0 (`cryptography` 50.0.0).
- [Accepted security risk](docs/SECURITY-ACCEPTED-RISK.md) — current state of the release
  container image (`trivy image`, regenerated 2026-11-28 for 2.0.10): no fixable
  HIGH/CRITICAL and none in the Python dependencies, but **53 HIGH findings in Debian
  base-OS packages that have no fix yet**, listed there and picked up by a rebuild once
  Debian ships fixes.

## Media

An overview lives in [`media/`](media/): a
[briefing document](media/system-overview.md), a
[slide deck](media/bulletproof-runtime-security-deck.pdf) and a narrated
[explainer video](media/system-overview.mp4). The overview infographic is
[`docs/media/infographic.png`](docs/media/infographic.png) (shown above). They describe 2.1.0;
the video is still the one for 2.0.9. `docs/` describes the current release.

## License

Apache-2.0 © 2026 bulletproofsoftware-ai. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
