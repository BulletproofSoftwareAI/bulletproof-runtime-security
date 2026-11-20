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
| **Behavioral monitor** | Baselines agent behavior and flags anomalies (z-score); outbound volume spikes and new hosts |
| **Threat detection** | Records prompt-injection (signature), memory-poisoning and privilege-escalation threats |
| **Memory integrity** | Verifies memory writes; quarantines/rejects anomalous ones |
| **Guardian agent** | Acts per configured autonomy: advisory, semi-autonomous, or fully-autonomous |
| **Coordination scorer** | Scores multi-agent coordination for isolation/review thresholds |
| **Audit** | Append-only forensic audit trail (kept until you delete it; no automatic pruning) |

## Run it

```bash
pip install -r requirements.txt
cp .env.example .env       # set RUNTIME_SECURITY_ADMIN_TOKEN, RUNTIME_SECURITY_JWT_SECRET, OUTBOUND_HOST_ALLOWLIST
uvicorn app.main:app --env-file .env --host 127.0.0.1 --port 8093
curl -s http://127.0.0.1:8093/health                                  # public
curl -s -H "Authorization: Bearer $RUNTIME_SECURITY_ADMIN_TOKEN" \
     http://127.0.0.1:8093/api/security/dashboard                     # everything else needs the token
```

Or via Docker (`Dockerfile` included; runs as non-root uid 10001). A dashboard is served at `/`.

## Configuration

Everything is env-driven — see [`.env.example`](.env.example). Some settings the code
reads are not in that file (the coordination and TUE thresholds, `DASHBOARD_REFRESH_SEC`,
`RUNTIME_SECURITY_JWT_ISSUER` and the audit forwarder's batch, interval and timeout); the
[Administrator guide](docs/ADMINISTRATOR.md) and [Audit forwarder](docs/audit-forwarder.md)
list every one. Key settings:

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
- Detection thresholds (z-scores, sigmas, TTLs) are all tunable via env.
- The bind address and port are uvicorn's `--host` / `--port` flags; the app reads no
  host or port variable.

### Not implemented

These were described in earlier docs but do not exist in this release:

- No Qdrant integration: memory integrity scores the caller-supplied
  `centroid_distance`; nothing connects to a vector store.
- No server push on the WebSocket: `/api/security/ws` authenticates and holds the
  connection but sends no messages. The dashboard refreshes by polling every 30 s.
- No operator notification channel (see `GUARDIAN_AUTONOMY` above).
- No revocation grace window: revoke and rotate revoke the old credential at once.
- No tool-abuse endpoint: `threat_detection.detect_tool_abuse` exists as a library
  function, but no route calls it.
- No agent-token verification route: `identity_lifecycle.verify_token` is a library
  function; tokens are reusable until they expire or are revoked (there is no
  one-time-use check). Agents are checked through `POST /api/security/scope/check` by
  `session_id`.
- The audit bus mirror is a plain insert-or-ignore copy, not tamper-evident (no hash
  chain or signature). Use the HMAC-signed [audit forwarder](docs/audit-forwarder.md) to
  ship events to a store you protect.

## Place in the Bulletproof suite

[bulletproofsoftware](https://github.com/BulletproofSoftwareAI/bulletproofsoftware)
installs the Bulletproof toolset as one Docker Compose stack. Its release one is
in progress and not published yet; this is what its `main` branch holds today.

- **Pinned release.** `components.lock` pins this repo at tag `v2.0.9`, commit
  `afe807854d8e34e25d43c0369c89c2ca960ef9c8`, for the `python-services` image.
  This repo's `main` is at that commit.
- **How it is built there.** `build/components/runtime-security.sh` installs the
  app under `/opt/bp/runtime-security` in a venv filled from a hash-pinned
  requirements file, on that image's Python 3.14. The stack changes some of this
  repo's pins, each with its reason, in `build/components/runtime-security.overrides`:
  newer `pydantic`, `pyyaml` and `numpy` releases that have Python 3.14 wheels.
  It also leaves out `qdrant-client`, which `requirements.txt` still pins but
  `app/` never imports. The build stops if the app's code names a module that was
  left out.
- **How it runs there.** It has its own container,
  `bulletproofsoftware-runtime-security`, from the `python-services` image. The
  service listens on `127.0.0.1:8093` inside it and is reached only through that
  container's relay on port 8180, by the front door and the home app. Its admin
  token and JWT secret come from its own secrets directory, and its SQLite
  databases and reports are on the `runtime-security-data` volume.
- **API access there.** The front door routes `/api/runtime-security/*` to this
  service only for a signed-in admin, and then this service's own
  `RUNTIME_SECURITY_ADMIN_TOKEN` still applies.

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
- [Accepted security risk](docs/SECURITY-ACCEPTED-RISK.md) — current state of the 2.0.0
  container image (`trivy image`, 2026-10-29): no fixable HIGH/CRITICAL and none in the
  Python dependencies, but **44 HIGH findings in Debian base-OS packages that have no fix
  yet**, listed there and picked up by a rebuild once Debian ships fixes.

## Media

A NotebookLM-generated overview lives in [`media/`](media/): a narrated
[explainer video](media/system-overview.mp4), a
[briefing document](media/system-overview.md), and a
[slide deck](media/bulletproof-runtime-security-deck.pdf). The overview infographic is
[`docs/media/infographic.png`](docs/media/infographic.png) (shown above).

## License

Apache-2.0 © 2026 bulletproofsoftware-ai. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
