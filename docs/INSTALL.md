# Installation

`bulletproof-runtime-security` is a single FastAPI service (Python 3.12). It has
no required external services to boot — it persists to local SQLite and needs two
settings, an admin token and a JWT secret (see [Minimum configuration](#minimum-configuration)).

## Requirements

- Python 3.12 (matches the Docker base image), or Docker.
- The Python dependencies pinned in [`requirements.txt`](../requirements.txt):
  `fastapi`, `starlette`, `uvicorn[standard]`, `httpx`, `anyio` (floor), `pyyaml`,
  `jinja2`, `pydantic`, `qdrant-client`, `numpy`, `PyJWT`, `cryptography`. The app code
  does not import `pyyaml` or `qdrant-client`, and HS256 signing does not use
  `cryptography`; they are installed by the pinned set and listed in the
  [SBOM](SBOM.md).

## Run from source

```bash
pip install -r requirements.txt
cp .env.example .env       # then edit .env (see below)
uvicorn app.main:app --env-file .env --host 127.0.0.1 --port 8093
```

This binds to loopback only, like the README and `compose.yaml`. Use `--host 0.0.0.0`
only when other machines must reach the API, and then behind TLS and a firewall.

> The app does not load `.env` by itself — pass it with uvicorn's
> `--env-file .env` (or export the variables in your shell) so the values in
> your `.env` actually take effect.

The health probe is <http://localhost:8093/health> (public). The dashboard at
<http://localhost:8093/> needs the admin token: opened directly in a browser it answers
401, because a browser does not send the header. Serve it through a reverse proxy that
adds `X-Security-Token` ([How to use → Authentication](HOW-TO-USE.md#authentication)).

### Minimum configuration

Two variables are required:

```bash
# .env
RUNTIME_SECURITY_ADMIN_TOKEN=<random token>   # python3 -c "import secrets; print(secrets.token_urlsafe(32))"
RUNTIME_SECURITY_JWT_SECRET=<random 64-hex>   # python3 -c "import secrets; print(secrets.token_hex(32))"
```

If `RUNTIME_SECURITY_ADMIN_TOKEN` is unset, the service starts and answers
`/health`, but every other route (dashboard included) returns **503** — it fails
closed rather than exposing an unauthenticated control API. Clients send the token
as `Authorization: Bearer <token>` or `X-Security-Token: <token>`; see
[How to use → Authentication](HOW-TO-USE.md#authentication).

If `RUNTIME_SECURITY_JWT_SECRET` is unset, `POST /api/security/sessions` returns
**503** because it refuses to mint unsigned credentials.

The HTTP audit forwarder is optional and off by default; see
[audit-forwarder.md](audit-forwarder.md) to enable it.

You should also set `OUTBOUND_HOST_ALLOWLIST` to **your own** allowed hosts so
the exfiltration detector knows which destinations are expected.

See [`.env.example`](../.env.example) and the [ADMINISTRATOR guide](ADMINISTRATOR.md)
for the full list of tunables.

## Run with Docker

The simplest container install is Docker Compose: see
[README → With Docker Compose](../README.md#with-docker-compose) and
[`compose.yaml`](../compose.yaml).

The `compose.yaml` inside a release tag names the image of the release before it, because an image
digest exists only after the release. Every release after 2.2.0 therefore attaches
`bulletproof-runtime-security-docker-compose.yml`: the same file, set to exactly that release's
image. To install one release, check out its tag and put that file in place of `compose.yaml`.
Set `v` to the release, newer than 2.2.0. On macOS, write `shasum -a 256` for `sha256sum`:

```bash
v=X.Y.Z
base=https://github.com/BulletproofSoftwareAI/bulletproof-runtime-security/releases/download/v$v
curl -fsSLO "$base/bulletproof-runtime-security-docker-compose.yml"
curl -fsSLO "$base/SHA256SUMS"
sha256sum -c --ignore-missing SHA256SUMS &&
  mv bulletproof-runtime-security-docker-compose.yml compose.yaml &&
  docker compose up -d --wait
```

To run the image by hand instead, a
[`Dockerfile`](../Dockerfile) is included (base `python:3.12-slim`, runs as a
non-root `appuser`, healthcheck on `/health`).

```bash
docker build -t bulletproof-runtime-security .

docker run --rm -p 127.0.0.1:8093:8093 \
  -e RUNTIME_SECURITY_ADMIN_TOKEN="$RUNTIME_SECURITY_ADMIN_TOKEN" \
  -e RUNTIME_SECURITY_JWT_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')" \
  -e OUTBOUND_HOST_ALLOWLIST="api.anthropic.com,api.openai.com" \
  -v "$(pwd)/data:/security" \
  bulletproof-runtime-security
```

The container writes its SQLite databases under `/security` (set by
`SQLITE_PATH` / `AUDIT_DB_PATH`). Mount a volume there to persist data across
restarts. The image runs as UID 10001 (`appuser`), so the mounted directory must
be writable by that user:

```bash
mkdir -p data && sudo chown -R 10001:10001 data
```

Upgrading from an image that ran as root (1.0.x built before the non-root change,
or any locally built image without `USER appuser`): the existing volume's files
are owned by root and the new image cannot open them. Run the `chown` above on the
host directory you mount at `/security` before starting the new image. See
[CHANGELOG.md](../CHANGELOG.md).

## Verify the install

```bash
curl -s http://localhost:8093/health
# {"contract":"health/v1","name":"runtime-security","version":"…","status":"ok","checks":[...],"service":"runtime-security","components":[...],"autonomy":"advisory","audit_forwarder":{...}}
curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8093/api/security/sessions
# 401  (no token: refused)
curl -s -H "Authorization: Bearer $RUNTIME_SECURITY_ADMIN_TOKEN" http://localhost:8093/api/security/sessions
# {"sessions":[]}
```

## Development

```bash
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest
```

> The suite covers config import and boot (`tests/test_smoke.py`), control-API
> authentication on every route (`tests/test_auth.py`), the HTTP audit forwarder
> against a stub receiver (`tests/test_audit_forwarder.py`,
> `tests/test_forwarder_default_off.py`), the non-blocking retry worker
> (`tests/test_retry_worker_nonblocking.py`), guardian autonomy validation
> (`tests/test_guardian_autonomy.py`), time windows (`tests/test_time_windows.py`),
> request validation (`tests/test_input_validation.py`) and that every documented
> setting is used (`tests/test_config_documented.py`). No external services are needed.

---

Apache-2.0 © 2026 bulletproofsoftware-ai. See [LICENSE](../LICENSE) and [NOTICE](../NOTICE).
