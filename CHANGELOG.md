# Changelog

All notable changes to `bulletproof-runtime-security` are recorded here. The
version source is `app/__init__.py` (`__version__`); `GET /health` reports it.
This project follows [Semantic Versioning](https://semver.org/).

## Unreleased

## 2.3.0 — 2027-01-01 Browser sign-in, a retention period, and tool-abuse detection

Minor release: a person with a browser can sign in to the dashboard, delivered events can be deleted after a period you choose, and a high
rate of tool calls is recorded as a threat. Header and API access is unchanged. No dependency change.

### Upgrade

- **By itself, at the first start:** the sign-in form and tool-abuse detection are on. Retention is off, so nothing is deleted. The
  database gets one new, empty table, `forensic_acknowledged`; the existing tables do not change. It gains one small row for each event
  the audit receiver accepts in full, also while retention is off.
- **An old `FORENSIC_RETENTION_DAYS` line has no effect.** The settings file of 1.0.0 set it to 90, but no version ever deleted anything
  because of it, and this one does not either. If it is still set, the service prints a warning at start; remove the line.
- **To do, for a Compose install:** run this in the folder of your `compose.yaml` (on macOS, write `shasum -a 256` for `sha256sum`). It
  replaces `compose.yaml`, so carry over your own changes to that file. The data volume and `.env` stay.

  ```bash
  base=https://github.com/BulletproofSoftwareAI/bulletproof-runtime-security/releases/download/v2.3.0
  curl -fsSLO "$base/bulletproof-runtime-security-docker-compose.yml"
  curl -fsSLO "$base/SHA256SUMS"
  sha256sum -c --ignore-missing SHA256SUMS &&
    mv bulletproof-runtime-security-docker-compose.yml compose.yaml &&
    docker compose up -d --wait
  ```

- **To do, for an install from source or a self-built image:** `git fetch --tags && git checkout v2.3.0`, then restart the service or build
  the image again.
- **The `compose.yaml` in the repository still starts 2.2.0.** The file attached to the release starts 2.3.0.
- **Newly refused: a sample for the session of another agent.** `POST /api/security/behavioral/sample` answers 400 when `session_id` was not
  issued to `agent_id`. Send the agent's own session or leave it out. This lists the agents and sessions of such samples in your history; it
  sees only samples that raised an alarm, so an empty list `[]` is no proof:

  ```bash
  docker compose exec -T runtime-security python -c "import os, sqlite3; print(sqlite3.connect('file:' + os.environ['SQLITE_PATH'] + '?mode=ro', uri=True).execute(\"SELECT DISTINCT agent_id, session_id FROM forensic_events e WHERE event_type = 'behavioral.anomaly.detected' AND session_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.session_id = e.session_id AND s.agent_id = e.agent_id)\").fetchall())"
  ```

- **Under `GUARDIAN_AUTONOMY=fully_autonomous` (the default is `advisory`), tool-call samples can now suspend a session** as tool abuse: from 10 times the agent's usual
  rate, and never below 20 calls a minute. `GET /api/security/behavioral/baselines` shows the usual rates (`mean`). If ordinary work of your
  agents goes that high, set a higher `TOOL_ABUSE_MIN_RATE` in `.env`; a value of 0 or less stops the service at start. Under the other two
  settings nothing is suspended.
- **A rule that compares the whole `reason` of a session's state change** has to be adapted, see Changed.
- **A request without a token that asks for HTML** still gets 401, now with the sign-in form as its body instead of JSON. To keep the JSON
  answer and have no browser sign-in, set `BROWSER_SIGNIN=0` in `.env` before you start the new version.

### To go back to 2.2.0

Start the `compose.yaml` of the **2.3.0** tag, which names the 2.2.0 image (the file in the 2.2.0 tag starts 2.1.0). 2.2.0 reads the same
database and ignores the new table and the new settings. Events it delivers get no entry in that table, so a later 2.3.0 never deletes
them. Events that retention deleted do not come back, and a suspended session stays suspended.

```bash
curl -fsSLO https://raw.githubusercontent.com/BulletproofSoftwareAI/bulletproof-runtime-security/v2.3.0/compose.yaml &&
  docker compose up -d --wait
```

For an install from source: `git checkout v2.2.0`, then restart the service or build the image again.

### Added

- **Sign-in page for the dashboard.** Opened in a browser, `/` now shows a form; enter `RUNTIME_SECURITY_ADMIN_TOKEN` and the page works,
  with a sign-out button. A session lasts 12 hours at most and ends when the service restarts. Scripts, and a proxy that adds the header, get
  the same answers as before. Rules and limits: docs/HOW-TO-USE.md, "Sign-in with a browser". `BROWSER_SIGNIN=0` switches it off.
- **A retention period for stored events, off by default.** `FORENSIC_DELETE_AFTER_DAYS=<days>` deletes events older than that from
  `forensic_events` and the audit-bus mirror, about once an hour. The default is `0`, which keeps everything as before. Only events
  that the audit receiver has accepted in full from this version or a later one are deleted; the new table `forensic_acknowledged` records
  them. Never deleted automatically: events delivered before 2.3.0 (1.0.0 marked events as delivered without sending them anywhere),
  pending and rejected ones, and those the receiver did not get in full, such as details over 16384 bytes, of which it gets only hash and
  size. While the audit forwarder is off nothing is deleted, and the service says so at start. To switch it off, set `0` or remove the
  variable and restart. A value that is not a whole number from 0 to 36500 stops the service at start.
  Each run that deleted something records a `forensic.retention.pruned` event. The table does not say which receiver accepted an event: before
  you switch to another receiver, read docs/ADMINISTRATOR.md, "Retention".
- **A coordination alarm can isolate the sessions the caller names.** `POST /api/security/coordination/css` takes optional `session_a` and
  `session_b`, `.../tue` an optional `session_id`. Under `fully_autonomous`, a score below `CSS_ISOLATION_THRESHOLD` suspends the sessions
  given, the same suspension as for any other critical threat. A session that was not issued to the named agent answers 400 and nothing is
  recorded; whether the session took part in what was scored is not checked. For callers that send no session, nothing is suspended, as before.
  The audit event of a CSS alarm now always carries `session_b`, which is `null` if none was sent.

### Changed

- **Tool-abuse detection is connected.** A `tool_calls_per_min` sample of at least 5 times the agent's usual rate is recorded as a
  `TOOL_ABUSE` threat and escalated: `high` (throttle, a record only), from 10 times `critical`, which suspends the session under
  `fully_autonomous`. Most such samples already raised a behavioral anomaly; now there is a second guardian action beside it.
  Rates below `TOOL_ABUSE_MIN_RATE` (default 20 calls a minute) are never tool abuse. The behavioral anomaly check is unchanged and has no
  such minimum: after a quiet baseline it can still suspend a session for a single call.
- **`POST /api/security/behavioral/sample` checks the session.** A `session_id` that was not issued to `agent_id` now answers 400 and nothing
  is recorded; before, it was accepted.
- **A session's state change names why the guardian acted**, for example `guardian:suspend: critical TOOL_ABUSE` instead of
  `guardian:suspend`.
- **`compose.yaml` starts the 2.2.0 image**; in the 2.2.0 tag it still starts 2.1.0, which has no depth limit for a session `scope` and
  repeats a failed write to the audit mirror only for the oldest pending events. Coming from 2.1.0 or older: a `scope` nested more than 500
  levels deep is refused.
- **Each release attaches a compose file that starts exactly that release**, `bulletproof-runtime-security-docker-compose.yml`, pinned by
  digest and listed in the checksum file. The `compose.yaml` inside a tag names the release before it. See docs/INSTALL.md.

### Removed

- **`identity_lifecycle.verify_token`**, a library function no route called. The service never checked a token presented to it, and still
  does not; check agents with `POST /api/security/scope/check`.

## 2.2.0 — 2027-01-01 a depth limit for scopes, and a complete audit mirror

No dependency change. Minor, because a session `scope` nested more than 500 levels deep is now refused.
The compose file of this version still starts the 2.1.0 image; its digest follows after the release.

### Changed

- **New overview picture, briefing and slide deck.** They describe 2.1.0 (before: 2.0.9). The video is still the one for 2.0.9.
- **A session `scope` may be nested at most 500 levels deep** (arrays or objects inside one another); a deeper one answers 422.
  Scopes of 501 to about 900 levels worked until now and are refused from this version on. A scope nested about 990 levels deep was stored
  and answered 500, and so did the list of sessions and `GET /api/security/dashboard` while that session was active. The list, the dashboard
  data and a rotation now show a stored session with more than 500 levels with a note in place of its scope.

### Fixed

- **A refused body nested very deep answers 422, not 500.** The answer does not repeat an input nested more than 500 levels deep.
  A body so deep that the JSON parser itself refuses it (tens of thousands of levels) still answers 400.
- **A failed write to the audit-bus mirror is repeated for every event**, not only for the oldest `AUDIT_FORWARD_BATCH` pending ones, and
  also when the event was forwarded meanwhile. The retry worker goes through all stored events in limited steps, again and again, so a
  mirror that was emptied or replaced is filled again too. An event deleted only from the mirror comes back; delete it from
  `forensic_events` as well.

### Removed

- **The unfinished DOI disclosure report** (`compliance.generate_doi_report`). No route called it, and it read tables this service does not
  have, so it could only fail. The SOC 2 report is unchanged.

## 2.1.0 — 2026-12-19 health/v1

No dependency change. Minor, because `GET /health` gains the health/v1 fields.

### Added
- **`GET /health` speaks health/v1** (bulletproof-marketplace `contracts/health-v1.md`):
  new fields `contract`, `name` and `checks`: `store` (required), `api_token` and
  `audit_forwarder` (optional; a failed forward is `degraded`, never `down`). Still from
  in-memory state only (E-4). `tests/test_health_v1.py` covers the contract's conformance
  list. The answer carries `Cache-Control: no-store`.
- The unauthenticated `/health` now says whether the admin token is set (`api_token`:
  `ok` "configured" or `off` "not configured; API routes refuse every request"), as
  health/v1 asks. It never shows the token. Without a token the API refuses every request,
  as before.

### Changed
- **`status` in `GET /health` now follows health/v1.** Up to 2.0.11 it was always `"ok"`.
  It is now `"degraded"` (HTTP 200) when the last audit forward failed, and `"down"` with
  **HTTP 503** when the store is unusable. A monitor that checks `status == "ok"` will
  alert in those states. The other older fields are kept unchanged.
- **`GET /health` answers 503 after the expiry worker hits a SQLite error**, until its next
  run succeeds (about 60 s). It used to answer 200 regardless. Treat `/health` as a
  readiness check: a liveness probe on it can restart an instance during a transient
  `database is locked`.
- `compose.yaml` pulls the released 2.0.11 image by digest from
  `ghcr.io/bulletproofsoftwareai/` (the organisation's GHCR namespace; the 2.0.10 pin named
  `bulletproofsoftware-ai`). The 2.1.0 digest exists only once this release is published, so
  compose from this tag runs 2.0.11 until a later change on `main` moves the pin.
- CI skips builds and tests for pull requests that change only docs or media; the README
  infographic is regenerated.

## 2.0.11 — 2026-12-11 one-line log records; signed release image

One code fix (log injection) and a new release pipeline. No dependency change and no
configuration change.

### Fixed

- `behavioral_monitor`: the `agent_id` and `metric` values a caller sends are logged when a
  stored baseline is invalid (record, evaluate, list). They now pass through `_log_value()`,
  which escapes CR and LF after `repr`, so no value can end the log line and forge a second
  entry. Ordinary values log as before. Resolves CodeQL `py/log-injection` alerts #1-#4 (#13).
  `tests/test_log_injection.py` covers every logging path with `\n`, `\r\n` and `\r`.

### Release

- `.github/workflows/release.yml` publishes the image through the organisation's shared
  tool-release workflow (#15): gitleaks over the released ref's history, a trivy scan (a
  fixable HIGH or CRITICAL fails the release), a multi-platform push (linux/amd64,
  linux/arm64), a keyless cosign signature and an SPDX SBOM attestation; the SBOM,
  `image-digest.txt` and `SHA256SUMS` are attached to the GitHub release. From 2.0.11 the
  image is `ghcr.io/bulletproofsoftwareai/bulletproof-runtime-security:<version>`. Verify it
  with the `cosign verify` command in the BulletproofSoftwareAI/.github README
  ("Reusable workflow: tool-release"), with
  `--certificate-github-workflow-repository BulletproofSoftwareAI/bulletproof-runtime-security`.
- `compose.yaml` pulls the published release image by digest instead of building it (#9).
  In this release it still names the 2.0.10 image; the pin moves to the 2.0.11 digest once
  that image is published.

### CI and docs

- CodeQL Action v3 → v4.39.3 (#14).
- README and `docs/INSTALL.md` match the 2.0.10 code: two required settings, the dashboard
  needs the admin token, the suite v1.0.0 section; `docs/audit-forwarder.md` names
  governance's audit database path (#10, #11).

## 2.0.10 — 2026-11-28 standalone compose install

No change to the service's code and no dependency change. A compose file for a standalone
install and a base image pinned by digest.

### Added

- `compose.yaml`: builds the image, reads `.env`, keeps both SQLite databases on the named
  volume `security-data` at `/security` (overriding the host-run paths in `.env`), maps
  `host.docker.internal` for an audit receiver on the host, and publishes
  `127.0.0.1:${RUNTIME_SECURITY_PORT:-8093}` with a healthcheck; no `container_name` (#7).
- README: a compose quick start, a plain `docker build`/`docker run` recipe, what feeds the
  service, and the suite's shared port-table link.

### Build

- The Dockerfile's base image is pinned by digest:
  `python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`.

### Tests

- `tests/test_config_documented.py` counts the variables that `compose.yaml` interpolates as
  read, so the documented `RUNTIME_SECURITY_PORT` passes while an unread name still fails.

## 2.0.9 — 2026-11-14 guardian acts on behavioural anomalies; "high" is never weaker than "warning"

One fix from the 2026-11-13 triage of the 2026-11-10 org security review (row 16, re-rated
Medium). **It changes what the guardian does**: under `fully_autonomous` a severe
behavioural anomaly now suspends the session. Read **Changed behaviour** before upgrading
a deployment that does not run in the default `advisory` mode. No dependency changed.

### Changed behaviour
Guardian decisions that differ from 2.0.8. "Action" is what is written to
`guardian_actions.action`.

| Signal | 2.0.8 (advisory / semi / fully) | `advisory` | `semi_autonomous` | `fully_autonomous` |
|---|---|---|---|---|
| Behavioural anomaly, threshold <= \|z\| < 1.5 x threshold (now sent as `warning`, was `high`) | `logged` / `observe` / `observe` | `logged` | `warn` | `warn` |
| Behavioural anomaly, \|z\| >= 1.5 x threshold (now sent as `critical`, was `high`) | `logged` / `observe` / `observe` | `logged` | `recommend:suspend` | `suspend`: **the session moves to `SUSPEND`** (`not_executed:suspend` when the request has no `session_id`) |
| Any `high` signal whose threat type has no row; today that is a single-signature prompt injection from `POST /api/security/threats/check` | `logged` / `observe` / `observe` | `logged` | `throttle` | `throttle` |

- **Under `fully_autonomous`, a client that can post samples for an agent can now get that
  agent's session suspended** by sending a sample 1.5 x the z-score threshold from the
  baseline. The default mode is `advisory`, where nothing but the recorded severity changes.
- `throttle` is a record for an upstream gateway to enforce (unchanged); a gateway that acts
  on `guardian.action.taken` with `action_executed: throttle` will now see it for
  single-signature prompt injections.
- The `reason` column and the `guardian.action.taken` severity for behavioural anomalies now
  read `warning` or `critical` instead of `high`.
- The response of `POST /api/security/behavioral/sample` gains a `severity` field (`info`,
  `warning` or `critical`) once the baseline is active. Additive.
- Unchanged: `high TOOL_ABUSE -> throttle`, `high MEMORY_POISONING -> review`,
  `high DATA_EXFILTRATION -> warn`, every `info`, `warning` and `critical` row.

### Security
- **Triage row 16: severity `high` with no row of its own was weaker than `warning`** (#4).
  It fell through to `observe`, below the `warn` given to `warning`, and
  `POST /api/security/behavioral/sample` always escalated with the literal `high` /
  `BEHAVIORAL_ANOMALY`, so no behavioural anomaly was ever more than observed in any
  autonomy mode. `DECISION_MATRIX` (`app/components/guardian_agent.py`) gains
  `("high", "*") -> "throttle"`; `evaluate_sample` (`app/components/behavioral_monitor.py`)
  returns the severity it already computed for the audit event, and the route
  (`app/main.py`) passes it to the guardian.

### Known limitations
- `high MEMORY_POISONING -> review` is left as it is. Under `semi_autonomous` it is recorded
  as `recommend:review`, not executed, while a `warning` is executed as `warn`. Whether
  `review` ranks above `warn` is a product decision, not part of row 16.

### Tests
- `tests/test_guardian_high_severity.py` (#4): 33 cases, one per autonomy mode for each
  behaviour above.

### CI
- The `ci` job and the CodeQL `gate` job run on the organization's self-hosted runner when
  the repository variable `BP_RUNNER_LINUX` is set, and on `ubuntu-latest` when it is not
  (#3). Deleting the variable returns CI to GitHub-hosted runners. The CodeQL `analyze` job
  stays GitHub-hosted. The GitHub-hosted fallback was not exercised.

### Docs
- `docs/HOW-TO-USE.md` describes the severity a behavioural anomaly escalates with (#4).

## 2.0.8 — 2026-11-10 injection signatures see normalised input; exfiltration baseline fixed

Two fixes from the 2026-11-10 org security review. No dependency changed.

### Security
- **Prompt-injection signatures are matched against normalised text.** The signatures were
  searched in the text as sent, so a full-width or other compatibility form, a zero-width
  or bidi character inside a word, a tab or line break between words, or an extra
  determiner ("ignore all of your previous instructions" style variants) was not detected.
  `detect_prompt_injection` (`app/components/threat_detection.py`) now searches two forms of
  the input, both NFKC-normalised with invisible characters removed: one keeping line
  breaks and one with every whitespace run collapsed to a space. The signatures accept any
  whitespace between words, up to three determiners, "earlier"/"preceding" and "prompt(s)"
  as well as "instruction(s)", and a turn marker after a real blank line as well as after
  a literal `\n\n`.
- **Exfiltration volume: the baseline no longer contains the observation being scored.**
  `detect_volume_spike` (`app/components/behavioral_monitor.py`) stored the new observation
  and then computed the mean and deviation over rows that included it. One outlier among n
  rows can then score at most sqrt(n-1) sigma whatever its size, so nothing fired below 11
  rows. The baseline is now read before the observation is stored, and is scored from 4
  prior observations (the same first scored call as before). A flat baseline, which has no
  deviation, is measured against a tenth of its mean (at least one byte) instead of one
  byte.

### Changed behaviour
- An agent with 4 to 10 observations in the last 24 hours can now get a `volume_spike_*`
  finding; before, none was possible. Expect findings where a deployment saw none.
- With a flat baseline, a change of less than `DATA_EXFIL_VOLUME_SIGMA` tenths of the mean
  is no longer flagged; before, a difference of a few bytes was.
- Text that matches a signature only after normalisation is now reported and blocked as an
  injection.

### Known limitations
- Prompt-injection detection is signature matching only. No semantic detector is wired
  (the module docstring said "signature + semantic" and now says so), so a paraphrase that
  matches no signature is not detected.

### Tests
- `tests/test_review_2026_11_10.py`: the review's bypass inputs are detected, the original
  signature inputs still match, benign text is not flagged, and the volume baseline cases
  (few prior observations, fewer than four, flat baseline, value inside the spread, the
  observation is still stored).

### CI
- The CodeQL workflow first asks whether the repository is private. While it is (and the
  repository variable `CODEQL_ON_PRIVATE` is not `true`) the analysis is skipped instead of
  failing at the upload.

### Development
- Repository links (SECURITY.md) point at the `BulletproofSoftwareAI` organization.
- Tests only, no shipped file changes (already in the 2.0.7 tree, where this note was listed
  as unreleased): a section heading, seven
  test names (`test_m2_*`) and two module docstrings in `tests/test_audit_forwarder.py` and
  `tests/test_retry_worker_nonblocking.py` named an internal review pass, a planning task
  and a planning file outside this repository; they now name what is tested.

## 2.0.7 — 2026-11-05 a non-finite number in a session scope is a 422

### Fixed
- **A non-finite number nested in `scope` was stored and made every session read 500.**
  2.0.6 said every route answers 422 with strict JSON and nothing is recorded; that did not
  hold for `scope`, the one free-form field (`dict[str, Any]`) in any request model.
  `POST /api/security/sessions` with `{"x": NaN}`, `{"x": [1e400]}` or `{"x": {"y": -Infinity}}`
  in `scope` answered 500, but the session was already stored with a bare `NaN` literal in
  `scope_json` and a signed token. After that, `GET /api/security/sessions`,
  `GET /api/security/dashboard` and `POST .../rotate` answered 500 for every caller, and
  rotate re-issued the poisoned scope. A non-finite number anywhere in `scope`, at any
  depth, is now a 422 (strict JSON) and nothing is stored or signed. As a second guard,
  the scope is serialised with `allow_nan=False` before a token is signed or a row
  written. A row an earlier version stored with such a literal is read with the literal
  as text (`"NaN"`, `"Infinity"`), so listing, the dashboard and rotate answer normally.

### Documentation
- HOW-TO-USE.md: the 422 for a non-whole or non-finite number names the integer body fields
  (`bytes_out`, `window_size`, `ttl_hours`); float fields answer 400 for a non-finite
  number, as the Behavioral monitor section says. The scope rule is stated.
- ADMINISTRATOR.md "Known limitations": a body nested about 990 levels deep answers 500
  (`RecursionError` in FastAPI's JSON encoder).
- Changelog headings and test docstrings that named internal fix rounds now name the change.
- Tests: `tests/test_scope_non_finite.py`.

## 2.0.6 — 2026-11-05 non-finite JSON numbers are a 422; booleans are not integers

### Fixed
- **A non-finite JSON number answered 500 instead of 422.** Python's JSON parser accepts
  `NaN`, `Infinity` and `-Infinity` and reads `1e400` as infinity. Sent for an integer
  body field (`bytes_out`, `window_size`, `ttl_hours`) or a text field, the value was
  refused by validation, and FastAPI's default 422 handler echoed it back; `JSONResponse`
  cannot render a non-finite float, so the answer was 500. The service now renders every
  validation error itself (same `{"detail": [...]}` shape) with each non-finite input
  written as text (`"nan"`, `"inf"`, `"-inf"`), so every route answers 422 with strict JSON.
  Nothing is recorded. 2.0.5 said every integer parameter is bounded and answers 400, not
  500; that did not hold for these values.
- **JSON `true` / `false` is no longer an integer.** `bytes_out: true` was stored as a 1-byte
  observation, `window_size: true` became a window of 1, and `ttl_hours: true` a one-hour
  TTL. These fields now refuse a boolean with 422.

### Documentation
- HOW-TO-USE.md and ADMINISTRATOR.md state the 422 for a non-integer, boolean or non-finite
  body value.
- Tests: `tests/test_non_finite_json.py`, including a sweep that sets every field of every
  request model to each non-finite number.

## 2.0.5 — 2026-11-05 every integer parameter is bounded

### Fixed
- **Every integer query and body parameter is bounded; out of range is a 400.** An integer
  of 2^63 or more in `bytes_out` (outbound) or `window_size` (TUE), a huge negative
  `?limit=`, and `?hours=-100000000` on `/api/security/threats` each overflowed SQLite or the
  date math and returned 500. `?limit=` is now 1-500 (quarantine, threats, guardian
  actions) or 1-5000 (forensic agent replay), `?hours=` 1-720, `window_size` 1-1000000
  (omitted = `TUE_WINDOW_SIZE`), and a value outside its range is a 400 naming the
  parameter, with nothing recorded. `limit` above the maximum was a 422 and is now a 400.
  (A non-finite JSON number in `bytes_out`, `window_size` or `ttl_hours` still answered 500
  in 2.0.5; see 2.0.6.)
- **`limit=-1` no longer returns every row.** It became SQLite `LIMIT -1` (no limit), so
  the documented "max 500" was bypassed; it is now a 400 (as is `0`).
- **A negative `bytes_out` is refused** instead of stored.
- **`bytes_out` has a documented maximum, 1e15 (1 PB; `MAX_BYTES_OUT`),** like the sample
  bound. One `2^63-1` observation raised the agent's 24-hour mean and deviation so far that a
  later 1e12-byte spike was not flagged.

### Documentation
- HOW-TO-USE.md states the ranges above, that one in-bound behavioural sample can widen a
  baseline so later anomalies score near zero, and how an operator resets that baseline
  (delete its `baselines` row; the next sample starts a new warm-up). It also states that one
  very large in-range outbound observation can hide smaller spikes for 24 hours.
- Tests: `tests/test_numeric_bounds.py`.

## 2.0.4 — 2026-11-04 huge behavioural samples no longer blind detection

### Security
- **A finite but huge behavioural sample no longer blinds detection.** 2.0.2 refused
  non-finite samples, but the running variance squares the distance from the mean, so one
  finite sample above about 1.3e154 (or `1e308` followed by `-1e308` for the mean)
  overflowed the stored baseline to inf. Every later z-score for that agent and metric was
  then 0, so no anomaly was raised again, and every later
  `POST /api/security/behavioral/sample` returned 500 (the response carried `Infinity`).
  A sample `value` must now lie within ±1e15 (`MAX_SAMPLE_MAGNITUDE` in
  `app/components/behavioral_monitor.py`); a larger magnitude is a 400 and touches nothing.
  Within that bound the mean and p95 stay within 1e15 and the variance within 4e30.
- **A stored non-finite baseline no longer crashes later calls.** A baseline row already
  poisoned by an earlier release (non-finite mean, stddev or p95, or one whose next update
  would overflow) is logged as a warning and re-seeded from the next sample, which starts a
  new warm-up. `evaluate_sample` reports such a row as `active: false` with
  `baseline_invalid: true` instead of a z-score of 0, and
  `GET /api/security/behavioral/baselines` lists it with `invalid: true` and `null`
  statistics instead of returning 500.
- Tests: `tests/test_huge_samples.py`.

### Fixed
- **SOC 2 period offsets with minutes 60-99 are refused.** `datetime.fromisoformat` read
  `+05:60` as `+06:00` and `+05:99` as `+06:39`; the offset minutes must now be `00`-`59`,
  and anything else is a 400. Tests: `tests/test_soc2_period.py`.

### Docs
- HOW-TO-USE.md: the ±1e15 sample bound, the invalid-baseline behaviour, and the offset
  minute range.

## 2.0.3 — 2026-11-04 memory check without agent_id

### Fixed
- **Memory check without `agent_id`.** `agent_id` is optional on
  `POST /api/security/memory/check`, but `guardian_actions.agent_id` is `NOT NULL`. Every
  non-commit decision (`quarantine`, `reject`) escalates to the guardian, so a request
  without an agent id failed that insert and returned HTTP 500, and the escalation was never
  recorded. The guardian action is now recorded under the agent id `unknown` and the
  request returns its normal decision; a request with an agent id records that id, and a
  commit without one is still a 200. The other inserts into tables with a `NOT NULL`
  `agent_id` (baselines, sessions, outbound observations, other guardian calls) take it
  from a required request field or a stored session (the prompt-injection check already
  fell back to `unknown`), so they had no such path. Tests:
  `tests/test_memory_check_agent_id.py`.

### Docs
- HOW-TO-USE.md: a memory check without `agent_id` is recorded as `unknown`.

## 2.0.2 — 2026-11-04 non-finite thresholds are refused

### Security
- **Non-finite thresholds are refused.** `float()` accepts `nan`, `inf`, `-inf` and
  overflows `1e999` to inf, so `CSS_ISOLATION_THRESHOLD=nan` or `DATA_EXFIL_VOLUME_SIGMA=nan`
  loaded and silently switched isolation and spike detection off (every comparison with
  nan is false; nothing exceeds inf). Every decimal setting now stops the service at
  startup with `ValueError: <NAME>=... is not a finite number`.
- `POST /api/security/behavioral/threshold` with JSON `NaN` returned HTTP 500 and
  `Infinity` was stored, disabling detection for that class and metric. Both are now a 400
  and nothing is stored; `upsert_threshold()` refuses them too. The same JSON values in
  `value` (behavioral sample), `score` (CSS, TUE) and `centroid_distance` (memory check)
  returned 500 and are now a 400.

### Fixed
- **SOC 2 report period.** A date-only `period_end` with a trailing space, tab or newline
  (and several other spellings: an offset such as `+05:30`, a space instead of `T`, no
  offset) was compared as text against the stored UTC timestamps and silently left events
  out of the report with HTTP 200. Both bounds are now parsed strictly (`YYYY-MM-DD`, or
  a date and time with `Z` or a `±HH:MM` offset), converted to UTC in the stored form, and
  checked to be in order. Anything else, or a start after the end, is a 400 and no report
  is written. Tests: `tests/test_soc2_period.py`.
- Tests now catch two partial reverts of 2.0.1 fixes: the guardian recording an
  unrecognised autonomy level instead of `advisory`, and a refused `block_session` revoke
  reported as executed.

### Docs
- ADMINISTRATOR.md: CI runs on pushes to `main` and pull requests against `main` (not on
  every push); the finite-number rule for decimal settings and thresholds.
- HOW-TO-USE.md: the accepted period forms and the 400 cases; finite numeric inputs.

## 2.0.1 — 2026-11-04 release fixes

### Security
- **`GUARDIAN_AUTONOMY` no longer fails open.** Any value other than exactly `advisory`,
  `semi_autonomous` or `fully_autonomous` (for example `Advisory`, `FULLY_AUTONOMOUS`,
  `fully-autonomous`, `yes`, or empty) used to fall into the fully-autonomous branch and
  enable automatic suspend/revoke. The service now refuses to start with
  `ValueError: GUARDIAN_AUTONOMY=... is not valid; allowed values ...`, and the guardian's
  branches are explicit: an unrecognised level passed to `evaluate()` is treated as
  advisory.

### Fixed
- Guardian records no longer claim what did not happen: `operator_notified` is 0 (no
  notification mechanism exists), and a suspend/isolate/block with no session (the
  coordination and TUE routes) or a refused state change is recorded as
  `not_executed:<action>` with `executed: false` instead of as executed.
- Time windows compared ISO-8601 timestamps with SQLite `datetime('now')` strings, so on
  the same UTC day every row looked newer than any cutoff: a known outbound host stayed
  "new" (a critical exfiltration event, and a suspend under `fully_autonomous`) all day,
  `GET /api/security/threats?hours=` returned the whole day, and the 24-hour volume
  baseline reached back up to 48 hours. Cutoffs are now computed in the stored format.
- `POST /api/security/scope/check` with an unknown `required_data_class` returned HTTP 500
  (ValueError); it is now 422, and a session whose stored class is unknown is denied.
- `ttl_hours` is bounded to 1-720 on provision and rotate (HTTP 422 otherwise): a negative
  value minted an already-expired token and a huge one returned HTTP 500.
- A date-only SOC 2 `period_end` (`2026-11-30`) excluded every event of that day; it now
  covers the whole UTC day.
- CI runs `pytest` as a blocking step (it used to turn failures into a warning) and no
  longer hides a failed `pip install`.
- `.env.example` named the audit database `./data/audit.db`; it is now
  `./data/audit_bus.sqlite`, the code default. `.gitignore` ignores `data/` and `*.db`.

### Removed (dead configuration)
These were read into `Config` and never used. Remove them from your `.env`; they have no
effect, and none is read any more: `QDRANT_URL`, `QDRANT_API_KEY`, `HOST`, `PORT` (bind
with uvicorn's `--host` / `--port`), `CREDENTIAL_REVOKE_WINDOW_SEC`,
`GUARDIAN_NOTIFY_WITHIN_SEC`, `MEMORY_QUARANTINE_COLLECTION`,
`MEMORY_REJECTED_COLLECTION`. `tests/test_config_documented.py` now also fails when a
setting in `app/config.py` is not used anywhere else in `app/`.

### Documentation
- README, OVERVIEW, HOW-TO-USE, ADMINISTRATOR and the media briefing now describe what
  exists. A "Not implemented" list in the README names what earlier docs promised: Qdrant
  integration, WebSocket push (the socket sends nothing; the dashboard polls every 30 s),
  operator notification, a revocation grace window, a tool-abuse route, agent-token
  verification and one-time tokens, and a tamper-evident audit mirror.
  `DASHBOARD_REFRESH_SEC` is documented as reported in the dashboard JSON only; throttle
  as a record for an upstream gateway; the coordination isolate as recorded, not enforced;
  the storage defaults as `./data/...` outside the container. The mp4 and slide deck were
  not regenerated; the briefing says so.
- ADMINISTRATOR no longer says no tests ship, nor that the sample `.env` overrides
  thresholds or sets a 300 s notification target.

### Upgrade / migration
1. Check `GUARDIAN_AUTONOMY` in your environment is exactly one of the three values, or
   unset. Otherwise 2.0.1 will not start.
2. Remove the dead variables listed above from your `.env` (optional; they are ignored).
3. Callers that sent `ttl_hours` of 0 (which meant "default") must omit it instead.

## 2.0.0 — 2026-10-29 dogfood port

Major version: WebSocket authentication by `?token=` query string is removed (see Security),
which breaks 1.x clients that used it. Those clients must send the token in a header or as the
`bearer` WebSocket subprotocol instead (see Upgrade / migration, step 4).

### Added
- **Optional HTTP audit forwarder** (`app/audit_forwarder.py`, REQ-OBS-006). The local
  `forensic_events` table is an outbox; a background worker posts pending events,
  HMAC-signed, to an external audit-ingest receiver (for example the Bulletproof
  governance plugin's receiver on port 8127). Includes non-finite-number
  normalisation, bounded `Retry-After` handling, request-body size capping, poison-event
  quarantine with a sibling-acknowledgement rule and a per-cycle cap.
  **Off by default** — see [docs/audit-forwarder.md](docs/audit-forwarder.md).
- `GET /health` now reports `version` and an `audit_forwarder` status block
  (in-memory, no database access on the health path).
- Test suites: control-API authentication on every route (`tests/test_auth.py`),
  forwarder contract tests against a stub receiver, forwarder default-off tests, and
  non-blocking retry-worker tests. `requirements-dev.txt` pins `pytest==9.0.3`
  (CVE-2025-71176).
- `CHANGELOG.md` and a single version source (`app/__init__.py`).

### Changed
- The audit retry worker runs its SQLite and HTTP work in a worker thread
  (`asyncio.to_thread`), so `/health` and the API never wait on it. Interval is
  `AUDIT_FORWARD_INTERVAL_SEC` (default 10 s, was a fixed 30 s) with exponential
  backoff to 300 s on failure; shutdown now waits for the background workers.
- Identity events `identity.state.transition_denied` and `identity.rotation.denied`
  map to `security.escalation_blocked` when forwarded.
- Dependencies: `PyJWT` 2.13.0 → 2.15.0 (GHSA-ffc3-869f-jxw9 and related advisories);
  `anyio>=4.14.2` floor (GHSA-82r6-8w77-94w6 / PYSEC-2026-4025); `cryptography`
  48.0.1 → 50.0.0 (CVE-2026-69247, PKCS#7 EnvelopedData Bleichenbacher oracle, and
  CVE-2026-69249, exponential X.509 path building; both HIGH). The service itself does
  not use PKCS#7 or X.509 path building, but the package ships in the image.
  `tests/test_dependency_floors.py` enforces these floors.
- SBOM regenerated for 2.0.0 (`docs/SBOM.md`, CycloneDX: 40 components, all with
  publisher SHA-256 digests; `scripts/sbom_add_hashes.py` adds them). The README and
  administrator guide no longer present the 1.0.0 scan's zero-critical/high result as
  current: they date it and point to the accepted-risk list for the 2.0.0 image.
- Container image: the Dockerfile applies Debian security updates and upgrades
  `pip`/`setuptools`/`wheel` at build time, then uninstalls `pip` after installing the
  requirements (pip vendors `urllib3`, `msgpack` and `pkg_resources` versions with
  HIGH advisories, and is not needed at runtime). New
  [docs/SECURITY-ACCEPTED-RISK.md](docs/SECURITY-ACCEPTED-RISK.md) lists the remaining
  HIGH findings: Debian base-OS packages with no fix published (44 HIGH, 0 CRITICAL on
  2026-10-29). No fixable or Python-package HIGH/CRITICAL remains in the image.
- CI installs test dependencies from `requirements-dev.txt`.

### Removed
- `FORENSIC_RETENTION_DAYS` and the README's "configurable retention" claim. The
  variable was read into `Config` but nothing ever pruned `forensic_events`, so the
  setting had no effect. Setting it now is simply ignored. The administrator guide
  lists the lack of automatic retention under Known limitations, with a manual
  `DELETE` you can schedule yourself. `tests/test_config_documented.py` fails if the
  docs or `.env.example` advertise a variable the code never reads, or advertise
  retention while nothing prunes.

### Fixed
- The dashboard at `/` raised `TypeError: unhashable type: 'dict'` under Starlette 1.x
  (the legacy `TemplateResponse(name, {"request": ...})` call form was removed); it now
  uses the `(request, name, context)` form and renders again.
- A token header with non-ASCII characters (for example `X-Security-Token: café`)
  returned HTTP 500 and logged an "Exception in ASGI application" traceback, because
  `hmac.compare_digest` rejects non-ASCII `str`. The token is now compared as bytes:
  such requests get 401 (WebSocket: close code 1008) and nothing is logged as an error.

### Security
- Every route except `/health` requires `RUNTIME_SECURITY_ADMIN_TOKEN`
  (`Authorization: Bearer …` or `X-Security-Token`); unset token = HTTP 503 for every
  protected route (fail closed). This shipped in 1.0.x but was missing from the docs.
- FastAPI's documentation routes (`/openapi.json`, `/docs`, `/docs/oauth2-redirect`,
  `/redoc`) need the token too; `tests/test_auth.py` now enumerates them with every
  other route, and covers WebSocket wrong-token (1008) and server-token-unset (1011)
  cases. WebSocket tests have a hard 3 s handshake timeout, so a broken socket auth
  check fails the suite instead of hanging it.
- **WebSocket `?token=` removed.** The admin token in a query string was written to the
  uvicorn log in cleartext (`"WebSocket /api/security/ws?token=..." [accepted]`). The
  socket now takes the token from `X-Security-Token`, `Authorization: Bearer`, or the
  subprotocol pair `Sec-WebSocket-Protocol: bearer, <token>` (browsers:
  `new WebSocket(url, ["bearer", token])`; the server answers `bearer`). A filter on
  uvicorn's `uvicorn.access` and `uvicorn.error` loggers (`app/log_redaction.py`)
  also redacts credential-like query parameters, so a legacy client that still sends
  `?token=` is refused (1008) without its token reaching the log.
  `tests/test_ws_token_not_logged.py` runs a real uvicorn server and checks the
  captured log lines. The bundled dashboard never used `?token=`.
- The container runs as non-root `appuser` (uid 10001).

### Upgrade / migration
1. **Set `RUNTIME_SECURITY_ADMIN_TOKEN`** and give it to every client of the API,
   including any reverse proxy that serves the dashboard (it must add
   `X-Security-Token`). Without it, every route but `/health` returns 503.
2. **Volume ownership (Docker).** If your `/security` volume was written by an image
   that ran as root, its files are owned by root and the non-root image cannot open
   the SQLite databases. Before starting 2.0.0, on the host:
   `sudo chown -R 10001:10001 <host dir mounted at /security>`.
3. **Audit forwarding is now opt-in.** Earlier internal builds defaulted
   `GOVERNANCE_AUDIT_INGEST_URL` to `http://host.docker.internal:8127/v1/audit/events`.
   The default is now empty (forwarding off). To keep forwarding, set both
   `GOVERNANCE_AUDIT_INGEST_URL` and `GOVERNANCE_AUDIT_INGEST_HMAC_SECRET`.
4. **WebSocket clients that sent `?token=`** must send the token in the
   `X-Security-Token` or `Authorization: Bearer` header, or as the subprotocol pair
   `["bearer", <token>]`. A reverse proxy that adds `X-Security-Token` (as for the
   dashboard) covers the WebSocket upgrade as well.
5. No database schema change: existing `forensic_events` rows with `delivered = 0` are
   picked up by the forwarder once it is enabled.

## 1.0.0 — 2026-07-24

Initial public release.
