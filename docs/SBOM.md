# Software Bill of Materials (SBOM)

A machine-readable CycloneDX SBOM is committed alongside this file:
[`bulletproof-runtime-security.cyclonedx.json`](bulletproof-runtime-security.cyclonedx.json).
It was generated on 2026-10-29 (release 2.0.0; 2.0.1 to 2.0.10 change no dependency) with `cyclonedx-py` 7.3.1 from a clean
Python 3.12 virtual environment installed from the repository's
[`requirements.txt`](../requirements.txt) only (no test dependencies) and reflects the
**40** resolved components (direct + transitive, including the environment's own
`pip`/`setuptools`). Each component carries the publisher's SHA-256 digest from the
PyPI JSON API, with the artifact it came from in a `bulletproof:hash-source` property.

## Direct dependencies

These are the 12 packages named in `requirements.txt`: 11 exact pins plus an
`anyio>=4.14.2` security floor (the version shown for `anyio` is what that floor resolved
to on 2026-10-29). The `cryptography`, `PyJWT`, `anyio` and `jinja2` versions were raised
during security remediation — see [CHANGELOG.md](../CHANGELOG.md) and
[scan/scan-report.md](scan/scan-report.md).

| Package | Version | License |
|---------|---------|---------|
| fastapi | 0.140.7 | MIT |
| starlette | 1.3.1 | BSD-3-Clause |
| uvicorn[standard] | 0.34.0 | BSD-3-Clause |
| httpx | 0.28.1 | BSD-3-Clause |
| anyio | 4.15.1 (`>=4.14.2`) | MIT |
| pyyaml | 6.0.2 | MIT |
| jinja2 | 3.1.6 | BSD-3-Clause |
| pydantic | 2.10.4 | MIT |
| qdrant-client | 1.12.1 | Apache-2.0 |
| numpy | 2.2.1 | BSD-3-Clause |
| PyJWT | 2.15.0 | MIT |
| cryptography | 50.0.0 | Apache-2.0 OR BSD-3-Clause |

## Transitive dependency summary

The full resolved graph is **40 components**. License distribution (permissive
throughout — MIT / BSD / Apache-2.0 dominant):

| License family | Count |
|----------------|-------|
| MIT / MIT-0 | 19 |
| BSD (2-/3-Clause) | 13 |
| Apache-2.0 (incl. dual Apache/BSD, Apache/MIT) | 5 |
| PSF-2.0 (`typing_extensions`) | 1 |
| MPL-2.0 (`certifi`) | 1 |
| No license metadata in the wheel (`protobuf`; upstream is BSD-3-Clause) | 1 |

No copyleft-only (GPL/AGPL/LGPL) dependencies are present. `certifi` is
MPL-2.0 but distributed as a data bundle, which does not impose copyleft
obligations on this project's source.

Notable transitive packages include `annotated-doc` (via FastAPI),
`grpcio` / `protobuf` / `portalocker` (via `qdrant-client`), `cffi` / `pycparser`
(via `cryptography`), `h11` / `h2` / `httpcore` (via `httpx`/`uvicorn`), and
`uvloop` / `watchfiles` / `websockets` (via `uvicorn[standard]`).

## Base image

The container is built `FROM python:3.12-slim` (Debian-based). See the
[`Dockerfile`](../Dockerfile) — it applies Debian security updates at build time,
installs only the pinned Python requirements, removes `pip` (not needed at runtime;
its vendored `urllib3`/`msgpack`/`pkg_resources` trail upstream fixes) and runs as a
non-root `appuser` (uid 10001). The image therefore does not contain the `pip`
component listed above. The base OS (Debian 13) carries HIGH findings for which Debian
has published no fix yet; they are listed, dated, in
[SECURITY-ACCEPTED-RISK.md](SECURITY-ACCEPTED-RISK.md) and are picked up by a rebuild
once fixes ship.

## Vulnerability status

On 2026-10-29, `trivy fs --scanners vuln --severity HIGH,CRITICAL .` (trivy 0.69.1) on
`requirements.txt` and `trivy sbom --scanners vuln --severity HIGH,CRITICAL` on the
committed CycloneDX file (all 40 components, transitive included) both reported no
HIGH or CRITICAL finding in the **Python dependencies**. That statement does not cover
the container's base OS: see [SECURITY-ACCEPTED-RISK.md](SECURITY-ACCEPTED-RISK.md) for
the base-OS findings with no upstream fix (`trivy image`, regenerated per release).
`tests/test_dependency_floors.py` fails if this file or the
CycloneDX SBOM drifts from the versions pinned in `requirements.txt`.

## Regenerating

Install the generator in its own virtual environment so it does not list itself:

```bash
python3.12 -m venv .sbomenv && .sbomenv/bin/pip install -r requirements.txt
python3.12 -m venv .sbomtool && .sbomtool/bin/pip install cyclonedx-bom==7.3.1
.sbomtool/bin/cyclonedx-py environment .sbomenv/bin/python --sv 1.6 --of JSON \
  --output-reproducible -o docs/bulletproof-runtime-security.cyclonedx.json
```

Then add the publisher digests (PyPI JSON API `digests.sha256`, preferring a
`py3-none-any` wheel, else the sdist) and update the tables above:

```bash
python3 scripts/sbom_add_hashes.py docs/bulletproof-runtime-security.cyclonedx.json \
  docs/bulletproof-runtime-security.cyclonedx.json
```

> Note: the SARIF scan report includes `SBOM-LICENSE-UNKNOWN` low-severity
> notes for a few packages — those reflect metadata the scanner could not
> classify automatically, not missing licenses. The authoritative license data
> is the table above and the committed CycloneDX file.

---

Apache-2.0 © 2026 bulletproofsoftware-ai. See [LICENSE](../LICENSE) and [NOTICE](../NOTICE).
