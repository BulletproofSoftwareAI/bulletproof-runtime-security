"""Security floors for runtime dependencies, and SBOM drift.

The floors are the lowest releases that fix advisories this service was exposed to:

- cryptography 50.0.0: CVE-2026-69247 (PKCS#7 EnvelopedData Bleichenbacher oracle,
  fixed in 50.0.0) and CVE-2026-69249 (exponential X.509 path building, fixed in 49.0.0).
- PyJWT 2.15.0: GHSA-ffc3-869f-jxw9 and related advisories.
- anyio 4.14.2: GHSA-82r6-8w77-94w6 / PYSEC-2026-4025.

The SBOM checks keep docs/SBOM.md and the CycloneDX file in step with requirements.txt,
so a dependency bump that forgets to regenerate the SBOM fails here.
"""

from __future__ import annotations

import json
import re
from importlib.metadata import version as installed_version
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
REQUIREMENTS = ROOT / "requirements.txt"
SBOM_JSON = ROOT / "docs" / "bulletproof-runtime-security.cyclonedx.json"
SBOM_MD = ROOT / "docs" / "SBOM.md"

FLOORS = {
    "cryptography": (50, 0, 0),
    "pyjwt": (2, 15, 0),
    "anyio": (4, 14, 2),
}

_REQ = re.compile(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*(==|>=)\s*([0-9][0-9A-Za-z.]*)")


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _ver(text: str) -> tuple[int, ...]:
    return tuple(int(p) for p in re.findall(r"\d+", text)[:3])


def _requirements() -> dict[str, tuple[str, str]]:
    out: dict[str, tuple[str, str]] = {}
    for line in REQUIREMENTS.read_text(encoding="utf-8").splitlines():
        m = _REQ.match(line.split("#", 1)[0].strip())
        if m:
            out[_norm(m.group(1))] = (m.group(2), m.group(3))
    return out


@pytest.mark.parametrize("package", sorted(FLOORS))
def test_requirements_meet_security_floor(package):
    reqs = _requirements()
    assert package in reqs, f"{package} missing from requirements.txt"
    _, pinned = reqs[package]
    assert _ver(pinned) >= FLOORS[package], (
        f"{package} {pinned} in requirements.txt is below the security floor "
        f"{'.'.join(map(str, FLOORS[package]))}"
    )


@pytest.mark.parametrize("package", sorted(FLOORS))
def test_installed_version_meets_security_floor(package):
    assert _ver(installed_version(package)) >= FLOORS[package]


def test_cyclonedx_sbom_matches_exact_pins():
    bom = json.loads(SBOM_JSON.read_text(encoding="utf-8"))
    listed = {_norm(c["name"]): c["version"] for c in bom["components"]}
    for name, (op, pinned) in _requirements().items():
        assert name in listed, f"{name} missing from the CycloneDX SBOM"
        if op == "==":
            assert listed[name] == pinned, (
                f"CycloneDX SBOM lists {name} {listed[name]}, requirements.txt pins {pinned}"
            )
        else:
            assert _ver(listed[name]) >= _ver(pinned), f"SBOM {name} {listed[name]} < floor {pinned}"


def test_every_sbom_component_has_a_publisher_hash():
    bom = json.loads(SBOM_JSON.read_text(encoding="utf-8"))
    unhashed = [c["name"] for c in bom["components"] if not c.get("hashes")]
    assert not unhashed, f"components without a SHA-256 hash: {unhashed}"


def test_sbom_markdown_table_matches_exact_pins():
    rows: dict[str, str] = {}
    for line in SBOM_MD.read_text(encoding="utf-8").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) == 3 and re.match(r"^\d", cells[1]):
            rows[_norm(re.sub(r"\[.*\]", "", cells[0]))] = cells[1].split()[0]
    for name, (op, pinned) in _requirements().items():
        assert name in rows, f"{name} missing from the docs/SBOM.md direct-dependency table"
        if op == "==":
            assert rows[name] == pinned, f"docs/SBOM.md lists {name} {rows[name]}, pinned {pinned}"


ACCEPTED_RISK = ROOT / "docs" / "SECURITY-ACCEPTED-RISK.md"
DOCKERFILE = ROOT / "Dockerfile"
_ZERO_HIGH = re.compile(r"\b0\s+(?:critical\s*/\s*0\s+)?high\b|\b0\s+high\s*/\s*0\s+critical\b", re.IGNORECASE)


def test_readme_and_sbom_make_no_zero_high_claim():
    # The release image carries accepted base-OS HIGH findings (no upstream fix), so a
    # blanket "0 high" statement would be false. Point to the accepted-risk list instead.
    for doc in (ROOT / "README.md", SBOM_MD, ROOT / "docs" / "ADMINISTRATOR.md"):
        hits = [n for n, line in enumerate(doc.read_text(encoding="utf-8").splitlines(), 1) if _ZERO_HIGH.search(line)]
        assert not hits, f"{doc.name} claims zero HIGH findings on lines {hits}"


def test_accepted_risk_list_is_present_and_linked():
    text = ACCEPTED_RISK.read_text(encoding="utf-8")
    assert text.startswith("# Accepted security risk")
    assert "Accepted: **" in text
    for doc in (ROOT / "README.md", SBOM_MD):
        assert "SECURITY-ACCEPTED-RISK.md" in doc.read_text(encoding="utf-8"), f"{doc.name} does not link it"


def test_image_build_upgrades_os_packages_and_drops_pip():
    text = DOCKERFILE.read_text(encoding="utf-8")
    assert "apt-get upgrade" in text
    assert re.search(r"pip install --no-cache-dir --upgrade pip setuptools wheel", text)
    assert re.search(r"pip uninstall -y pip\b", text)
