"""Advertised configuration is backed by code.

Every environment variable named in the example config or the docs must be read by
the application, and every setting read into ``Config`` must be used outside
``app/config.py``, so a documented knob cannot silently do nothing. A retention window
in particular may only be advertised once something actually prunes forensic events.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP_SOURCE = "\n".join(p.read_text(encoding="utf-8") for p in sorted((ROOT / "app").rglob("*.py")))
DOCS = [
    ROOT / "README.md",
    ROOT / "docs" / "ADMINISTRATOR.md",
    ROOT / "docs" / "INSTALL.md",
    ROOT / "docs" / "HOW-TO-USE.md",
    ROOT / "docs" / "OVERVIEW.md",
    ROOT / "docs" / "audit-forwarder.md",
    ROOT / "media" / "system-overview.md",
]
EXAMPLE_CONFIG = ROOT / ".env.example"

# Upper-case identifiers the docs mention that are code constants or event types,
# not environment variables.
NOT_ENV = {
    "COORDINATION_FAILURE",
    "DATA_EXFILTRATION",
    "MEMORY_POISONING",
    "PRIVILEGE_ESCALATION",
    "PROMPT_INJECTION",
    "TOOL_ABUSE",
    "MAX_QUARANTINE_PER_CYCLE",
    "MAX_RETRY_AFTER_SEC",
}

_ENV_NAME = r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+"


COMPOSE_FILE = ROOT / "compose.yaml"


def _read_by_code() -> set[str]:
    # The app's os.environ reads, plus the variables compose.yaml interpolates (${NAME...}),
    # such as the host port: docker compose reads those, the app never sees them.
    names = set(re.findall(r"environ(?:\.get)?\(\s*[\"'](" + _ENV_NAME + r")[\"']", APP_SOURCE))
    names |= set(re.findall(r"\$\{(" + _ENV_NAME + r")", COMPOSE_FILE.read_text(encoding="utf-8")))
    return names


def _example_names() -> set[str]:
    # Active (NAME=...) and commented-out (# NAME=...) assignments; names only.
    text = EXAMPLE_CONFIG.read_text(encoding="utf-8")
    return set(re.findall(r"^#?\s*(" + _ENV_NAME + r")=", text, flags=re.MULTILINE))


def _doc_names() -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for doc in DOCS:
        for name in re.findall(r"`(" + _ENV_NAME + r")`", doc.read_text(encoding="utf-8")):
            out.setdefault(name, set()).add(doc.relative_to(ROOT).as_posix())
    return out


def test_non_env_allowlist_entries_exist_in_code():
    missing = sorted(n for n in NOT_ENV if n not in APP_SOURCE)
    assert not missing, f"stale NOT_ENV entries: {missing}"


def test_every_example_config_variable_is_read_by_the_code():
    unread = sorted(_example_names() - _read_by_code())
    assert not unread, f".env.example advertises variables the code never reads: {unread}"


def test_every_documented_variable_is_read_by_the_code():
    read = _read_by_code()
    unread = {n: sorted(files) for n, files in _doc_names().items() if n not in read and n not in NOT_ENV}
    assert not unread, f"docs advertise variables the code never reads: {unread}"


def test_every_config_setting_is_used_outside_config():
    # Reading a variable into Config is not enough: something must use it, or the
    # documented knob silently does nothing (QDRANT_URL, HOST/PORT and others did).
    config_src = (ROOT / "app" / "config.py").read_text(encoding="utf-8")
    settings = re.findall(r"^    ([A-Z][A-Z0-9_]*) = .*environ", config_src, flags=re.MULTILINE)
    assert settings, "no env-driven settings found in app/config.py"
    users = "\n".join(
        p.read_text(encoding="utf-8")
        for p in sorted((ROOT / "app").rglob("*.py"))
        if p.name != "config.py"
    )
    unused = sorted(n for n in settings if not re.search(r"\bConfig\." + n + r"\b", users))
    assert not unused, f"app/config.py reads settings nothing uses: {unused}"


def test_retention_is_not_advertised_without_pruning():
    claim = re.compile(r"configurable retention|retention period|RETENTION_DAYS|DELETE_AFTER_DAYS", re.IGNORECASE)
    claims = []
    for doc in [*DOCS, EXAMPLE_CONFIG]:
        for lineno, line in enumerate(doc.read_text(encoding="utf-8").splitlines(), 1):
            if claim.search(line):
                claims.append(f"{doc.relative_to(ROOT).as_posix()}:{lineno}")
    prunes = re.search(r"DELETE\s+FROM\s+forensic_events", APP_SOURCE, re.IGNORECASE)
    assert prunes or not claims, f"retention advertised but nothing prunes forensic_events: {claims}"
