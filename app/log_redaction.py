"""Keep credentials that arrive in URL query strings out of uvicorn's logs.

The control API never reads a token from the query string, but a misconfigured or
legacy client may still send one (for example an old dashboard build opening
``/api/security/ws?token=...``). uvicorn writes the full path and query string of
every HTTP request (``uvicorn.access``) and every WebSocket handshake
(``uvicorn.error``), so without this filter that value would land in the log in
cleartext. The filter rewrites the log record's arguments before any handler
formats them.
"""

from __future__ import annotations

import logging
import re

REDACTED = "[REDACTED]"
UVICORN_LOGGERS = ("uvicorn.access", "uvicorn.error")

_SENSITIVE_QUERY = re.compile(
    r"([?&](?:token|access_token|api_key|apikey|key|secret|password)=)[^&\s\"']*",
    re.IGNORECASE,
)


def redact(text: str) -> str:
    """Replace the value of every credential-like query parameter in ``text``."""
    return _SENSITIVE_QUERY.sub(lambda m: m.group(1) + REDACTED, text)


class QueryCredentialRedactor(logging.Filter):
    """Redact credential-like query parameters in a record's message and arguments."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact(record.msg)
        if isinstance(record.args, tuple):
            record.args = tuple(redact(a) if isinstance(a, str) else a for a in record.args)
        elif isinstance(record.args, dict):
            record.args = {k: redact(v) if isinstance(v, str) else v for k, v in record.args.items()}
        return True


def install_log_redaction() -> None:
    """Attach the redactor to uvicorn's loggers (idempotent).

    Logger-level filters survive uvicorn's ``logging.config.dictConfig`` call, which
    replaces handlers but leaves existing filters in place.
    """
    for name in UVICORN_LOGGERS:
        logger = logging.getLogger(name)
        if not any(isinstance(f, QueryCredentialRedactor) for f in logger.filters):
            logger.addFilter(QueryCredentialRedactor())
