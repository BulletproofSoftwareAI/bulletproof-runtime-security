FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

WORKDIR /app

# Pick up Debian security fixes published after the base image was built, and
# current packaging tools (old pip/setuptools/wheel carry their own CVEs).
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir --upgrade pip setuptools wheel

COPY requirements.txt .
# pip is not needed at runtime and vendors its own urllib3/msgpack/pkg_resources,
# which trail upstream security fixes, so it is removed once the deps are in.
RUN pip install --no-cache-dir -r requirements.txt \
    && pip uninstall -y pip

COPY app /app/app

EXPOSE 8093

ENV SQLITE_PATH=/security/runtime_security.sqlite \
    AUDIT_DB_PATH=/security/audit_bus.sqlite

# Run as an unprivileged user (CIS Docker Benchmark DI-0001 / opengrep missing-user).
# Create the SQLite data dir up front and hand ownership to the non-root user.
RUN useradd --create-home --uid 10001 appuser \
    && mkdir -p /security \
    && chown -R appuser:appuser /security /app
USER appuser

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8093/health').read()" || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8093", "--workers", "1"]
