# syntax=docker/dockerfile:1.7
# Pin the Python patch release and Debian suite; rebuild on a regular patch cadence.
FROM python:3.11.18-slim-trixie

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    DATABASE_URL=sqlite:////data/vulntracker.db

WORKDIR /app

# Apply current Debian security updates, install only Python runtime packages,
# then remove installer tooling so pip/setuptools/wheel are not shipped.
COPY requirements-runtime.txt /tmp/requirements-runtime.txt
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && python -m pip install --no-cache-dir --requirement /tmp/requirements-runtime.txt \
    && python -m pip uninstall -y pip setuptools wheel \
    && rm -f /tmp/requirements-runtime.txt \
    && groupadd --gid 10001 vulntracker \
    && useradd --uid 10001 --gid 10001 --create-home --no-log-init --shell /usr/sbin/nologin vulntracker \
    && mkdir -p /data \
    && chown -R 10001:10001 /app /data

COPY --chown=10001:10001 app/ /app/

USER 10001:10001

EXPOSE 8000

# Avoid access logs because the public-share contract passes passwords in the query string.
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2).read()"]

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
