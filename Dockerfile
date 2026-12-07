# syntax=docker/dockerfile:1.7
# Exact Python patch and Debian release are pinned; rebuild regularly for OS security updates.
FROM python:3.11.18-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    DATABASE_URL=sqlite:////data/vulntracker.db

WORKDIR /app

# Install only the production runtime dependencies.
COPY requirements-runtime.txt /tmp/requirements-runtime.txt
RUN python -m pip install --no-cache-dir --requirement /tmp/requirements-runtime.txt \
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
