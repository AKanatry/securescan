# syntax=docker/dockerfile:1.7

# ---- 1. build the single-page app --------------------------------------------------------------
FROM node:22-alpine AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

# ---- 2. build wheels for the engine + server ---------------------------------------------------
FROM python:3.13-slim AS wheels
WORKDIR /src
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip wheel --no-cache-dir --wheel-dir /wheels ".[server,postgres,redis]"

# ---- 3. runtime --------------------------------------------------------------------------------
FROM python:3.13-slim AS runtime
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1 \
    SECURESCAN_ENVIRONMENT=production \
    SECURESCAN_DATA_DIR=/data \
    SECURESCAN_DATABASE_URL=sqlite:////data/securescan.db \
    SECURESCAN_WEB_DIST=/app/web \
    SECURESCAN_AUTO_CREATE_SCHEMA=false \
    SECURESCAN_TRUSTED_PROXIES=false

# git: shallow clones for repository scans (see docs/security.md); nothing else from the package index
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 10001 securescan \
 && useradd --system --uid 10001 --gid securescan --home-dir /app --shell /usr/sbin/nologin securescan \
 && mkdir -p /data /app && chown -R securescan:securescan /data /app

WORKDIR /app
COPY --from=wheels /wheels /wheels
RUN pip install --no-cache-dir --no-index --find-links=/wheels "securescan[server,postgres,redis]" && rm -rf /wheels
COPY --chown=securescan:securescan alembic.ini ./
COPY --chown=securescan:securescan migrations ./migrations
COPY --chown=securescan:securescan --from=web /web/dist ./web
COPY --chown=securescan:securescan docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

USER securescan
VOLUME ["/data"]
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/readyz', timeout=4).status == 200 else 1)"
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["uvicorn", "securescan_server.main:app_factory", "--factory", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--no-server-header"]
