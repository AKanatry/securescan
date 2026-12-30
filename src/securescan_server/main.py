"""FastAPI application factory."""

from __future__ import annotations

import logging
import re
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from securescan_server import metrics
from securescan_server.ai import build_explainer
from securescan_server.config import Settings, get_settings
from securescan_server.db import Database
from securescan_server.deps import AppContext
from securescan_server.logging_setup import configure_logging, request_id_var
from securescan_server.notify import Notifier
from securescan_server.oidc import OidcClient
from securescan_server.ratelimit import build_limiter
from securescan_server.routes import (
    auth,
    findings,
    members,
    misc,
    notifications,
    projects,
    repository,
    scans,
    sso,
    webhooks,
)
from securescan_server.security import TokenService
from securescan_server.statuses import StatusReporter
from securescan_server.worker import ScanExecutor, purge_old_sources

log = logging.getLogger("securescan.api")
_REQ_ID = re.compile(r"^[A-Za-z0-9._-]{8,64}$")

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
    "Cross-Origin-Opener-Policy": "same-origin",
}
# The SPA only needs same-origin scripts/styles/fonts and same-origin API calls.
SPA_CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
           "font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level, settings.log_json)

    secret = settings.ensure_secret()
    if settings.oidc_enabled:
        if not settings.oidc_issuer.startswith("https://") and not (
                settings.oidc_allow_insecure_http and settings.oidc_issuer.startswith("http://")):
            raise RuntimeError("SECURESCAN_OIDC_ISSUER must be an https:// URL")
        if settings.is_production and not settings.public_base_url:
            raise RuntimeError("SECURESCAN_PUBLIC_BASE_URL must be set to use single sign-on in production "
                               "(it builds the redirect URI registered with the identity provider)")
    db = Database(settings.database_url)
    tokens = TokenService(secret, settings.access_token_minutes, settings.refresh_token_days)
    executor = ScanExecutor(db, settings)
    oidc_client = OidcClient(settings) if settings.oidc_enabled else None
    notifier = Notifier(db, settings)
    reporter = StatusReporter(db, settings)

    def finished(scan_id: str) -> None:
        notifier.scan_finished(scan_id)
        reporter.scan_finished(scan_id)

    executor.on_finished = finished
    executor.on_started = reporter.scan_started
    ctx = AppContext(settings=settings, db=db, tokens=tokens, executor=executor, explainer=build_explainer(settings),
                     notifier=notifier, reporter=reporter, oidc=oidc_client, limiter=build_limiter(settings, db))

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        settings.data_dir.mkdir(parents=True, exist_ok=True)
        settings.sources_dir.mkdir(parents=True, exist_ok=True)
        if settings.auto_create_schema:
            db.create_all()
        executor.recover()
        try:
            purge_old_sources(settings, db)
        except Exception:
            log.exception("source purge failed")
        log.info("securescan api started (env=%s, ai=%s)", settings.environment, ctx.explainer.name)
        yield
        executor.shutdown(wait=True)
        notifier.shutdown(wait=True)
        reporter.shutdown(wait=True)
        db.dispose()

    app = FastAPI(
        title="SecureScan API", version="0.1.0", lifespan=lifespan,
        docs_url=None if settings.is_production else "/api/docs",
        redoc_url=None, openapi_url=None if settings.is_production else "/api/openapi.json",
    )
    app.state.ctx = ctx

    app.add_middleware(
        CORSMiddleware, allow_origins=settings.cors_origins, allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "X-Requested-With", "X-Request-ID"],
        expose_headers=["X-Request-ID", "Retry-After"], max_age=600,
    )

    max_body = (settings.max_upload_mb + 2) * 1024 * 1024

    @app.middleware("http")
    async def request_context(request: Request, call_next):  # type: ignore[no-untyped-def]
        rid = request.headers.get("x-request-id", "")
        rid = rid if _REQ_ID.match(rid) else uuid.uuid4().hex
        token = request_id_var.set(rid)
        started = time.perf_counter()
        status_code = 500
        try:
            length = request.headers.get("content-length")
            if length and length.isdigit() and int(length) > max_body:
                response = JSONResponse({"error": {"code": "payload_too_large", "message": "request body too large",
                                                    "request_id": rid}}, status_code=413)
            else:
                response = await call_next(request)
            status_code = response.status_code
            response.headers["X-Request-ID"] = rid
            for k, v in SECURITY_HEADERS.items():
                response.headers.setdefault(k, v)
            path = request.url.path
            if path.startswith("/api"):
                response.headers.setdefault("Cache-Control", "no-store")
                response.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
            else:
                response.headers.setdefault("Content-Security-Policy", SPA_CSP)
            if settings.is_production:
                response.headers.setdefault("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
            return response
        finally:
            elapsed = time.perf_counter() - started
            route = request.scope.get("route")
            route_path = getattr(route, "path", "unmatched")
            metrics.HTTP_REQUESTS.labels(request.method, route_path, str(status_code)).inc()
            metrics.HTTP_LATENCY.labels(request.method, route_path).observe(elapsed)
            if request.url.path not in {"/healthz", "/readyz", "/metrics"}:
                log.info("%s %s -> %s", request.method, request.url.path, status_code,
                         extra={"method": request.method, "path": request.url.path, "status": status_code,
                                "duration_ms": round(elapsed * 1000, 1)})
            request_id_var.reset(token)

    def error(status_code: int, code: str, message: str, headers: dict | None = None, **extra) -> JSONResponse:
        body = {"error": {"code": code, "message": message, "request_id": request_id_var.get(), **extra}}
        return JSONResponse(body, status_code=status_code, headers=headers)

    @app.exception_handler(StarletteHTTPException)
    async def http_error(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = {401: "unauthorized", 403: "forbidden", 404: "not_found", 409: "conflict", 413: "payload_too_large",
                422: "unprocessable", 429: "rate_limited", 503: "unavailable"}.get(exc.status_code, "error")
        return error(exc.status_code, code, str(exc.detail), headers=getattr(exc, "headers", None))

    @app.exception_handler(RequestValidationError)
    async def validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
        fields = [{"field": ".".join(str(p) for p in e["loc"][1:]) or str(e["loc"][0]), "message": e["msg"]}
                  for e in exc.errors()[:10]]  # never echo the submitted values back
        return error(422, "validation_error", "request validation failed", fields=fields)

    @app.exception_handler(Exception)
    async def unhandled(_: Request, exc: Exception) -> JSONResponse:
        log.exception("unhandled error: %s", type(exc).__name__)
        return error(500, "internal_error", "an unexpected error occurred")

    for module in (auth, sso, projects, members, repository, notifications, scans, findings, misc, webhooks):
        app.include_router(module.router)

    _mount_spa(app, settings.web_dist)
    return app


def _mount_spa(app: FastAPI, dist: Path | None) -> None:
    if dist is None or not (dist / "index.html").is_file():
        return
    root = dist.resolve()

    @app.get("/{full_path:path}", include_in_schema=False)
    async def spa(full_path: str) -> FileResponse:
        if full_path.startswith("api/"):
            raise HTTPException(404, "not found")
        candidate = (root / full_path).resolve()
        if full_path and candidate.is_file() and root in candidate.parents:
            headers = {"Cache-Control": "public, max-age=31536000, immutable"} if "/assets/" in f"/{full_path}" else {}
            return FileResponse(candidate, headers=headers)
        return FileResponse(root / "index.html", headers={"Cache-Control": "no-cache"})


def app_factory() -> FastAPI:  # uvicorn --factory securescan_server.main:app_factory
    return create_app()
