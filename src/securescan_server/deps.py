"""Application context and FastAPI dependencies."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from securescan_server.ai.base import Explainer
from securescan_server.config import Settings
from securescan_server.db import Database
from securescan_server.models import Project, User
from securescan_server.notify import Notifier
from securescan_server.security import RateLimiter, TokenError, TokenService
from securescan_server.worker import ScanExecutor

_bearer = HTTPBearer(auto_error=False)


@dataclass
class AppContext:
    settings: Settings
    db: Database
    tokens: TokenService
    executor: ScanExecutor
    explainer: Explainer
    limiter: RateLimiter = field(default_factory=RateLimiter)
    notifier: Notifier | None = None


def get_ctx(request: Request) -> AppContext:
    return request.app.state.ctx


def get_session(ctx: AppContext = Depends(get_ctx)) -> Iterator[Session]:
    with ctx.db.session() as s:
        yield s


def current_user(
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
    ctx: AppContext = Depends(get_ctx),
    db: Session = Depends(get_session, scope="function"),
) -> User:
    unauthorized = HTTPException(status.HTTP_401_UNAUTHORIZED, "authentication required",
                                 headers={"WWW-Authenticate": "Bearer"})
    if creds is None or creds.scheme.lower() != "bearer":
        raise unauthorized
    try:
        claims = ctx.tokens.decode(creds.credentials, "access")
    except TokenError:
        raise unauthorized from None
    user = db.get(User, claims["sub"])
    if user is None or not user.is_active:
        raise unauthorized
    return user


def client_key(request: Request, ctx: AppContext) -> str:
    if ctx.settings.trusted_proxies:
        fwd = request.headers.get("x-forwarded-for")
        if fwd:
            return fwd.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def owned_project(project_id: str, user: User, db: Session) -> Project:
    """Fetch a project the user may access. Unknown and foreign projects are indistinguishable (404)."""
    project = db.get(Project, project_id)
    if project is None or (project.owner_id != user.id and user.role != "admin"):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "project not found")
    return project
