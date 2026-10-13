"""Application context and FastAPI dependencies."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from securescan_server.ai.base import Explainer
from securescan_server.config import Settings
from securescan_server.db import Database
from securescan_server.models import Project, ProjectMember, User
from securescan_server.notify import Notifier
from securescan_server.oidc import OidcClient
from securescan_server.ratelimit import Limiter
from securescan_server.security import RateLimiter, TokenError, TokenService
from securescan_server.statuses import StatusReporter
from securescan_server.worker import ScanExecutor

_bearer = HTTPBearer(auto_error=False)


@dataclass
class AppContext:
    settings: Settings
    db: Database
    tokens: TokenService
    executor: ScanExecutor
    explainer: Explainer
    limiter: Limiter = field(default_factory=RateLimiter)
    notifier: Notifier | None = None
    reporter: StatusReporter | None = None
    oidc: OidcClient | None = None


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


ROLE_ORDER = {"viewer": 1, "developer": 2, "maintainer": 3, "owner": 4}
ROLE_DESCRIPTIONS = {
    "viewer": "read findings and reports",
    "developer": "run scans and triage findings",
    "maintainer": "change settings, repository, alerts and members",
    "owner": "delete the project",
}


def role_of(project: Project, user: User, db: Session) -> str | None:
    """The user's role on the project, or None when they have no access. Platform admins act as owners."""
    if user.role == "admin" or project.owner_id == user.id:
        return "owner"
    member = db.get(ProjectMember, (project.id, user.id))
    return member.role if member is not None else None


def project_access(project_id: str, user: User, db: Session, need: str = "viewer") -> Project:
    """Fetch a project the user may use for ``need`` (a role).

    No access at all and a missing project are indistinguishable (404); a member whose role is too low gets a 403 that
    says what they could do instead.
    """
    project = db.get(Project, project_id)
    role = role_of(project, user, db) if project is not None else None
    if project is None or role is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "project not found")
    if ROLE_ORDER[role] < ROLE_ORDER[need]:
        raise HTTPException(status.HTTP_403_FORBIDDEN,
                            f"your role on this project ({role}) cannot do this - it needs {need} access")
    return project


def accessible_projects(user: User):  # type: ignore[no-untyped-def]
    """A ``select(Project)`` limited to the projects the user owns, belongs to, or (admin) all of them."""
    stmt = select(Project)
    if user.role != "admin":
        stmt = stmt.where(or_(Project.owner_id == user.id,
                              Project.id.in_(select(ProjectMember.project_id).where(ProjectMember.user_id == user.id))))
    return stmt
