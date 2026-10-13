"""Connecting a project to a Git repository: configuration, on-demand scans and the webhook secret."""

from __future__ import annotations

import secrets

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from securescan_server import quota, secretbox
from securescan_server.deps import AppContext, current_user, get_ctx, get_session, project_access
from securescan_server.gitsource import RepositoryError, validate_branch, validate_repo_url
from securescan_server.models import Project, Scan, User
from securescan_server.schemas import RepositoryIn, RepositoryOut, RepositoryScanIn, ScanDetail

router = APIRouter(prefix="/api/projects", tags=["repository"])

ACTIVE = ("queued", "running")


def webhook_path(project: Project) -> str:
    return f"/api/webhooks/{project.id}"


def repository_out(ctx: AppContext, p: Project, secret: str | None = None) -> RepositoryOut:
    if not p.repo_url:
        return RepositoryOut(configured=False)
    base = ctx.settings.public_base_url.rstrip("/")
    path = webhook_path(p)
    return RepositoryOut(configured=True, url=p.repo_url, branch=p.repo_branch, webhook_path=path,
                         webhook_url=f"{base}{path}" if base else None, webhook_secret=secret,
                         has_token=bool(p.repo_token), report_status=p.report_status,
                         status_fail_on=p.status_fail_on)


def queue_git_scan(db: Session, ctx: AppContext, p: Project, *, created_by: str | None, branch: str | None,
                   commit: str | None, label: str, audit: bool = False) -> Scan:
    """Create a queued scan of the project's repository and hand it to the workers."""
    quota.check_scan_quota(db, ctx.settings, p.owner)
    active = db.scalar(select(func.count()).select_from(Scan)
                       .where(Scan.project_id == p.id, Scan.status.in_(ACTIVE))) or 0
    if active >= ctx.settings.max_active_scans_per_project:
        raise HTTPException(429, "too many scans are already queued for this project", headers={"Retry-After": "30"})
    scan = Scan(project_id=p.id, created_by_id=created_by, status="queued", source_type="git",
                branch=branch or p.repo_branch, commit_sha=commit, label=label[:200],
                config={"audit": True} if audit else {})
    db.add(scan)
    db.commit()
    ctx.executor.submit(scan.id)
    return scan


@router.put("/{project_id}/repository", response_model=RepositoryOut)
def set_repository(project_id: str, body: RepositoryIn, user: User = Depends(current_user),
                   ctx: AppContext = Depends(get_ctx), db: Session = Depends(get_session, scope="function")) -> RepositoryOut:
    """Connect the project to a public Git repository. The first call also creates the webhook secret."""
    p = project_access(project_id, user, db, "maintainer")
    if not ctx.settings.git_enabled:
        raise HTTPException(422, "Git repositories are disabled on this server")
    try:
        url = validate_repo_url(body.url, ctx.settings)
        branch = validate_branch(body.branch) if body.branch and body.branch.strip() else None
    except RepositoryError as exc:
        raise HTTPException(422, str(exc)) from exc
    p.repo_url, p.repo_branch = url, branch
    if body.token is not None:  # None: keep what is stored
        if body.token.strip():
            if not url.lower().startswith(("https://", "http://")):
                raise HTTPException(422, "an access token can only be used with an http(s) repository")
            try:
                p.repo_token = secretbox.seal(ctx.settings.secret_key, body.token)
            except secretbox.SecretBoxError as exc:
                raise HTTPException(422, str(exc)) from exc
        else:
            p.repo_token = None
    if body.report_status is not None:
        p.report_status = body.report_status
    if body.status_fail_on is not None:
        p.status_fail_on = body.status_fail_on
    if p.report_status and not p.repo_token:
        raise HTTPException(422, "reporting commit statuses needs an access token with permission to write them")
    secret = None
    if not p.webhook_secret:
        secret = p.webhook_secret = secrets.token_urlsafe(32)
    db.flush()
    return repository_out(ctx, p, secret)


@router.get("/{project_id}/repository", response_model=RepositoryOut)
def get_repository(project_id: str, user: User = Depends(current_user), ctx: AppContext = Depends(get_ctx),
                   db: Session = Depends(get_session, scope="function")) -> RepositoryOut:
    return repository_out(ctx, project_access(project_id, user, db))


@router.delete("/{project_id}/repository", status_code=204)
def clear_repository(project_id: str, user: User = Depends(current_user),
                     db: Session = Depends(get_session, scope="function")) -> None:
    p = project_access(project_id, user, db, "maintainer")
    p.repo_url = p.repo_branch = p.webhook_secret = p.repo_token = None  # the old secret stops working immediately
    p.report_status = False


@router.post("/{project_id}/repository/webhook-secret", response_model=RepositoryOut)
def rotate_webhook_secret(project_id: str, user: User = Depends(current_user), ctx: AppContext = Depends(get_ctx),
                          db: Session = Depends(get_session, scope="function")) -> RepositoryOut:
    p = project_access(project_id, user, db, "maintainer")
    if not p.repo_url:
        raise HTTPException(409, "the project has no repository")
    p.webhook_secret = secret = secrets.token_urlsafe(32)
    db.flush()
    return repository_out(ctx, p, secret)


@router.post("/{project_id}/scans/repository", response_model=ScanDetail, status_code=202)
def scan_repository(project_id: str, body: RepositoryScanIn | None = None, user: User = Depends(current_user),
                    ctx: AppContext = Depends(get_ctx), db: Session = Depends(get_session, scope="function")) -> ScanDetail:
    """Clone the project's repository and scan it in the background."""
    p = project_access(project_id, user, db, "developer")
    if not p.repo_url:
        raise HTTPException(409, "connect a repository to this project first")
    body = body or RepositoryScanIn()
    try:
        branch = validate_branch(body.branch) if body.branch and body.branch.strip() else p.repo_branch
    except RepositoryError as exc:
        raise HTTPException(422, str(exc)) from exc
    scan = queue_git_scan(db, ctx, p, created_by=user.id, branch=branch, commit=None,
                          label=f"{branch or 'default branch'} (manual)", audit=body.audit)
    return ScanDetail.model_validate(scan)
