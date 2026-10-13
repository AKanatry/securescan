"""Push webhooks from GitHub and GitLab: a push to the project's branch queues a scan of the repository.

Nothing in the payload is trusted before the signature (GitHub: HMAC-SHA256 of the raw body; GitLab: the shared token) is
verified in constant time. The scan always clones the repository itself; the payload only decides *whether* to scan.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from securescan_server.deps import AppContext, get_ctx, get_session
from securescan_server.gitsource import RepositoryError, validate_branch
from securescan_server.models import Project, Scan
from securescan_server.routes.repository import ACTIVE, queue_git_scan

router = APIRouter(prefix="/api/webhooks", tags=["webhooks"])

MAX_BODY = 1024 * 1024
_SHA = re.compile(r"^[0-9a-f]{40,64}$")


def _signature_ok(secret: str, body: bytes, request: Request) -> bool:
    github = request.headers.get("x-hub-signature-256", "")
    if github:
        expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
        return hmac.compare_digest(github.encode(), expected.encode())
    gitlab = request.headers.get("x-gitlab-token", "")
    return bool(gitlab) and hmac.compare_digest(gitlab.encode(), secret.encode())


def _default_branch(payload: dict) -> str:
    """The default branch the Git host reports in the (already authenticated) payload."""
    repo = payload.get("repository") or payload.get("project") or {}
    value = repo.get("default_branch") if isinstance(repo, dict) else None
    return value if isinstance(value, str) else ""


@router.post("/{project_id}", status_code=202)
async def receive(project_id: str, request: Request, ctx: AppContext = Depends(get_ctx),
                  db: Session = Depends(get_session, scope="function")) -> dict[str, str]:
    allowed, retry = ctx.limiter.check(f"webhook:{project_id}", ctx.settings.webhook_rate_limit,
                                       ctx.settings.webhook_rate_window_seconds)
    if not allowed:
        raise HTTPException(429, "too many webhook deliveries", headers={"Retry-After": str(retry)})
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > MAX_BODY:
        raise HTTPException(413, "payload too large")
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BODY:
            raise HTTPException(413, "payload too large")

    project = db.get(Project, project_id)
    if project is None or not project.webhook_secret or not project.repo_url:
        raise HTTPException(404, "no repository is connected to this project")
    if not _signature_ok(project.webhook_secret, body, request):
        raise HTTPException(401, "invalid webhook signature")

    event = (request.headers.get("x-github-event") or request.headers.get("x-gitlab-event") or "").lower()
    if event == "ping":
        return {"status": "pong"}
    if event not in {"push", "push hook"}:
        return {"status": "ignored", "reason": "only push events are scanned"}
    try:
        payload = json.loads(body)
        ref = str(payload.get("ref", ""))
        after = str(payload.get("after") or payload.get("checkout_sha") or "")
    except (ValueError, AttributeError):
        raise HTTPException(422, "the payload is not valid JSON") from None
    if not ref.startswith("refs/heads/"):
        return {"status": "ignored", "reason": "not a branch push"}
    branch = ref[len("refs/heads/"):]
    wanted_branch = project.repo_branch or _default_branch(payload)
    if not wanted_branch or branch != wanted_branch:
        return {"status": "ignored", "reason": "pushes to this branch are not scanned"}
    try:
        validate_branch(branch)
    except RepositoryError:
        return {"status": "ignored", "reason": "the branch name is not supported"}
    if not _SHA.match(after) or set(after) == {"0"}:  # a branch deletion has an all-zero 'after'
        return {"status": "ignored", "reason": "no commit to scan"}
    already = db.scalar(select(Scan.id).where(Scan.project_id == project.id, Scan.commit_sha == after,
                                              Scan.status.in_((*ACTIVE, "completed"))).limit(1))
    if already:
        return {"status": "ignored", "reason": "this commit is already scanned", "scan_id": already}
    scan = queue_git_scan(db, ctx, project, created_by=project.owner_id, branch=branch[:100], commit=after,
                          label=f"{branch[:80]}@{after[:7]} (push)")
    return {"status": "queued", "scan_id": scan.id}
