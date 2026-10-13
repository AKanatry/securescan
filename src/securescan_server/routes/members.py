"""Project members and their roles."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from securescan_server import quota
from securescan_server.deps import (
    ROLE_DESCRIPTIONS,
    ROLE_ORDER,
    AppContext,
    current_user,
    get_ctx,
    get_session,
    project_access,
    role_of,
)
from securescan_server.models import Project, ProjectMember, User
from securescan_server.schemas import MemberIn, MemberList, MemberOut, MemberPatch, QuotaOut

router = APIRouter(tags=["members"])

MAX_MEMBERS = 50


def _out(user: User, role: str, created_at=None) -> MemberOut:  # type: ignore[no-untyped-def]
    return MemberOut(user_id=user.id, email=user.email, display_name=user.display_name, role=role,
                     added_at=created_at)


def _member_or_404(db: Session, project: Project, user_id: str) -> ProjectMember:
    member = db.get(ProjectMember, (project.id, user_id))
    if member is None:
        raise HTTPException(404, "that user is not a member of the project")
    return member


@router.get("/api/projects/{project_id}/members", response_model=MemberList)
def list_members(project_id: str, user: User = Depends(current_user),
                 db: Session = Depends(get_session, scope="function")) -> MemberList:
    p = project_access(project_id, user, db)
    rows = db.scalars(select(ProjectMember).where(ProjectMember.project_id == p.id).order_by(ProjectMember.created_at))
    members = [_out(p.owner, "owner", p.created_at), *[_out(m.user, m.role, m.created_at) for m in rows]]
    return MemberList(your_role=role_of(p, user, db) or "viewer", members=members,
                      roles={r: ROLE_DESCRIPTIONS[r] for r in ROLE_ORDER})


@router.post("/api/projects/{project_id}/members", response_model=MemberOut, status_code=201)
def add_member(project_id: str, body: MemberIn, user: User = Depends(current_user), ctx: AppContext = Depends(get_ctx),
               db: Session = Depends(get_session, scope="function")) -> MemberOut:
    """Give an existing account access to the project."""
    p = project_access(project_id, user, db, "maintainer")
    allowed, retry = ctx.limiter.check(f"members:{user.id}", 30, 3600)  # slows down probing for registered e-mails
    if not allowed:
        raise HTTPException(429, "too many invitations; try again later", headers={"Retry-After": str(retry)})
    count = db.scalar(select(func.count()).select_from(ProjectMember).where(ProjectMember.project_id == p.id)) or 0
    if count >= MAX_MEMBERS:
        raise HTTPException(409, f"a project can have at most {MAX_MEMBERS} members")
    target = db.scalar(select(User).where(func.lower(User.email) == body.email.strip().lower(), User.is_active.is_(True)))
    if target is None:
        raise HTTPException(404, "there is no active account with that e-mail address")
    if target.id == p.owner_id:
        raise HTTPException(409, "that account already owns the project")
    if db.get(ProjectMember, (p.id, target.id)) is not None:
        raise HTTPException(409, "that account is already a member; change its role instead")
    member = ProjectMember(project_id=p.id, user_id=target.id, role=body.role, added_by_id=user.id)
    db.add(member)
    db.flush()
    return _out(target, member.role, member.created_at)


@router.patch("/api/projects/{project_id}/members/{user_id}", response_model=MemberOut)
def change_role(project_id: str, user_id: str, body: MemberPatch, user: User = Depends(current_user),
                db: Session = Depends(get_session, scope="function")) -> MemberOut:
    p = project_access(project_id, user, db, "maintainer")
    if user_id == p.owner_id:
        raise HTTPException(409, "the owner's role cannot be changed")
    member = _member_or_404(db, p, user_id)
    member.role = body.role
    db.flush()
    return _out(member.user, member.role, member.created_at)


@router.delete("/api/projects/{project_id}/members/{user_id}", status_code=204)
def remove_member(project_id: str, user_id: str, user: User = Depends(current_user),
                  db: Session = Depends(get_session, scope="function")) -> None:
    """A maintainer removes someone; anyone can remove themselves (leave the project)."""
    p = project_access(project_id, user, db, "viewer" if user_id == user.id else "maintainer")
    if user_id == p.owner_id:
        raise HTTPException(409, "the owner cannot be removed; delete the project instead")
    db.delete(_member_or_404(db, p, user_id))


@router.get("/api/quota", response_model=QuotaOut)
def my_quota(user: User = Depends(current_user), ctx: AppContext = Depends(get_ctx),
             db: Session = Depends(get_session, scope="function")) -> QuotaOut:
    return QuotaOut(**quota.usage(db, ctx.settings, user))
