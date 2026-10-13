"""Per-tenant quotas. The tenant is the *owner* of a project: collaborators' scans count against the owner, so adding
members cannot be used to get around a limit, and platform admins are exempt. A limit of 0 means unlimited."""

from __future__ import annotations

from datetime import timedelta

from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from securescan_server.config import Settings
from securescan_server.db import utcnow
from securescan_server.models import Project, Scan, User

WINDOW = timedelta(hours=24)


def project_count(db: Session, owner: User) -> int:
    return db.scalar(select(func.count()).select_from(Project).where(Project.owner_id == owner.id)) or 0


def scans_in_window(db: Session, owner: User) -> tuple[int, Scan | None]:
    """Scans created in the last 24 hours in the owner's projects, and the oldest of them."""
    since = utcnow() - WINDOW
    base = select(Scan).join(Project, Project.id == Scan.project_id).where(
        Project.owner_id == owner.id, Scan.created_at >= since)
    count = db.scalar(select(func.count()).select_from(base.subquery())) or 0
    oldest = db.scalars(base.order_by(Scan.created_at).limit(1)).first() if count else None
    return count, oldest


def check_project_quota(db: Session, settings: Settings, owner: User) -> None:
    limit = settings.quota_max_projects
    if limit and owner.role != "admin" and project_count(db, owner) >= limit:
        raise HTTPException(403, f"project quota reached: an account can own at most {limit} projects")


def check_scan_quota(db: Session, settings: Settings, owner: User) -> None:
    limit = settings.quota_max_scans_per_day
    if not limit or owner.role == "admin":
        return
    count, oldest = scans_in_window(db, owner)
    if count >= limit:
        retry = 60
        if oldest is not None:
            retry = max(60, int((oldest.created_at + WINDOW - utcnow()).total_seconds()) + 1)
        raise HTTPException(429, f"scan quota reached: at most {limit} scans per 24 hours for this project owner",
                            headers={"Retry-After": str(retry)})


def usage(db: Session, settings: Settings, owner: User) -> dict[str, dict[str, int]]:
    unlimited = owner.role == "admin"
    return {
        "projects": {"used": project_count(db, owner), "limit": 0 if unlimited else settings.quota_max_projects},
        "scans_24h": {"used": scans_in_window(db, owner)[0],
                      "limit": 0 if unlimited else settings.quota_max_scans_per_day},
    }
