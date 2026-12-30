"""Per-tenant quotas and per-project active-scan admission control.

The tenant is the *owner* of a project: collaborators' scans count against the owner, so adding members cannot be used to
get around a limit, and platform admins are exempt from daily/project quotas. The per-project active-scan cap applies to
every user (admins included) to protect workers from queue floods. A limit of 0 means unlimited.
"""

from __future__ import annotations

import threading
import weakref
from collections.abc import Callable
from contextlib import nullcontext
from datetime import timedelta

from fastapi import HTTPException
from sqlalchemy import func, select, update
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from securescan_server.config import Settings
from securescan_server.db import utcnow
from securescan_server.models import Project, Scan, User

WINDOW = timedelta(hours=24)
ACTIVE_SCAN_STATUSES = ("queued", "running")

_SQLITE_LOCKS_GUARD = threading.Lock()
_SQLITE_LOCKS: weakref.WeakKeyDictionary[Engine, threading.Lock] = weakref.WeakKeyDictionary()


def _sqlite_lock_for(engine: Engine) -> threading.Lock:
    with _SQLITE_LOCKS_GUARD:
        lock = _SQLITE_LOCKS.get(engine)
        if lock is None:
            lock = threading.Lock()
            _SQLITE_LOCKS[engine] = lock
        return lock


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


def active_scans_for_project(db: Session, project_id: str) -> int:
    return db.scalar(select(func.count()).select_from(Scan)
                     .where(Scan.project_id == project_id, Scan.status.in_(ACTIVE_SCAN_STATUSES))) or 0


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


def check_active_scan_limit(db: Session, settings: Settings, project_id: str) -> None:
    limit = settings.max_active_scans_per_project
    if limit and active_scans_for_project(db, project_id) >= limit:
        raise HTTPException(429, "too many scans are already queued for this project", headers={"Retry-After": "30"})


def check_scan_admission(db: Session, settings: Settings, project: Project) -> None:
    """Fast pre-check before expensive work (such as reading or extracting an uploaded archive)."""
    check_scan_quota(db, settings, project.owner)
    check_active_scan_limit(db, settings, project.id)


def admit_scan(
    db: Session,
    settings: Settings,
    project_id: str,
    owner_id: str,
    scan: Scan,
    *,
    before_commit: Callable[[Scan], None] | None = None,
) -> Scan:
    """Atomically verify quotas and active-scan limits, persist ``scan``, and commit.

    Serializes concurrent submissions on the project/owner so simultaneous uploads and repository scans cannot bypass
    ``max_active_scans_per_project`` or ``quota_max_scans_per_day``.
    """
    bind = db.get_bind()
    dialect = bind.dialect.name if bind is not None else ""
    db.rollback()  # release any prior read-only snapshot before acquiring write/row locks
    lock_ctx = _sqlite_lock_for(bind) if dialect == "sqlite" and isinstance(bind, Engine) else nullcontext()
    with lock_ctx:
        try:
            if dialect == "sqlite":
                # First statement in a fresh transaction: acquires SQLite's write lock at the latest WAL snapshot.
                res = db.execute(update(Project).where(Project.id == project_id).values(id=Project.id))
                if res.rowcount == 0:  # type: ignore[attr-defined]
                    raise HTTPException(404, "project not found")
            else:
                # Deterministic lock order (owner -> project) avoids deadlocks across concurrent requests/replicas.
                db.execute(select(User.id).where(User.id == owner_id).with_for_update())
                if db.scalar(select(Project.id).where(Project.id == project_id).with_for_update()) is None:
                    raise HTTPException(404, "project not found")
            owner = db.get(User, owner_id)
            if owner is None:
                raise HTTPException(404, "project not found")
            check_scan_quota(db, settings, owner)
            check_active_scan_limit(db, settings, project_id)
            db.add(scan)
            db.flush()
            if before_commit is not None:
                before_commit(scan)
            db.commit()
            return scan
        except Exception:
            db.rollback()
            raise


def usage(db: Session, settings: Settings, owner: User) -> dict[str, dict[str, int]]:
    unlimited = owner.role == "admin"
    return {
        "projects": {"used": project_count(db, owner), "limit": 0 if unlimited else settings.quota_max_projects},
        "scans_24h": {"used": scans_in_window(db, owner)[0],
                      "limit": 0 if unlimited else settings.quota_max_scans_per_day},
    }
