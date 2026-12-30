"""Projects and scan submission."""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from securescan.config import Config, ConfigError
from securescan_server import quota, scoring
from securescan_server.archive import ArchiveError, extract_zip
from securescan_server.deps import (
    AppContext,
    accessible_projects,
    current_user,
    get_ctx,
    get_session,
    project_access,
    role_of,
)
from securescan_server.models import FindingState, Project, ProjectMember, Scan, User
from securescan_server.queries import active_counts, latest_scans, weighted_risk, weighted_risks
from securescan_server.runner import SAFE_CONFIG_KEYS, sanitize_config
from securescan_server.schemas import Page, ProjectIn, ProjectOut, ProjectPatch, ScanDetail, ScanSummary

router = APIRouter(prefix="/api/projects", tags=["projects"])


def validate_settings(settings: dict[str, Any]) -> dict[str, Any]:
    unknown = set(settings) - SAFE_CONFIG_KEYS
    if unknown:
        raise HTTPException(422, f"unsupported scan setting(s): {', '.join(sorted(unknown))}")
    try:
        Config.from_dict(settings)
    except (ConfigError, ValueError, TypeError) as exc:
        raise HTTPException(422, f"invalid scan settings: {exc}") from exc
    return sanitize_config(settings)


def project_out(db: Session, p: Project, latest: Scan | None = None, counts: dict[str, int] | None = None,
                risk: float | None = None, scan_count: int | None = None, role: str = "owner") -> ProjectOut:
    """``counts``, ``risk`` and ``scan_count`` can be supplied by a caller that batched them for many projects."""
    out = ProjectOut.model_validate(p)
    out.role, out.owner_email = role, p.owner.email
    if latest is not None:
        out.latest_scan = ScanSummary.model_validate(latest)
        out.active_counts = counts if counts is not None else active_counts(db, [latest.id])[latest.id]
        out.grade = scoring.grade(risk if risk is not None else weighted_risk(db, [latest.id]))
    out.scan_count = scan_count if scan_count is not None else (
        db.scalar(select(func.count()).select_from(Scan).where(Scan.project_id == p.id)) or 0)
    return out


@router.get("", response_model=list[ProjectOut])
def list_projects(user: User = Depends(current_user), db: Session = Depends(get_session, scope="function")) -> list[ProjectOut]:
    projects = list(db.scalars(accessible_projects(user).order_by(Project.created_at.desc())))
    pids = [p.id for p in projects]
    roles = {m.project_id: m.role for m in db.scalars(select(ProjectMember).where(ProjectMember.user_id == user.id))}
    latest = latest_scans(db, pids)
    latest_ids = [s.id for s in latest.values()]
    counts = active_counts(db, latest_ids)
    risks = weighted_risks(db, latest_ids)
    totals = dict(db.execute(select(Scan.project_id, func.count()).where(Scan.project_id.in_(pids))
                             .group_by(Scan.project_id)).all()) if pids else {}
    return [project_out(db, p, latest.get(p.id), counts.get(latest[p.id].id) if p.id in latest else None,
                        risks.get(latest[p.id].id) if p.id in latest else None, totals.get(p.id, 0),
                        "owner" if user.role == "admin" or p.owner_id == user.id else roles.get(p.id, "viewer"))
            for p in projects]


@router.post("", response_model=ProjectOut, status_code=201)
def create_project(body: ProjectIn, user: User = Depends(current_user), ctx: AppContext = Depends(get_ctx),
                   db: Session = Depends(get_session, scope="function")) -> ProjectOut:
    quota.check_project_quota(db, ctx.settings, user)
    p = Project(owner_id=user.id, name=body.name, description=body.description, ai_enabled=body.ai_enabled,
                settings=validate_settings(body.settings))
    db.add(p)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "you already have a project with this name") from None
    return project_out(db, p)


@router.get("/{project_id}", response_model=ProjectOut)
def get_project(project_id: str, user: User = Depends(current_user), db: Session = Depends(get_session, scope="function")) -> ProjectOut:
    p = project_access(project_id, user, db)
    latest = latest_scans(db, [p.id]).get(p.id)
    return project_out(db, p, latest, role=role_of(p, user, db) or "viewer")


@router.patch("/{project_id}", response_model=ProjectOut)
def update_project(project_id: str, body: ProjectPatch, user: User = Depends(current_user),
                   db: Session = Depends(get_session, scope="function")) -> ProjectOut:
    p = project_access(project_id, user, db, "maintainer")
    if body.name is not None:
        p.name = body.name.strip()
    if body.description is not None:
        p.description = body.description
    if body.ai_enabled is not None:
        p.ai_enabled = body.ai_enabled
    if body.settings is not None:
        p.settings = validate_settings(body.settings)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "you already have a project with this name") from None
    return project_out(db, p, latest_scans(db, [p.id]).get(p.id), role=role_of(p, user, db) or "viewer")


@router.delete("/{project_id}", status_code=204)
def delete_project(project_id: str, user: User = Depends(current_user), ctx: AppContext = Depends(get_ctx),
                   db: Session = Depends(get_session, scope="function")) -> None:
    p = project_access(project_id, user, db, "owner")
    scan_ids = list(db.scalars(select(Scan.id).where(Scan.project_id == p.id)))
    db.delete(p)
    db.flush()
    for sid in scan_ids:
        shutil.rmtree(ctx.settings.sources_dir / sid, ignore_errors=True)


@router.get("/{project_id}/scans", response_model=Page[ScanSummary])
def list_scans(project_id: str, limit: int = 20, offset: int = 0, user: User = Depends(current_user),
               db: Session = Depends(get_session, scope="function")) -> Page[ScanSummary]:
    p = project_access(project_id, user, db)
    limit = max(1, min(limit, 100))
    total = db.scalar(select(func.count()).select_from(Scan).where(Scan.project_id == p.id)) or 0
    rows = db.scalars(select(Scan).where(Scan.project_id == p.id).order_by(Scan.created_at.desc())
                      .limit(limit).offset(max(offset, 0)))
    return Page(items=[ScanSummary.model_validate(s) for s in rows], total=total, limit=limit, offset=offset)


@router.post("/{project_id}/scans", response_model=ScanDetail, status_code=202)
async def create_scan(
    project_id: str,
    file: UploadFile = File(...),
    label: str = Form(default="", max_length=200),
    audit: bool = Form(default=False),
    user: User = Depends(current_user),
    ctx: AppContext = Depends(get_ctx),
    db: Session = Depends(get_session, scope="function"),
) -> ScanDetail:
    """Upload a ZIP archive of source code; analysis runs in the background."""
    p = project_access(project_id, user, db, "developer")
    project_id_val, owner_id_val = p.id, p.owner_id
    quota.check_scan_admission(db, ctx.settings, p)
    limit = ctx.settings.max_upload_mb * 1024 * 1024
    tmp_dir = Path(tempfile.mkdtemp(prefix="ss-upload-"))
    dest: Path | None = None
    try:
        archive = tmp_dir / "upload.zip"
        size = 0
        with open(archive, "wb") as out:
            while chunk := await file.read(1024 * 1024):
                size += len(chunk)
                if size > limit:
                    raise HTTPException(413,
                                        f"upload exceeds {ctx.settings.max_upload_mb} MB")
                out.write(chunk)
        extracted = tmp_dir / "extracted"
        try:
            extract_zip(archive, extracted, max_files=ctx.settings.max_archive_files,
                        max_total_bytes=ctx.settings.max_extracted_mb * 1024 * 1024)
        except ArchiveError as exc:
            raise HTTPException(422, str(exc)) from exc
        scan = Scan(project_id=project_id_val, created_by_id=user.id, status="queued", source_type="upload",
                    label=(label or file.filename or "upload")[:200], config={"audit": True} if audit else {})

        def move_sources(admitted: Scan) -> None:
            nonlocal dest
            dest = ctx.settings.sources_dir / admitted.id
            ctx.settings.sources_dir.mkdir(parents=True, exist_ok=True)
            shutil.move(str(extracted), str(dest))

        try:
            quota.admit_scan(db, ctx.settings, project_id_val, owner_id_val, scan, before_commit=move_sources)
        except Exception:
            if dest is not None:
                shutil.rmtree(dest, ignore_errors=True)
            raise
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
    ctx.executor.submit(scan.id)
    detail = ScanDetail.model_validate(scan)
    return detail


@router.get("/{project_id}/fixed")
def fixed_findings(project_id: str, user: User = Depends(current_user), db: Session = Depends(get_session, scope="function")) -> list[dict]:
    """Findings that disappeared in a later scan, with time-to-fix."""
    p = project_access(project_id, user, db)
    rows = db.scalars(select(FindingState).where(FindingState.project_id == p.id, FindingState.status == "fixed")
                      .order_by(FindingState.fixed_at.desc()).limit(200))
    return [{"fingerprint": s.fingerprint, "rule_id": s.rule_id, "title": s.title, "file": s.file,
             "severity": s.severity, "first_seen_at": s.first_seen_at, "fixed_at": s.fixed_at} for s in rows]
