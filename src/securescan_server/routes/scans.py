"""Scan detail, findings listing, source browsing and export."""

from __future__ import annotations

import csv
import io
import json
import posixpath
import shutil
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from securescan.model import ScanResult
from securescan.report.sarif import to_sarif
from securescan_server import scoring
from securescan_server.deps import AppContext, current_user, get_ctx, get_session, project_access
from securescan_server.models import FindingRecord, Project, Scan, User
from securescan_server.queries import (
    SEV_LABELS,
    active_counts,
    finding_data,
    record_to_finding,
    weighted_risk,
)
from securescan_server.schemas import FindingListItem, Page, ScanDetail
from securescan_server.service import incomplete_analysis

router = APIRouter(prefix="/api/scans", tags=["scans"])
MAX_FILE_BYTES = 1_000_000


def owned_scan(scan_id: str, user: User, db: Session, need: str = "viewer") -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(404, "scan not found")
    project_access(scan.project_id, user, db, need)  # 404 without access, 403 when the role is too low
    return scan


def scan_detail(db: Session, scan: Scan) -> ScanDetail:
    d = ScanDetail.model_validate(scan)
    d.active_counts = active_counts(db, [scan.id])[scan.id]
    d.grade = scoring.grade(weighted_risk(db, [scan.id])) if scan.status == "completed" else None
    globally_incomplete, incomplete_files = incomplete_analysis(scan.diagnostics, scan.stats)
    d.incomplete = scan.status == "completed" and (globally_incomplete or bool(incomplete_files))
    return d


@router.get("/{scan_id}", response_model=ScanDetail)
def get_scan(scan_id: str, user: User = Depends(current_user), db: Session = Depends(get_session, scope="function")) -> ScanDetail:
    return scan_detail(db, owned_scan(scan_id, user, db))


@router.post("/{scan_id}/cancel", status_code=202)
def cancel_scan(scan_id: str, user: User = Depends(current_user), ctx: AppContext = Depends(get_ctx),
                db: Session = Depends(get_session, scope="function")) -> dict:
    scan = owned_scan(scan_id, user, db, "developer")
    if scan.status not in {"queued", "running"}:
        raise HTTPException(409, f"scan is already {scan.status}")
    ctx.executor.cancel(scan.id)
    return {"status": "cancelling"}


@router.delete("/{scan_id}", status_code=204)
def delete_scan(scan_id: str, user: User = Depends(current_user), ctx: AppContext = Depends(get_ctx),
                db: Session = Depends(get_session, scope="function")) -> None:
    scan = owned_scan(scan_id, user, db, "maintainer")
    if scan.status in {"queued", "running"}:
        raise HTTPException(409, "cancel the scan before deleting it")
    db.delete(scan)
    db.flush()
    shutil.rmtree(ctx.settings.sources_dir / scan.id, ignore_errors=True)  # the DB row's id, not the URL value


SORTS: dict[str, tuple[Any, ...]] = {
    "priority": (FindingRecord.priority.desc(), FindingRecord.file, FindingRecord.line),
    "severity": (FindingRecord.severity.desc(), FindingRecord.priority.desc(), FindingRecord.file),
    "file": (FindingRecord.file, FindingRecord.line),
    "rule": (FindingRecord.rule_id, FindingRecord.file, FindingRecord.line),
}


@router.get("/{scan_id}/findings", response_model=Page[FindingListItem])
def list_findings(
    scan_id: str,
    severity: Annotated[list[str] | None, Query()] = None,
    status: Annotated[list[str] | None, Query()] = None,
    rule: Annotated[list[str] | None, Query()] = None,
    category: str | None = None,
    file: str | None = None,
    q: str | None = Query(default=None, max_length=200),
    new_only: bool = False,
    sort: str = "priority",
    limit: int = 50,
    offset: int = 0,
    user: User = Depends(current_user),
    db: Session = Depends(get_session, scope="function"),
) -> Page[FindingListItem]:
    owned_scan(scan_id, user, db)
    conds = [FindingRecord.scan_id == scan_id]
    if severity:
        by_label = {v: k for k, v in SEV_LABELS.items()}
        conds.append(FindingRecord.severity.in_([by_label[s] for s in severity if s in by_label]))
    if status:
        conds.append(FindingRecord.status.in_(status))
    else:
        conds.append(FindingRecord.status.in_(["open", "confirmed"]))
    if rule:
        conds.append(or_(FindingRecord.rule_id.in_(rule), FindingRecord.rule_name.in_(rule)))
    if category:
        conds.append(FindingRecord.category == category)
    if file:
        conds.append(FindingRecord.file == file)
    if new_only:
        conds.append(FindingRecord.is_new.is_(True))
    if q:
        like = f"%{q.replace('%', '').replace('_', '')}%"
        conds.append(or_(FindingRecord.file.ilike(like), FindingRecord.message.ilike(like),
                         FindingRecord.title.ilike(like), FindingRecord.snippet.ilike(like)))
    limit = max(1, min(limit, 200))
    total = db.scalar(select(func.count()).select_from(FindingRecord).where(*conds)) or 0
    rows = db.scalars(select(FindingRecord).where(*conds).order_by(*SORTS.get(sort, SORTS["priority"]))
                      .limit(limit).offset(max(offset, 0)))
    items = [FindingListItem.model_validate(finding_data(r)) for r in rows]
    return Page(items=items, total=total, limit=limit, offset=offset)


@router.get("/{scan_id}/surface")
def attack_surface(scan_id: str, user: User = Depends(current_user), db: Session = Depends(get_session, scope="function")) -> list[dict]:
    """HTTP entry points of the scanned project with the active findings reachable from each."""
    scan = owned_scan(scan_id, user, db)
    recs = {r.fingerprint: r for r in db.scalars(select(FindingRecord).where(
        FindingRecord.scan_id == scan_id, FindingRecord.status.in_(["open", "confirmed"])))}
    out = []
    for e in scan.entry_points or []:
        items = [recs[fp] for fp in e.get("findings", []) if fp in recs]
        counts = {s: 0 for s in SEV_LABELS.values()}
        for r in items:
            counts[SEV_LABELS[r.severity]] += 1
        entry = {k: v for k, v in e.items() if k != "findings"}
        entry["counts"] = counts
        entry["findings"] = [{"id": r.id, "title": r.title, "severity": SEV_LABELS[r.severity], "line": r.line,
                              "file": r.file} for r in sorted(items, key=lambda x: -x.severity)]
        entry["severity"] = max((SEV_LABELS[r.severity] for r in items),
                                key=lambda lab: list(SEV_LABELS.values()).index(lab), default=None)
        out.append(entry)
    return out


@router.get("/{scan_id}/files")
def list_files(scan_id: str, user: User = Depends(current_user), db: Session = Depends(get_session, scope="function")) -> list[dict]:
    """Files with at least one active finding, plus finding counts per file (drives the file tree)."""
    owned_scan(scan_id, user, db)
    rows = db.execute(
        select(FindingRecord.file, func.count(), func.max(FindingRecord.severity))
        .where(FindingRecord.scan_id == scan_id, FindingRecord.status.in_(["open", "confirmed"]))
        .group_by(FindingRecord.file).order_by(func.max(FindingRecord.severity).desc(), FindingRecord.file))
    return [{"file": f, "count": n, "max_severity": SEV_LABELS[s]} for f, n, s in rows]


def safe_source_path(base: Path, rel: str) -> Path:
    rel = rel.replace("\\", "/")
    if "\x00" in rel or rel.startswith("/") or ".." in posixpath.normpath(rel).split("/"):
        raise HTTPException(400, "invalid path")
    target = (base / rel).resolve()
    try:
        target.relative_to(base.resolve())
    except ValueError:
        raise HTTPException(400, "invalid path") from None
    return target


@router.get("/{scan_id}/source")
def get_source(scan_id: str, path: str = Query(max_length=1000), user: User = Depends(current_user),
               ctx: AppContext = Depends(get_ctx), db: Session = Depends(get_session, scope="function")) -> dict:
    owned_scan(scan_id, user, db)
    base = ctx.settings.sources_dir / scan_id
    target = safe_source_path(base, path)
    if not target.is_file() or target.is_symlink():
        raise HTTPException(404, "source file not available (it may have been purged)")
    if target.stat().st_size > MAX_FILE_BYTES:
        raise HTTPException(413, "file too large to display")
    from securescan.engine import decode_source

    content = decode_source(target.read_bytes())
    lines = db.execute(
        select(FindingRecord.line, FindingRecord.end_line, FindingRecord.severity, FindingRecord.id, FindingRecord.title)
        .where(FindingRecord.scan_id == scan_id, FindingRecord.file == path.replace("\\", "/"),
               FindingRecord.status.in_(["open", "confirmed"])))
    return {"path": path, "content": content,
            "annotations": [{"line": ln, "end_line": el or ln, "severity": SEV_LABELS[sev], "finding_id": fid,
                             "title": title} for ln, el, sev, fid, title in lines]}


@router.get("/{scan_id}/export")
def export_scan(scan_id: str, format: str = Query(default="sarif", pattern="^(sarif|json|csv)$"),
                user: User = Depends(current_user), db: Session = Depends(get_session, scope="function")) -> Response:
    scan = owned_scan(scan_id, user, db)
    recs = list(db.scalars(select(FindingRecord).where(FindingRecord.scan_id == scan_id,
                                                       FindingRecord.status.in_(["open", "confirmed"]))
                           .order_by(FindingRecord.severity.desc(), FindingRecord.file, FindingRecord.line)))
    findings = [record_to_finding(r) for r in recs]
    name = f"securescan-{scan_id[:8]}"
    if format == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["rule_id", "title", "severity", "confidence", "cwe", "file", "line", "status", "message"])
        for r in recs:
            w.writerow([r.rule_id, _csv_safe(r.title), SEV_LABELS[r.severity], r.confidence, r.cwe,
                        _csv_safe(r.file), r.line, r.status, _csv_safe(r.message)])
        return Response(buf.getvalue(), media_type="text/csv",
                        headers={"Content-Disposition": f'attachment; filename="{name}.csv"'})
    result = ScanResult(findings=findings)
    payload = to_sarif(result) if format == "sarif" else {
        "scan": {"id": scan.id, "status": scan.status, "created_at": scan.created_at.isoformat()},
        "findings": [f.to_dict() for f in findings]}
    return Response(json.dumps(payload, indent=2), media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="{name}.{format}.json"'})


def _csv_safe(value: str) -> str:
    """Neutralise spreadsheet formula injection in exported cells."""
    return "'" + value if value[:1] in {"=", "+", "-", "@", "\t", "\r"} else value


def project_of(scan: Scan, db: Session) -> Project:
    p = db.get(Project, scan.project_id)
    assert p is not None
    return p
