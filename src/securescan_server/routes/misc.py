"""Rules catalogue, dashboard, playground and health endpoints."""

from __future__ import annotations

import hmac
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from securescan import Config, Scanner
from securescan.rules.catalog import RULES_BY_NAME, all_rules, get_rule
from securescan_server import metrics, scoring
from securescan_server.db import utcnow
from securescan_server.deps import (
    AppContext,
    accessible_projects,
    client_key,
    current_user,
    get_ctx,
    get_session,
)
from securescan_server.models import FULL_SCAN_TYPES, FindingRecord, FindingState, Scan, User
from securescan_server.queries import SEV_LABELS, active_counts, recent_scans, weighted_risk, weighted_risks
from securescan_server.schemas import DashboardOut, ProjectHealth, QueueItem, RuleOut, SnippetIn
from securescan_server.service import ACTIVE_STATUSES

router = APIRouter(tags=["misc"])


def _rule_out(r) -> RuleOut:
    return RuleOut(id=r.id, name=r.name, title=r.title, category=r.category, cwe=r.cwe, owasp=r.owasp,
                   severity=r.severity, description=r.description, remediation=r.remediation)


@router.get("/api/rules", response_model=list[RuleOut])
def list_rules(_: User = Depends(current_user)) -> list[RuleOut]:
    return [_rule_out(r) for r in all_rules()]


@router.get("/api/rules/{key}", response_model=RuleOut)
def rule_detail(key: str, _: User = Depends(current_user)) -> RuleOut:
    try:
        return _rule_out(get_rule(key))
    except KeyError:
        raise HTTPException(404, "unknown rule") from None


@router.post("/api/playground/scan")
def playground(body: SnippetIn, user: User = Depends(current_user), ctx: AppContext = Depends(get_ctx)) -> dict:
    """Scan a pasted snippet without persisting anything."""
    ok, retry = ctx.limiter.check(f"playground:{user.id}", 30, 60)
    if not ok:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "slow down", headers={"Retry-After": str(retry)})
    result = Scanner(Config(audit=body.audit)).scan_source(body.source, body.filename)
    payload = result.to_dict()
    payload["counts"] = result.counts_by_severity()
    return payload


@router.get("/api/dashboard", response_model=DashboardOut)
def dashboard(user: User = Depends(current_user), db: Session = Depends(get_session, scope="function")) -> DashboardOut:
    projects = list(db.scalars(accessible_projects(user)))
    pids = [p.id for p in projects]
    names = {p.id: p.name for p in projects}
    history = recent_scans(db, pids, 8)
    latest = {pid: scans[0] for pid, scans in history.items()}
    latest_ids = [s.id for s in latest.values()]
    counts_per_scan = active_counts(db, latest_ids)
    totals = {label: 0 for label in SEV_LABELS.values()}
    for c in counts_per_scan.values():
        for k, v in c.items():
            totals[k] += v

    top_rules: list[dict] = []
    top_files: list[dict] = []
    if latest_ids:
        for rid, title, n in db.execute(
                select(FindingRecord.rule_id, func.max(FindingRecord.title), func.count())
                .where(FindingRecord.scan_id.in_(latest_ids), FindingRecord.status.in_(ACTIVE_STATUSES))
                .group_by(FindingRecord.rule_id).order_by(func.count().desc()).limit(8)):
            top_rules.append({"rule_id": rid, "title": title, "count": n})
        for scan_id, file, n, sev in db.execute(
                select(FindingRecord.scan_id, FindingRecord.file, func.count(), func.max(FindingRecord.severity))
                .where(FindingRecord.scan_id.in_(latest_ids), FindingRecord.status.in_(ACTIVE_STATUSES))
                .group_by(FindingRecord.scan_id, FindingRecord.file)
                .order_by(func.max(FindingRecord.severity).desc(), func.count().desc()).limit(8)):
            pid = next((p for p, s in latest.items() if s.id == scan_id), None)
            top_files.append({"file": file, "count": n, "max_severity": SEV_LABELS[sev], "scan_id": scan_id,
                              "project": names.get(pid, "")})

    scans_stmt = (select(Scan).where(Scan.project_id.in_(pids), Scan.status == "completed",
                                     Scan.source_type.in_(FULL_SCAN_TYPES)).order_by(Scan.created_at.desc()).limit(40)
                  if pids else None)
    recent = list(db.scalars(scans_stmt)) if scans_stmt is not None else []
    trend = [{"scan_id": s.id, "project_id": s.project_id, "project": names.get(s.project_id, ""),
              "created_at": s.created_at.isoformat(), "counts": s.counts, "total": s.total_findings,
              "risk_score": s.risk_score} for s in reversed(recent)]
    recent_out = [{"id": s.id, "project_id": s.project_id, "project": names.get(s.project_id, ""), "label": s.label,
                   "status": s.status, "created_at": s.created_at.isoformat(), "total": s.total_findings,
                   "new": s.new_count, "fixed": s.fixed_count} for s in recent[:8]]

    scan_count = db.scalar(select(func.count()).select_from(Scan).where(Scan.project_id.in_(pids))) if pids else 0
    mttf = None
    if pids:
        pairs = db.execute(select(FindingState.first_seen_at, FindingState.fixed_at)
                           .where(FindingState.project_id.in_(pids), FindingState.status == "fixed",
                                  FindingState.fixed_at.is_not(None))).all()
        if pairs:
            days = [max((b - a) / timedelta(days=1), 0.0) for a, b in pairs if a is not None and b is not None]
            if days:
                mttf = round(sum(days) / len(days), 2)
    queue: list[QueueItem] = []
    owasp: list[dict] = []
    if latest_ids:
        scan_project = {s.id: pid for pid, s in latest.items()}
        for r in db.scalars(select(FindingRecord)
                            .where(FindingRecord.scan_id.in_(latest_ids), FindingRecord.status.in_(ACTIVE_STATUSES))
                            .order_by(FindingRecord.priority.desc(), FindingRecord.severity.desc()).limit(8)):
            pid = scan_project.get(r.scan_id, "")
            queue.append(QueueItem(id=r.id, scan_id=r.scan_id, project_id=pid, project=names.get(pid, ""),
                                   rule_id=r.rule_id, title=r.title, severity=SEV_LABELS[r.severity], file=r.file,
                                   line=r.line, priority=r.priority, is_new=r.is_new))
        for cat, n, sev in db.execute(
                select(FindingRecord.owasp, func.count(), func.max(FindingRecord.severity))
                .where(FindingRecord.scan_id.in_(latest_ids), FindingRecord.status.in_(ACTIVE_STATUSES))
                .group_by(FindingRecord.owasp).order_by(func.count().desc())):
            owasp.append({"category": cat or "Uncategorised", "count": n, "max_severity": SEV_LABELS[sev]})

    # one query each for the in-flight scan counts and the per-scan risk, however many projects
    in_flight = dict(db.execute(select(Scan.project_id, func.count()).where(
        Scan.project_id.in_(pids), Scan.status.in_(["queued", "running"])).group_by(Scan.project_id)).all()) if pids else {}
    risks = weighted_risks(db, latest_ids)
    health: list[ProjectHealth] = []
    for p in projects:
        done = history.get(p.id, [])
        running = in_flight.get(p.id, 0)
        cur = done[0] if done else None
        health.append(ProjectHealth(
            id=p.id, name=p.name, grade=scoring.grade(risks[cur.id]) if cur else None,
            risk_score=cur.risk_score if cur else 0.0, counts=counts_per_scan.get(cur.id, {}) if cur else {},
            total=sum(counts_per_scan.get(cur.id, {}).values()) if cur else 0, last_scan_id=cur.id if cur else None,
            last_scan_at=cur.created_at if cur else None, scanning=bool(running),
            trend=[s.total_findings for s in reversed(done)],
            delta=(done[0].total_findings - done[1].total_findings) if len(done) > 1 else None,
            new=cur.new_count if cur else 0, fixed=cur.fixed_count if cur else 0))
    health.sort(key=lambda h: (-h.risk_score, h.name))

    risk = weighted_risk(db, latest_ids)
    return DashboardOut(
        projects=len(projects), scans=scan_count or 0, active_counts=totals, total_active=sum(totals.values()),
        risk_score=risk, grade=scoring.grade(risk) if latest_ids else "-", trend=trend, top_rules=top_rules,
        top_files=top_files, recent_scans=recent_out, mean_days_to_fix=mttf, priority_queue=queue, owasp=owasp,
        projects_health=health, new_since_last=sum(s.new_count for s in latest.values()),
        fixed_since_last=sum(s.fixed_count for s in latest.values()))


# ---------------------------------------------------------------------------------- health
@router.get("/healthz", include_in_schema=False)
def healthz() -> dict:
    return {"status": "ok"}


@router.get("/readyz", include_in_schema=False)
def readyz(db: Session = Depends(get_session, scope="function")) -> dict:
    db.execute(text("SELECT 1"))
    return {"status": "ready"}


def _queue_gauges(ctx: AppContext) -> None:
    """The work queue lives in the database, so any replica can report it (alert on a growing queue or a stale oldest scan)."""
    try:
        with ctx.db.session() as s:
            queued, oldest = s.execute(select(func.count(), func.min(Scan.created_at)).where(Scan.status == "queued")).one()
            running = s.scalar(select(func.count()).select_from(Scan).where(Scan.status == "running")) or 0
    except Exception:
        return  # metrics must never take the endpoint down
    metrics.QUEUE_DEPTH.set(queued or 0)
    metrics.ACTIVE_SCANS.set(running)
    metrics.QUEUE_OLDEST.set(max(0.0, (utcnow() - oldest).total_seconds()) if oldest else 0)


@router.get("/metrics", include_in_schema=False)
def metrics_endpoint(request: Request, ctx: AppContext = Depends(get_ctx)) -> Response:
    if not ctx.settings.metrics_enabled:
        raise HTTPException(404)
    token = ctx.settings.metrics_token
    if token and not hmac.compare_digest(request.headers.get("authorization", ""), f"Bearer {token}"):
        raise HTTPException(401, "metrics require a bearer token")
    _queue_gauges(ctx)
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


__all__ = ["RULES_BY_NAME", "client_key", "router"]
