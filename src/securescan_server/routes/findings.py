"""Finding detail, triage and AI assistance."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from securescan.engine import decode_source
from securescan_server import metrics, scoring
from securescan_server.ai.base import AIUnavailable, FindingContext
from securescan_server.ai.offline import mechanical_fix
from securescan_server.ai.redact import redact
from securescan_server.ai.verify import verify_fix
from securescan_server.db import utcnow
from securescan_server.deps import AppContext, current_user, get_ctx, get_session, project_access
from securescan_server.models import FindingRecord, FindingState, Project, TriageEvent, User
from securescan_server.queries import SEV_LABELS, finding_data
from securescan_server.schemas import ExplainRequest, FindingDetail, TriageEventOut, TriageIn
from securescan_server.service import set_triage

router = APIRouter(prefix="/api/findings", tags=["findings"])
CONF = {1: "low", 2: "medium", 3: "high"}
WINDOW_BEFORE, WINDOW_AFTER = 10, 14


def owned_finding(finding_id: str, user: User, db: Session, need: str = "viewer") -> tuple[FindingRecord, Project]:
    rec = db.get(FindingRecord, finding_id)
    if rec is None:
        raise HTTPException(404, "finding not found")
    return rec, project_access(rec.project_id, user, db, need)


def to_detail(db: Session, rec: FindingRecord) -> FindingDetail:
    data = finding_data(rec)
    data["priority_factors"] = []
    d = FindingDetail.model_validate(data)
    _, factors = scoring.priority({
        "severity_value": rec.severity, "confidence_value": rec.confidence, "severity": d.severity,
        "confidence": d.confidence, "category": rec.category, "tags": rec.tags})
    d.priority_factors = factors
    state = db.get(FindingState, (rec.project_id, rec.fingerprint))
    if state is not None:
        d.note, d.first_seen_at = state.note, state.first_seen_at
    events = db.scalars(select(TriageEvent).where(TriageEvent.project_id == rec.project_id,
                                                  TriageEvent.fingerprint == rec.fingerprint)
                        .order_by(TriageEvent.created_at.desc()).limit(20))
    d.history = [TriageEventOut.model_validate(e) for e in events]
    return d


@router.get("/{finding_id}", response_model=FindingDetail)
def get_finding(finding_id: str, user: User = Depends(current_user), db: Session = Depends(get_session, scope="function")) -> FindingDetail:
    rec, _ = owned_finding(finding_id, user, db)
    return to_detail(db, rec)


@router.post("/{finding_id}/triage", response_model=FindingDetail)
def triage(finding_id: str, body: TriageIn, user: User = Depends(current_user),
           db: Session = Depends(get_session, scope="function")) -> FindingDetail:
    rec, project = owned_finding(finding_id, user, db, "developer")
    try:
        set_triage(db, project.id, rec.fingerprint, body.status, body.note, user.id)
    except LookupError:
        raise HTTPException(404, "finding state not found") from None
    db.flush()
    db.refresh(rec)
    return to_detail(db, rec)


# --------------------------------------------------------------------------------------- AI
def _source_lines(ctx: AppContext, scan_id: str, rel: str) -> list[str] | None:
    path = ctx.settings.sources_dir / scan_id / rel
    try:
        path.resolve().relative_to((ctx.settings.sources_dir / scan_id).resolve())
        return decode_source(path.read_bytes()).splitlines()
    except (OSError, ValueError):
        return None


def build_context(ctx: AppContext, rec: FindingRecord) -> tuple[FindingContext, list[str] | None]:
    lines = _source_lines(ctx, rec.scan_id, rec.file)
    start = end = rec.line
    window = redact(rec.snippet)
    if lines:
        start = max(1, rec.line - WINDOW_BEFORE)
        end = min(len(lines), max(rec.end_line, rec.line) + WINDOW_AFTER)
        window = "\n".join(f"{i:>5} | {redact(lines[i - 1])}" for i in range(start, end + 1))
    steps = []
    for t in (rec.traces or [])[:1]:
        for s in t.get("steps", []):
            steps.append({"kind": s["kind"], "file": s["location"]["file"], "line": s["location"]["line"],
                          "message": s["message"]})
    fc = FindingContext(
        rule_id=rec.rule_id, rule_name=rec.rule_name, title=rec.title, cwe=rec.cwe, owasp=rec.owasp,
        severity=SEV_LABELS[rec.severity], confidence=CONF[rec.confidence], category=rec.category,
        message=rec.message, remediation=rec.remediation, file=rec.file, line=rec.line, snippet=redact(rec.snippet),
        trace=steps, code_window=window, window_start=start, window_end=end)
    return fc, lines


@router.post("/{finding_id}/explain", response_model=FindingDetail)
def explain(finding_id: str, body: ExplainRequest | None = None, user: User = Depends(current_user),
            ctx: AppContext = Depends(get_ctx), db: Session = Depends(get_session, scope="function")) -> FindingDetail:
    rec, project = owned_finding(finding_id, user, db, "developer")
    body = body or ExplainRequest()
    if rec.ai is not None and not body.regenerate:
        return to_detail(db, rec)
    explainer = ctx.explainer
    if explainer.name != "offline" and not project.ai_enabled:
        raise HTTPException(status.HTTP_403_FORBIDDEN,
                            "enable AI assistance for this project first (code excerpts are sent to the AI provider)")
    ok, retry = ctx.limiter.check(f"ai:{user.id}", 20, 60)
    if not ok:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "AI request rate exceeded",
                            headers={"Retry-After": str(retry)})
    fctx, lines = build_context(ctx, rec)
    try:
        result = explainer.explain(fctx)
    except AIUnavailable as exc:
        metrics.AI_REQUESTS.labels(provider=explainer.name, outcome="unavailable").inc()
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
    metrics.AI_REQUESTS.labels(provider=explainer.name, outcome="ok").inc()
    if not result.get("fixed_code") and lines:
        result["fixed_code"] = mechanical_fix(fctx, lines)
        if result["fixed_code"]:
            result["fixed_code"]["origin"] = "mechanical"
    elif result.get("fixed_code"):
        result["fixed_code"]["origin"] = "model"
    result["provider"] = explainer.name
    result["model"] = getattr(explainer, "model", None)
    result["generated_at"] = utcnow().isoformat()
    rec.ai, rec.ai_at = result, utcnow()
    db.flush()
    return to_detail(db, rec)


@router.post("/{finding_id}/verify-fix", response_model=FindingDetail)
def verify(finding_id: str, user: User = Depends(current_user), ctx: AppContext = Depends(get_ctx),
           db: Session = Depends(get_session, scope="function")) -> FindingDetail:
    rec, project = owned_finding(finding_id, user, db, "developer")
    fix = (rec.ai or {}).get("fixed_code")
    if not fix:
        raise HTTPException(409, "there is no suggested fix to verify; request an explanation first")
    root: Path = ctx.settings.sources_dir / rec.scan_id
    if not root.is_dir():
        raise HTTPException(409, "the scanned sources are no longer available")
    ok, retry = ctx.limiter.check(f"verify:{user.id}", 10, 60)
    if not ok:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "too many verifications", headers={"Retry-After": str(retry)})
    result: dict[str, Any] = verify_fix(root, rec.file, rec.rule_id, rec.line, fix, project.settings)
    rec.ai = {**(rec.ai or {}), "verification": result}
    db.flush()
    return to_detail(db, rec)
