"""Shared read queries and converters."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from securescan.model import Confidence, Finding, Location, Severity, Trace, TraceStep
from securescan_server import scoring
from securescan_server.models import FULL_SCAN_TYPES, FindingRecord, Scan
from securescan_server.service import ACTIVE_STATUSES

SEV_LABELS = {s.value: s.label for s in Severity}


def latest_scans(db: Session, project_ids: list[str]) -> dict[str, Scan]:
    """Most recent completed full-code-base scan (upload or Git) for each project (one query, however many projects)."""
    return {pid: scans[0] for pid, scans in recent_scans(db, project_ids, 1).items()}


def recent_scans(db: Session, project_ids: list[str], per_project: int) -> dict[str, list[Scan]]:
    """Up to ``per_project`` most recent completed full-code-base scans of each project, newest first."""
    if not project_ids:
        return {}
    rank = func.row_number().over(partition_by=Scan.project_id, order_by=Scan.created_at.desc()).label("rank")
    ranked = (select(Scan.id.label("id"), rank)
              .where(Scan.project_id.in_(project_ids), Scan.status == "completed", Scan.source_type.in_(FULL_SCAN_TYPES))
              .subquery())
    rows = db.scalars(select(Scan).join(ranked, Scan.id == ranked.c.id).where(ranked.c.rank <= per_project)
                      .order_by(Scan.project_id, Scan.created_at.desc()))
    out: dict[str, list[Scan]] = {}
    for scan in rows:
        out.setdefault(scan.project_id, []).append(scan)
    return out


def active_counts(db: Session, scan_ids: list[str]) -> dict[str, dict[str, int]]:
    """Per-scan counts of findings that still need attention (open/confirmed), keyed by severity label."""
    result: dict[str, dict[str, int]] = {sid: {s.label: 0 for s in Severity} for sid in scan_ids}
    if not scan_ids:
        return result
    rows = db.execute(
        select(FindingRecord.scan_id, FindingRecord.severity, func.count())
        .where(FindingRecord.scan_id.in_(scan_ids), FindingRecord.status.in_(ACTIVE_STATUSES))
        .group_by(FindingRecord.scan_id, FindingRecord.severity))
    for sid, sev, n in rows:
        result[sid][SEV_LABELS[sev]] = n
    return result


def weighted_risks(db: Session, scan_ids: list[str]) -> dict[str, float]:
    """Risk score of each scan (confidence-weighted active findings), in one query."""
    weighted: dict[str, dict[int, float]] = {sid: defaultdict(float) for sid in scan_ids}
    if scan_ids:
        rows = db.execute(
            select(FindingRecord.scan_id, FindingRecord.severity, FindingRecord.confidence, func.count())
            .where(FindingRecord.scan_id.in_(scan_ids), FindingRecord.status.in_(ACTIVE_STATUSES))
            .group_by(FindingRecord.scan_id, FindingRecord.severity, FindingRecord.confidence))
        for sid, sev, conf, n in rows:
            weighted[sid][sev] += n * scoring.CONFIDENCE_FACTOR[conf]
    return {sid: scoring.risk_score(w) for sid, w in weighted.items()}


def weighted_risk(db: Session, scan_ids: list[str]) -> float:
    """Combined risk score of several scans."""
    if not scan_ids:
        return 0.0
    rows = db.execute(
        select(FindingRecord.severity, FindingRecord.confidence, func.count())
        .where(FindingRecord.scan_id.in_(scan_ids), FindingRecord.status.in_(ACTIVE_STATUSES))
        .group_by(FindingRecord.severity, FindingRecord.confidence))
    weighted: dict[int, float] = defaultdict(float)
    for sev, conf, n in rows:
        weighted[sev] += n * scoring.CONFIDENCE_FACTOR[conf]
    return scoring.risk_score(weighted)


def record_to_finding(r: FindingRecord) -> Finding:
    """Rebuild an engine ``Finding`` from a stored row (used for SARIF/JSON export)."""

    def loc(d: dict[str, Any]) -> Location:
        return Location(d["file"], d["line"], d.get("col", 0), d.get("end_line", 0), d.get("end_col", 0))

    traces = [Trace(t.get("source_kind", ""), [
        TraceStep(s["kind"], loc(s["location"]), s["message"], s.get("code", "")) for s in t.get("steps", [])
    ]) for t in r.traces or []]
    f = Finding(
        rule_id=r.rule_id, rule_name=r.rule_name, title=r.title, category=r.category, cwe=r.cwe, owasp=r.owasp,
        severity=Severity(r.severity), confidence=Confidence(r.confidence), message=r.message,
        location=Location(r.file, r.line, r.col, r.end_line), snippet=r.snippet, remediation=r.remediation,
        traces=traces, tags=list(r.tags or []), fingerprint=r.fingerprint,
    )
    return f


CONF_LABELS = {1: "low", 2: "medium", 3: "high"}


def finding_data(r: FindingRecord) -> dict[str, Any]:
    """Column values of a finding row with enums translated to API labels."""
    return {
        "id": r.id, "scan_id": r.scan_id, "fingerprint": r.fingerprint, "rule_id": r.rule_id,
        "rule_name": r.rule_name, "title": r.title, "category": r.category, "cwe": r.cwe, "owasp": r.owasp,
        "severity": SEV_LABELS[r.severity], "confidence": CONF_LABELS[r.confidence], "priority": r.priority,
        "message": r.message, "file": r.file, "line": r.line, "col": r.col, "end_line": r.end_line,
        "snippet": r.snippet, "remediation": r.remediation, "status": r.status, "is_new": r.is_new,
        "tags": list(r.tags or []), "has_ai": r.ai is not None, "traces": list(r.traces or []),
        "ai": r.ai,
    }
