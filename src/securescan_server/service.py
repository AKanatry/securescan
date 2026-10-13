"""Scan ingestion and triage lifecycle."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from securescan.model import Confidence, Severity
from securescan_server import scoring
from securescan_server.db import utcnow
from securescan_server.models import FULL_SCAN_TYPES, FindingRecord, FindingState, Scan, TriageEvent

ACTIVE_STATUSES = ("open", "confirmed")
TRIAGE_STATUSES = ("open", "confirmed", "false_positive", "accepted_risk", "fixed")
SEVERITY_LABELS = {s.value: s.label for s in Severity}


def _norm_finding(f: dict[str, Any]) -> dict[str, Any]:
    f = dict(f)
    f["severity_value"] = int(Severity.parse(f["severity"]))
    f["confidence_value"] = int(Confidence.parse(f["confidence"]))
    return f


def ingest_result(db: Session, scan: Scan, payload: dict[str, Any]) -> None:
    """Persist engine output, carry over triage state and compute new/fixed deltas against the previous scan."""
    now = utcnow()
    project_id = scan.project_id

    prev_scan_id = db.scalar(
        select(Scan.id)
        .where(Scan.project_id == project_id, Scan.status == "completed", Scan.id != scan.id,
               Scan.source_type.in_(FULL_SCAN_TYPES))
        .order_by(Scan.created_at.desc()).limit(1)
    )
    prev_fps: set[str] = set()
    if prev_scan_id:
        prev_fps = set(db.scalars(select(FindingRecord.fingerprint).where(FindingRecord.scan_id == prev_scan_id)))

    states = {s.fingerprint: s for s in db.scalars(select(FindingState).where(FindingState.project_id == project_id))}

    records: list[FindingRecord] = []
    seen: set[str] = set()
    counts: dict[str, int] = defaultdict(int)
    weighted: dict[int, float] = defaultdict(float)
    new_count = 0
    for raw in payload.get("findings", []):
        f = _norm_finding(raw)
        fp = f["fingerprint"]
        state = states.get(fp)
        status = "open"
        if state is None:
            state = FindingState(project_id=project_id, fingerprint=fp, first_seen_at=now)
            states[fp] = state
            db.add(state)
        else:
            status = state.status
            if status == "fixed":  # regression: the same issue came back
                status = "open"
                state.fixed_at = None
        state.status = status
        state.last_seen_at = now
        state.rule_id, state.title = f["rule_id"], f["title"][:200]
        state.severity, state.file = f["severity_value"], f["location"]["file"][:1000]
        is_new = fp not in prev_fps
        seen.add(fp)
        prio, _ = scoring.priority(f)
        loc = f["location"]
        records.append(FindingRecord(
            scan_id=scan.id, project_id=project_id, fingerprint=fp, rule_id=f["rule_id"],
            rule_name=f["rule_name"], title=f["title"][:200], category=f["category"], cwe=f.get("cwe"),
            owasp=f.get("owasp", ""), severity=f["severity_value"], confidence=f["confidence_value"],
            priority=prio, message=f["message"], file=loc["file"][:1000], line=loc["line"], col=loc.get("col", 0),
            end_line=loc.get("end_line", 0), snippet=f.get("snippet", "")[:1000],
            remediation=f.get("remediation", ""), traces=f.get("traces", []), tags=f.get("tags", []),
            status=status, is_new=is_new,
        ))
        if is_new:
            new_count += 1
        counts[f["severity"]] += 1
        if status in ACTIVE_STATUSES:
            weighted[f["severity_value"]] += scoring.CONFIDENCE_FACTOR[f["confidence_value"]]
    db.add_all(records)

    # findings of the previous scan that vanished are "fixed" (only meaningful between full code-base scans)
    fixed = 0
    if scan.source_type in FULL_SCAN_TYPES:
        for fp in prev_fps - seen:
            st = states.get(fp)
            if st is not None and st.status in ACTIVE_STATUSES:
                st.status = "fixed"
                st.fixed_at = now
                fixed += 1
                db.add(TriageEvent(project_id=project_id, fingerprint=fp, user_id=None,
                                   from_status="open", to_status="fixed", note="no longer detected"))

    scan.counts = {s.label: counts.get(s.label, 0) for s in sorted(Severity, reverse=True)}
    scan.total_findings = len(records)
    scan.new_count = new_count if prev_scan_id else len(records)
    scan.fixed_count = fixed
    scan.suppressed = int(payload.get("suppressed", 0))
    scan.stats = payload.get("stats", {})
    scan.diagnostics = payload.get("diagnostics", [])[:200]
    scan.entry_points = payload.get("entry_points", [])[:2000]
    scan.risk_score = scoring.risk_score(weighted)


def set_triage(db: Session, project_id: str, fingerprint: str, status: str, note: str, user_id: str) -> FindingState:
    if status not in TRIAGE_STATUSES:
        raise ValueError(f"invalid status: {status}")
    state = db.get(FindingState, (project_id, fingerprint))
    if state is None:
        raise LookupError("unknown finding")
    old = state.status
    state.status = status
    state.note = note[:2000]
    state.updated_by_id = user_id
    state.updated_at = utcnow()
    if status == "fixed" and state.fixed_at is None:
        state.fixed_at = utcnow()
    if status != "fixed":
        state.fixed_at = None
    db.add(TriageEvent(project_id=project_id, fingerprint=fingerprint, user_id=user_id,
                       from_status=old, to_status=status, note=note[:2000]))
    db.execute(update(FindingRecord)
               .where(FindingRecord.project_id == project_id, FindingRecord.fingerprint == fingerprint)
               .values(status=status))
    return state
