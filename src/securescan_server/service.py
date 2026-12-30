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


def _norm_path(path: str) -> str:
    return path.replace("\\", "/").lstrip("./")


def incomplete_analysis(
    diagnostics: list[dict[str, Any]] | None, stats: dict[str, Any] | None = None
) -> tuple[bool, set[str]]:
    """Return ``(globally_incomplete, incomplete_files)`` from engine diagnostics and scan stats.

    Post-scan diagnostics such as commit-status reporting notes are ignored so they do not mask real fixes.
    """
    globally_incomplete = False
    files: set[str] = set()
    for diag in diagnostics or []:
        if not isinstance(diag, dict):
            continue
        msg = str(diag.get("message", ""))
        if msg.startswith("commit status not reported:"):
            continue
        raw_file = str(diag.get("file", "")).strip()
        if not raw_file or "file limit (" in msg or "path does not exist" in msg:
            globally_incomplete = True
        else:
            files.add(_norm_path(raw_file))
    if int((stats or {}).get("files_skipped", 0) or 0) > 0 and not files:
        globally_incomplete = True
    return globally_incomplete, files


def _finding_files(file_path: str, traces: list[Any] | None) -> set[str]:
    files: set[str] = set()
    if file_path:
        files.add(_norm_path(file_path))
    for trace in traces or []:
        if not isinstance(trace, dict):
            continue
        for step in trace.get("steps", []) or []:
            if not isinstance(step, dict):
                continue
            loc = step.get("location")
            if isinstance(loc, dict) and loc.get("file"):
                files.add(_norm_path(str(loc["file"])))
    return files


def ingest_result(db: Session, scan: Scan, payload: dict[str, Any]) -> None:
    """Persist engine output, carry over triage state and compute new/fixed deltas against the previous scan."""
    now = utcnow()
    project_id = scan.project_id
    raw_diagnostics = payload.get("diagnostics", [])
    stats = payload.get("stats", {})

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
        prev_status = state.status if state is not None else None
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
        # A finding that remained open across a prior incomplete scan is not "new" when its file parses again.
        is_new = fp not in prev_fps and (prev_status is None or prev_status == "fixed")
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

    # Active findings missing from a later full scan are "fixed" only if this scan could actually analyze their files.
    fixed = 0
    globally_incomplete, incomplete_files = incomplete_analysis(raw_diagnostics, stats)
    if scan.source_type in FULL_SCAN_TYPES and prev_scan_id is not None and not globally_incomplete:
        missing_active = [fp for fp, st in states.items() if fp not in seen and st.status in ACTIVE_STATUSES]
        dep_files: dict[str, set[str]] = {}
        if missing_active and incomplete_files:
            rows = db.execute(
                select(FindingRecord.fingerprint, FindingRecord.file, FindingRecord.traces)
                .join(Scan, Scan.id == FindingRecord.scan_id)
                .where(FindingRecord.project_id == project_id, FindingRecord.fingerprint.in_(missing_active))
                .order_by(Scan.created_at.desc())
            )
            for fp, rfile, rtraces in rows:
                if fp not in dep_files:
                    dep_files[fp] = _finding_files(rfile, rtraces)
        for fp in missing_active:
            st = states[fp]
            affected = dep_files.get(fp) or ({_norm_path(st.file)} if st.file else set())
            if incomplete_files and affected & incomplete_files:
                continue
            old_status = st.status
            st.status = "fixed"
            st.fixed_at = now
            fixed += 1
            db.add(TriageEvent(project_id=project_id, fingerprint=fp, user_id=None,
                               from_status=old_status, to_status="fixed", note="no longer detected"))

    scan.counts = {s.label: counts.get(s.label, 0) for s in sorted(Severity, reverse=True)}
    scan.total_findings = len(records)
    scan.new_count = new_count if prev_scan_id else len(records)
    scan.fixed_count = fixed
    scan.suppressed = int(payload.get("suppressed", 0))
    scan.stats = stats
    scan.diagnostics = raw_diagnostics[:200]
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
