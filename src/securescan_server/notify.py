"""Alerts: decide when a finished scan deserves a message, render it for each channel, deliver it safely.

Triggers (per channel):

* ``new_findings`` - the scan found issues that the previous full scan did not have, at or above the channel's minimum
  severity, and nobody has triaged them away (false positive / accepted risk);
* ``grade_drop`` - the project's grade got worse compared with the previous full scan;
* ``scan_failed`` - the scan could not be completed.

The first full scan of a project is a baseline and raises nothing: every finding would be "new".

Delivery is defensive because the target is user-supplied: public addresses only and a connection pinned to the validated
address (see ``netguard``), no redirects, a timeout, one retry for transient errors, an hourly cap per channel, no response
bodies stored, and Slack text is escaped so a finding title cannot ping a channel. E-mail goes only to the project owner's
own address, never to arbitrary recipients.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import smtplib
import ssl
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from datetime import timedelta
from email.message import EmailMessage

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from securescan.model import Severity
from securescan_server import netguard, scoring
from securescan_server.config import Settings
from securescan_server.db import Database, utcnow
from securescan_server.models import (
    FULL_SCAN_TYPES,
    FindingRecord,
    NotificationChannel,
    NotificationDelivery,
    Project,
    Scan,
    User,
)
from securescan_server.queries import weighted_risk
from securescan_server.service import ACTIVE_STATUSES

log = logging.getLogger("securescan.notify")

TRIGGERS = ("new_findings", "grade_drop", "scan_failed")
KINDS = ("slack", "webhook", "email")
GRADES = "ABCDF"
KEEP_DELIVERIES = 50
MAX_LISTED = 8  # findings named in a message
SEVERITY_LABEL = {s.value: s.label for s in Severity}


@dataclass(slots=True)
class Alert:
    """Everything a message needs, gathered once per scan."""

    project_id: str
    project_name: str
    scan_id: str
    label: str
    status: str
    branch: str | None
    commit_sha: str | None
    url: str | None
    grade: str | None
    previous_grade: str | None
    counts: dict[str, int]
    total: int
    new_count: int
    fixed_count: int
    owner_email: str
    baseline: bool  # the first full scan of the project
    error: str | None = None
    new_findings: list[dict] = field(default_factory=list)  # active new findings, most severe first


@dataclass(slots=True)
class Outcome:
    status: str  # ok | failed | skipped
    http_status: int | None = None
    error: str = ""


# ------------------------------------------------------------------------------------------------ building
def build_alert(db: Session, scan: Scan, settings: Settings) -> Alert:
    project = db.get(Project, scan.project_id)
    assert project is not None
    owner = db.get(User, project.owner_id)
    previous = db.scalar(select(Scan).where(
        Scan.project_id == scan.project_id, Scan.status == "completed", Scan.id != scan.id,
        Scan.source_type.in_(FULL_SCAN_TYPES), Scan.created_at < scan.created_at,
    ).order_by(Scan.created_at.desc()).limit(1))
    grade = previous_grade = None
    new_findings: list[dict] = []
    if scan.status == "completed":
        grade = scoring.grade(weighted_risk(db, [scan.id]))
        if previous is not None:
            previous_grade = scoring.grade(weighted_risk(db, [previous.id]))
            rows = db.scalars(select(FindingRecord).where(
                FindingRecord.scan_id == scan.id, FindingRecord.is_new.is_(True),
                FindingRecord.status.in_(ACTIVE_STATUSES),
            ).order_by(FindingRecord.severity.desc(), FindingRecord.priority.desc()))
            new_findings = [{"rule_id": r.rule_id, "title": r.title, "severity": r.severity,
                             "severity_label": SEVERITY_LABEL[r.severity], "file": r.file, "line": r.line}
                            for r in rows]
    base = settings.public_base_url.rstrip("/")
    return Alert(
        project_id=project.id, project_name=project.name, scan_id=scan.id, label=scan.label, status=scan.status,
        branch=scan.branch, commit_sha=scan.commit_sha, url=f"{base}/scans/{scan.id}" if base else None,
        grade=grade, previous_grade=previous_grade, counts=dict(scan.counts or {}), total=scan.total_findings,
        new_count=scan.new_count, fixed_count=scan.fixed_count, owner_email=owner.email if owner else "",
        baseline=previous is None, error=(scan.error or None) if scan.status == "failed" else None,
        new_findings=new_findings,
    )


def reasons_for(channel: NotificationChannel, alert: Alert) -> list[str]:
    """Why this channel should hear about the scan (empty: stay quiet)."""
    triggers = set(channel.triggers or [])
    if alert.status == "failed":
        return ["the scan failed"] if "scan_failed" in triggers else []
    if alert.status != "completed" or alert.baseline:
        return []
    reasons: list[str] = []
    if "new_findings" in triggers:
        n = sum(1 for f in alert.new_findings if f["severity"] >= channel.min_severity)
        if n:
            threshold = SEVERITY_LABEL.get(channel.min_severity, "")
            reasons.append(f"{n} new finding{'s' if n != 1 else ''} at {threshold} severity or above")
    if "grade_drop" in triggers and alert.grade and alert.previous_grade \
            and GRADES.index(alert.grade) > GRADES.index(alert.previous_grade):
        reasons.append(f"the grade dropped from {alert.previous_grade} to {alert.grade}")
    return reasons


# ------------------------------------------------------------------------------------------------ rendering
def _where(a: Alert) -> str:
    rev = f"{a.branch or ''}@{a.commit_sha[:7]}" if a.commit_sha else (a.branch or "")
    return f"{a.project_name}" + (f" ({rev})" if rev else "")


def title_for(a: Alert, reasons: list[str], event: str) -> str:
    if event == "test":
        return f"SecureScan test notification for {a.project_name}"
    if event == "scan.failed":
        return f"SecureScan: the scan of {_where(a)} failed"
    return f"SecureScan: {reasons[0] if reasons else 'scan finished'} in {_where(a)}"


def _slack_escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def render_slack(a: Alert, reasons: list[str], event: str, min_severity: int) -> dict:
    title = title_for(a, reasons, event)
    lines = [f"*{_slack_escape(title)}*"]
    if event == "test":
        lines.append("This is a test message: alerts for this project will arrive here.")
    elif event == "scan.failed":
        lines.append(_slack_escape((a.error or "unknown error")[:300]))
    else:
        lines += [f"• {_slack_escape(r)}" for r in reasons]
        shown = [f for f in a.new_findings if f["severity"] >= min_severity][:MAX_LISTED]
        lines += [f"> `{f['severity_label']}` {_slack_escape(f['title'])} — {_slack_escape(f['file'])}:{f['line']}"
                  for f in shown]
        if a.grade:
            lines.append(f"Grade: {a.grade}" + (f" (was {a.previous_grade})" if a.previous_grade else ""))
    if a.url:
        lines.append(f"<{a.url}|Open the scan>")
    return {"text": _slack_escape(title), "blocks": [{"type": "section", "text": {"type": "mrkdwn",
                                                                                   "text": "\n".join(lines)}}]}


def render_webhook(a: Alert, reasons: list[str], event: str, delivery_id: str, min_severity: int) -> dict:
    return {
        "event": event,
        "delivery_id": delivery_id,
        "timestamp": utcnow().isoformat(),
        "reasons": reasons,
        "project": {"id": a.project_id, "name": a.project_name},
        "scan": {"id": a.scan_id, "label": a.label, "status": a.status, "branch": a.branch, "commit": a.commit_sha,
                 "url": a.url, "grade": a.grade, "previous_grade": a.previous_grade, "counts": a.counts,
                 "total": a.total, "new": a.new_count, "fixed": a.fixed_count, "error": a.error},
        "new_findings": [f for f in a.new_findings if f["severity"] >= min_severity][:20],
    }


def render_email(a: Alert, reasons: list[str], event: str, min_severity: int) -> tuple[str, str]:
    subject = " ".join(title_for(a, reasons, event).split())[:150]
    if event == "test":
        body = "This is a test message. Alerts for this project will be sent to this address.\n"
    elif event == "scan.failed":
        body = f"The scan could not be completed.\n\n{(a.error or 'unknown error')[:500]}\n"
    else:
        shown = [f for f in a.new_findings if f["severity"] >= min_severity][:MAX_LISTED]
        body = "Why you are receiving this:\n" + "".join(f"  - {r}\n" for r in reasons)
        if shown:
            body += "\nNew findings:\n" + "".join(
                f"  [{f['severity_label']}] {f['title']} - {f['file']}:{f['line']}\n" for f in shown)
        if a.grade:
            body += f"\nGrade: {a.grade}" + (f" (was {a.previous_grade})" if a.previous_grade else "") + "\n"
    if a.url:
        body += f"\nOpen the scan: {a.url}\n"
    return subject, body


# ------------------------------------------------------------------------------------------------ delivery
def _send_email(settings: Settings, to: str, subject: str, body: str) -> Outcome:
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = settings.smtp_from, to, subject
    msg.set_content(body)
    try:
        if settings.smtp_port == 465:
            client: smtplib.SMTP = smtplib.SMTP_SSL(settings.smtp_host, settings.smtp_port,
                                                    timeout=settings.smtp_timeout_seconds,
                                                    context=ssl.create_default_context())
        else:
            client = smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=settings.smtp_timeout_seconds)
        with client:
            if settings.smtp_starttls and settings.smtp_port != 465:
                client.starttls(context=ssl.create_default_context())
            if settings.smtp_username:
                client.login(settings.smtp_username, settings.smtp_password)
            client.send_message(msg)
    except (smtplib.SMTPException, OSError) as exc:
        return Outcome("failed", None, f"the mail server refused or could not be reached ({type(exc).__name__})")
    return Outcome("ok")


def _send_http(settings: Settings, channel: NotificationChannel, payload: dict, event: str, delivery_id: str) -> Outcome:
    try:
        target = netguard.resolve_target(
            channel.target, noun="webhook URL", allow_http=settings.notify_allow_insecure_http,
            allow_private=settings.notify_allow_private_hosts, allowed_hosts=settings.notify_allowed_hosts)
    except netguard.UnsafeUrl as exc:
        return Outcome("failed", None, f"blocked: {exc}"[:300])
    body = json.dumps(payload, separators=(",", ":")).encode()
    headers = {"Content-Type": "application/json", "User-Agent": "SecureScan", "X-SecureScan-Event": event,
               "X-SecureScan-Delivery": delivery_id}
    if channel.kind == "webhook" and channel.secret:
        headers["X-SecureScan-Signature"] = "sha256=" + hmac.new(channel.secret.encode(), body, hashlib.sha256).hexdigest()
    last = Outcome("failed", None, "not attempted")
    for attempt in (1, 2):
        try:
            status, _ = netguard.post(target, body, headers, settings.notify_timeout_seconds)
        except OSError as exc:
            last = Outcome("failed", None, f"could not connect ({type(exc).__name__})")
        else:
            if 200 <= status < 300:
                return Outcome("ok", status)
            last = Outcome("failed", status, f"the endpoint answered HTTP {status}"
                           + (" (redirects are not followed)" if 300 <= status < 400 else ""))
            if status < 500:
                return last  # a client error will not fix itself
        if attempt == 1 and settings.notify_retry_delay_seconds > 0:
            time.sleep(settings.notify_retry_delay_seconds)
    return last


class Notifier:
    def __init__(self, db: Database, settings: Settings) -> None:
        self.db = db
        self.settings = settings
        self._pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="notify")
        self._pending: set[Future[None]] = set()
        self._lock = threading.Lock()

    def shutdown(self, *, wait: bool = False) -> None:
        self._pool.shutdown(wait=wait, cancel_futures=True)

    @property
    def email_available(self) -> bool:
        return bool(self.settings.smtp_host)

    # -- scan hook ---------------------------------------------------------------------------
    def scan_finished(self, scan_id: str) -> None:
        if self.settings.notify_enabled:
            future = self._pool.submit(self._safe_handle, scan_id)
            with self._lock:
                self._pending.add(future)
            future.add_done_callback(self._forget)

    def _forget(self, future: Future[None]) -> None:
        with self._lock:
            self._pending.discard(future)

    def wait_idle(self, timeout: float = 30.0) -> None:
        """Block until every queued alert was handled (used by tests and by an orderly shutdown)."""
        with self._lock:
            pending = list(self._pending)
        wait(pending, timeout=timeout)

    def _safe_handle(self, scan_id: str) -> None:
        try:
            self.handle(scan_id)
        except Exception:
            log.exception("notifications for scan %s failed", scan_id)

    def handle(self, scan_id: str) -> list[str]:
        """Deliver whatever the project's channels want to hear about a finished scan. Returns the delivery ids."""
        sent: list[str] = []
        with self.db.session() as s:
            scan = s.get(Scan, scan_id)
            if scan is None or scan.source_type not in FULL_SCAN_TYPES or scan.status not in {"completed", "failed"}:
                return sent
            channels = list(s.scalars(select(NotificationChannel).where(
                NotificationChannel.project_id == scan.project_id, NotificationChannel.enabled.is_(True))))
            if not channels:
                return sent
            alert = build_alert(s, scan, self.settings)
            for channel in channels:
                reasons = reasons_for(channel, alert)
                if not reasons:
                    continue
                event = "scan.failed" if alert.status == "failed" else "scan.alert"
                sent.append(self._deliver(s, channel, alert, reasons, event))
        return sent

    # -- sending -----------------------------------------------------------------------------
    def send_test(self, channel_id: str) -> NotificationDelivery | None:
        with self.db.session() as s:
            channel = s.get(NotificationChannel, channel_id)
            if channel is None:
                return None
            project = s.get(Project, channel.project_id)
            owner = s.get(User, project.owner_id) if project else None
            alert = Alert(
                project_id=channel.project_id, project_name=project.name if project else "", scan_id="", label="test",
                status="completed", branch=None, commit_sha=None, url=None, grade=None, previous_grade=None, counts={},
                total=0, new_count=0, fixed_count=0, owner_email=owner.email if owner else "", baseline=False)
            delivery_id = self._deliver(s, channel, alert, ["test"], "test", count_against_limit=False)
            return s.get(NotificationDelivery, delivery_id)

    def _deliver(self, s: Session, channel: NotificationChannel, alert: Alert, reasons: list[str], event: str,
                 *, count_against_limit: bool = True) -> str:
        record = NotificationDelivery(channel_id=channel.id, scan_id=alert.scan_id or None, event=event,
                                      reasons=reasons, status="skipped")
        s.add(record)
        s.flush()
        outcome = self._attempt(s, channel, alert, reasons, event, record.id, count_against_limit)
        record.status, record.http_status, record.error = outcome.status, outcome.http_status, outcome.error[:300]
        if outcome.status != "skipped":
            channel.last_status, channel.last_error, channel.last_sent_at = outcome.status, record.error, utcnow()
        self._prune(s, channel.id)
        s.flush()
        return record.id

    def _attempt(self, s: Session, channel: NotificationChannel, alert: Alert, reasons: list[str], event: str,
                 delivery_id: str, count_against_limit: bool) -> Outcome:
        if count_against_limit:
            since = utcnow().replace(microsecond=0) - timedelta(hours=1)
            recent = s.scalar(select(func.count()).select_from(NotificationDelivery).where(
                NotificationDelivery.channel_id == channel.id, NotificationDelivery.id != delivery_id,
                NotificationDelivery.status != "skipped", NotificationDelivery.created_at >= since)) or 0
            if recent >= self.settings.notify_max_per_hour:
                return Outcome("skipped", None, f"rate limit: at most {self.settings.notify_max_per_hour} per hour")
        if channel.kind == "email":
            if not self.email_available:
                return Outcome("failed", None, "e-mail is not configured on this server")
            if not alert.owner_email:
                return Outcome("failed", None, "the project owner has no e-mail address")
            subject, body = render_email(alert, reasons, event, channel.min_severity)
            return _send_email(self.settings, alert.owner_email, subject, body)
        payload = (render_slack(alert, reasons, event, channel.min_severity) if channel.kind == "slack"
                   else render_webhook(alert, reasons, event, delivery_id, channel.min_severity))
        return _send_http(self.settings, channel, payload, event, delivery_id)

    @staticmethod
    def _prune(s: Session, channel_id: str) -> None:
        keep = select(NotificationDelivery.id).where(NotificationDelivery.channel_id == channel_id).order_by(
            NotificationDelivery.created_at.desc(), NotificationDelivery.id).limit(KEEP_DELIVERIES)
        s.execute(delete(NotificationDelivery).where(
            NotificationDelivery.channel_id == channel_id, NotificationDelivery.id.not_in(keep)))
