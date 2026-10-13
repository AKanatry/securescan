"""ORM models."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy import false as sa_false
from sqlalchemy.orm import Mapped, mapped_column, relationship

from securescan_server.db import Base, UTCDateTime, utcnow

# Scans of a whole code base (a ZIP upload or a Git checkout). They are comparable with each other: trends, new/fixed
# deltas and the project's grade use them. Playground snippets are not.
FULL_SCAN_TYPES = ("upload", "git")


def new_id() -> str:
    return uuid.uuid4().hex


class User(Base):
    __tablename__ = "users"
    __table_args__ = (UniqueConstraint("oidc_issuer", "oidc_subject", name="uq_user_oidc_identity"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    display_name: Mapped[str] = mapped_column(String(120), default="")
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(20), default="user")  # user | admin
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    oidc_issuer: Mapped[str | None] = mapped_column(String(300), nullable=True)  # set when the account signs in with SSO
    oidc_subject: Mapped[str | None] = mapped_column(String(255), nullable=True)

    projects: Mapped[list[Project]] = relationship(back_populates="owner", cascade="all, delete-orphan")


class RefreshToken(Base):
    """Server-side record of issued refresh tokens, enabling rotation and revocation."""

    __tablename__ = "refresh_tokens"

    jti: Mapped[str] = mapped_column(String(32), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class Project(Base):
    __tablename__ = "projects"
    __table_args__ = (UniqueConstraint("owner_id", "name", name="uq_project_owner_name"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    owner_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(String(500), default="")
    settings: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)  # scan config overrides
    ai_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    repo_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    repo_branch: Mapped[str | None] = mapped_column(String(100), nullable=True)  # None: the remote's default branch
    webhook_secret: Mapped[str | None] = mapped_column(String(64), nullable=True)  # shared with the Git host
    repo_token: Mapped[str | None] = mapped_column(Text, nullable=True)  # access token for private repositories (sealed)
    report_status: Mapped[bool] = mapped_column(Boolean, default=False, server_default=sa_false())  # post commit statuses
    status_fail_on: Mapped[str] = mapped_column(String(10), default="high", server_default="high")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    owner: Mapped[User] = relationship(back_populates="projects")
    scans: Mapped[list[Scan]] = relationship(back_populates="project", cascade="all, delete-orphan")


class Scan(Base):
    __tablename__ = "scans"
    __table_args__ = (Index("ix_scans_project_created", "project_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    created_by_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="queued", index=True)
    # queued | running | completed | failed | cancelled
    source_type: Mapped[str] = mapped_column(String(20), default="upload")  # upload | snippet | git
    branch: Mapped[str | None] = mapped_column(String(100), nullable=True)  # git scans
    commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)  # git scans: the scanned revision
    label: Mapped[str] = mapped_column(String(200), default="")
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    config: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    stats: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    counts: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)  # severity -> n
    diagnostics: Mapped[list[Any]] = mapped_column(JSON, default=list)
    entry_points: Mapped[list[Any]] = mapped_column(JSON, default=list, server_default="[]")  # attack surface
    total_findings: Mapped[int] = mapped_column(Integer, default=0)
    new_count: Mapped[int] = mapped_column(Integer, default=0)
    fixed_count: Mapped[int] = mapped_column(Integer, default=0)
    suppressed: Mapped[int] = mapped_column(Integer, default=0)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    # work queue: a worker claims a queued scan (claimed_by), keeps it by renewing lease_expires_at, and may be asked to
    # stop it (cancel_requested); attempts counts how often it was started
    claimed_by: Mapped[str | None] = mapped_column(String(80), nullable=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False, server_default=sa_false())

    project: Mapped[Project] = relationship(back_populates="scans")
    findings: Mapped[list[FindingRecord]] = relationship(back_populates="scan", cascade="all, delete-orphan")


class FindingRecord(Base):
    __tablename__ = "findings"
    __table_args__ = (
        Index("ix_findings_scan_sev", "scan_id", "severity"),
        Index("ix_findings_project_fp", "project_id", "fingerprint"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    project_id: Mapped[str] = mapped_column(String(32), index=True)
    fingerprint: Mapped[str] = mapped_column(String(64))
    rule_id: Mapped[str] = mapped_column(String(16), index=True)
    rule_name: Mapped[str] = mapped_column(String(64))
    title: Mapped[str] = mapped_column(String(200))
    category: Mapped[str] = mapped_column(String(16))
    cwe: Mapped[int | None] = mapped_column(Integer, nullable=True)
    owasp: Mapped[str] = mapped_column(String(80), default="")
    severity: Mapped[int] = mapped_column(Integer)
    confidence: Mapped[int] = mapped_column(Integer)
    priority: Mapped[float] = mapped_column(Float, default=0.0)
    message: Mapped[str] = mapped_column(Text)
    file: Mapped[str] = mapped_column(String(1000), index=True)
    line: Mapped[int] = mapped_column(Integer)
    col: Mapped[int] = mapped_column(Integer, default=0)
    end_line: Mapped[int] = mapped_column(Integer, default=0)
    snippet: Mapped[str] = mapped_column(Text, default="")
    remediation: Mapped[str] = mapped_column(Text, default="")
    traces: Mapped[list[Any]] = mapped_column(JSON, default=list)
    tags: Mapped[list[Any]] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(20), default="open", index=True)
    is_new: Mapped[bool] = mapped_column(Boolean, default=True)
    ai: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    ai_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    scan: Mapped[Scan] = relationship(back_populates="findings")


class FindingState(Base):
    """Triage state and lifecycle of a finding *across scans*, keyed by (project, fingerprint)."""

    __tablename__ = "finding_states"

    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64), primary_key=True)
    status: Mapped[str] = mapped_column(String(20), default="open")
    # open | confirmed | false_positive | accepted_risk | fixed
    note: Mapped[str] = mapped_column(Text, default="")
    rule_id: Mapped[str] = mapped_column(String(16), default="")
    title: Mapped[str] = mapped_column(String(200), default="")
    severity: Mapped[int] = mapped_column(Integer, default=0)
    file: Mapped[str] = mapped_column(String(1000), default="")
    first_seen_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    fixed_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    updated_by_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class TriageEvent(Base):
    """Append-only audit trail of triage decisions."""

    __tablename__ = "triage_events"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    project_id: Mapped[str] = mapped_column(String(32), index=True)
    fingerprint: Mapped[str] = mapped_column(String(64), index=True)
    user_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    from_status: Mapped[str] = mapped_column(String(20))
    to_status: Mapped[str] = mapped_column(String(20))
    note: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class NotificationChannel(Base):
    """Where a project's alerts go: a Slack-compatible webhook, a signed generic webhook, or e-mail to the owner."""

    __tablename__ = "notification_channels"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(10))  # slack | webhook | email
    name: Mapped[str] = mapped_column(String(80), default="")
    target: Mapped[str] = mapped_column(String(500), default="")  # URL (empty for e-mail: the owner's address is used)
    secret: Mapped[str | None] = mapped_column(String(64), nullable=True)  # HMAC key of generic webhooks
    triggers: Mapped[list[Any]] = mapped_column(JSON, default=list)  # new_findings | grade_drop | scan_failed
    min_severity: Mapped[int] = mapped_column(Integer, default=3)  # for new_findings
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_status: Mapped[str | None] = mapped_column(String(12), nullable=True)  # ok | failed | skipped
    last_error: Mapped[str] = mapped_column(String(300), default="")
    last_sent_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    deliveries: Mapped[list[NotificationDelivery]] = relationship(back_populates="channel", cascade="all, delete-orphan")


class NotificationDelivery(Base):
    """One attempt to deliver an alert (the newest 50 per channel are kept)."""

    __tablename__ = "notification_deliveries"
    __table_args__ = (Index("ix_deliveries_channel_created", "channel_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    channel_id: Mapped[str] = mapped_column(ForeignKey("notification_channels.id", ondelete="CASCADE"), index=True)
    scan_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    event: Mapped[str] = mapped_column(String(20))  # scan.alert | scan.failed | test
    reasons: Mapped[list[Any]] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(12))  # ok | failed | skipped
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error: Mapped[str] = mapped_column(String(300), default="")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    channel: Mapped[NotificationChannel] = relationship(back_populates="deliveries")


class ProjectMember(Base):
    """A user who may work on someone else's project, with a role (the creator is ``Project.owner``, not a member)."""

    __tablename__ = "project_members"

    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True, index=True)
    role: Mapped[str] = mapped_column(String(12))  # viewer | developer | maintainer
    added_by_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    user: Mapped[User] = relationship()


class RateLimitCounter(Base):
    """Shared rate-limit state for the ``database`` backend: hits per key and time bucket."""

    __tablename__ = "rate_limits"

    key: Mapped[str] = mapped_column(String(200), primary_key=True)
    bucket: Mapped[int] = mapped_column(BigInteger, primary_key=True)  # floor(unix time / window)
    count: Mapped[int] = mapped_column(Integer, default=0)
    expires_at: Mapped[int] = mapped_column(BigInteger, index=True)  # unix seconds; a sweep deletes older rows

