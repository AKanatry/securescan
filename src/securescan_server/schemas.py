"""Request / response models."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field, field_validator

from securescan.frontends import is_js_file

T = TypeVar("T")
_EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}$")

TriageStatus = Literal["open", "confirmed", "false_positive", "accepted_risk", "fixed"]


class ORM(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class Page(BaseModel, Generic[T]):
    items: list[T]
    total: int
    limit: int
    offset: int


# ---------------------------------------------------------------- auth
class AuthConfig(BaseModel):
    password_login: bool  # False: only single sign-on is accepted
    registration_open: bool
    sso: dict[str, Any]  # {"enabled": bool, "label": str, "login_url": str}


class RegisterIn(BaseModel):
    email: str = Field(max_length=320)
    password: str = Field(max_length=256)
    display_name: str = Field(default="", max_length=120)

    @field_validator("email")
    @classmethod
    def _email(cls, v: str) -> str:
        v = v.strip().lower()
        if not _EMAIL.match(v):
            raise ValueError("invalid e-mail address")
        return v


class LoginIn(BaseModel):
    email: str = Field(max_length=320)
    password: str = Field(max_length=256)


class UserOut(ORM):
    id: str
    email: str
    display_name: str
    role: str
    created_at: datetime


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserOut


# ---------------------------------------------------------------- projects
class ProjectIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=500)
    ai_enabled: bool = False
    settings: dict[str, Any] = Field(default_factory=dict)

    @field_validator("name")
    @classmethod
    def _strip(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("name must not be blank")
        return v


class ProjectPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=500)
    ai_enabled: bool | None = None
    settings: dict[str, Any] | None = None

    @field_validator("name")
    @classmethod
    def _strip(cls, v: str | None) -> str | None:
        if v is None:
            return None
        v = v.strip()
        if not v:
            raise ValueError("name must not be blank")
        return v


class ScanSummary(ORM):
    id: str
    status: str
    label: str
    source_type: str
    branch: str | None = None
    commit_sha: str | None = None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    counts: dict[str, int]
    total_findings: int
    new_count: int
    fixed_count: int
    risk_score: float
    error: str | None = None


class ProjectOut(ORM):
    id: str
    name: str
    description: str
    ai_enabled: bool
    settings: dict[str, Any]
    repo_url: str | None = None
    repo_branch: str | None = None
    role: str = "owner"  # the caller's role on this project: viewer | developer | maintainer | owner
    owner_email: str | None = None
    created_at: datetime
    latest_scan: ScanSummary | None = None
    grade: str | None = None
    active_counts: dict[str, int] = Field(default_factory=dict)
    scan_count: int = 0


# ---------------------------------------------------------------- scans & findings
class ScanDetail(ScanSummary):
    project_id: str
    stats: dict[str, Any]
    diagnostics: list[dict[str, Any]]
    suppressed: int
    config: dict[str, Any]
    active_counts: dict[str, int] = Field(default_factory=dict)
    grade: str | None = None
    incomplete: bool = False


class SnippetIn(BaseModel):
    source: str = Field(min_length=1, max_length=400_000)
    filename: str = Field(default="snippet.py", max_length=200)
    audit: bool = False

    @field_validator("filename")
    @classmethod
    def _fn(cls, v: str) -> str:
        v = v.replace("\\", "/").strip("/")
        if ".." in v.split("/") or not (v.endswith(".py") or is_js_file(v)):
            raise ValueError("filename must be a relative .py, .js or .ts path")
        return v


class FindingListItem(ORM):
    id: str
    scan_id: str
    fingerprint: str
    rule_id: str
    rule_name: str
    title: str
    category: str
    cwe: int | None
    severity: str
    confidence: str
    priority: float
    message: str
    file: str
    line: int
    snippet: str
    status: str
    is_new: bool
    tags: list[str]
    has_ai: bool = False


class TriageIn(BaseModel):
    status: TriageStatus
    note: str = Field(default="", max_length=2000)


class TriageEventOut(ORM):
    id: str
    from_status: str
    to_status: str
    note: str
    user_id: str | None
    created_at: datetime


class FindingDetail(FindingListItem):
    owasp: str
    remediation: str
    end_line: int
    col: int
    traces: list[dict[str, Any]]
    priority_factors: list[str]
    note: str = ""
    first_seen_at: datetime | None = None
    history: list[TriageEventOut] = Field(default_factory=list)
    ai: dict[str, Any] | None = None


# ---------------------------------------------------------------- AI
class AIFixVerification(BaseModel):
    verified: bool
    finding_resolved: bool
    new_findings: int
    detail: str


class ExplainRequest(BaseModel):
    regenerate: bool = False


# ---------------------------------------------------------------- dashboard & rules
class RuleOut(BaseModel):
    id: str
    name: str
    title: str
    category: str
    cwe: int | None
    owasp: str
    severity: str
    description: str
    remediation: str


class QueueItem(BaseModel):
    id: str
    scan_id: str
    project_id: str
    project: str
    rule_id: str
    title: str
    severity: str
    file: str
    line: int
    priority: float
    is_new: bool


class ProjectHealth(BaseModel):
    id: str
    name: str
    grade: str | None
    risk_score: float
    counts: dict[str, int]
    total: int
    last_scan_id: str | None
    last_scan_at: datetime | None
    scanning: bool
    trend: list[int]
    delta: int | None
    new: int
    fixed: int


class DashboardOut(BaseModel):
    projects: int
    scans: int
    active_counts: dict[str, int]
    total_active: int
    risk_score: float
    grade: str
    trend: list[dict[str, Any]]
    top_rules: list[dict[str, Any]]
    top_files: list[dict[str, Any]]
    recent_scans: list[dict[str, Any]]
    mean_days_to_fix: float | None
    priority_queue: list[QueueItem] = Field(default_factory=list)
    owasp: list[dict[str, Any]] = Field(default_factory=list)
    projects_health: list[ProjectHealth] = Field(default_factory=list)
    new_since_last: int = 0
    fixed_since_last: int = 0


# ---------------------------------------------------------------- git repositories
class RepositoryIn(BaseModel):
    url: str = Field(min_length=1, max_length=500)
    branch: str | None = Field(default=None, max_length=100)  # None: the remote's default branch
    # write-only: None keeps the stored token, "" removes it, anything else replaces it
    token: str | None = Field(default=None, max_length=300)
    report_status: bool | None = None  # None: unchanged
    status_fail_on: Literal["low", "medium", "high", "critical"] | None = None


class RepositoryOut(BaseModel):
    configured: bool
    url: str | None = None
    branch: str | None = None
    has_token: bool = False  # the token itself is never returned
    report_status: bool = False
    status_fail_on: str = "high"
    webhook_path: str | None = None
    webhook_url: str | None = None
    webhook_secret: str | None = None  # returned only when it is created or rotated


class RepositoryScanIn(BaseModel):
    branch: str | None = Field(default=None, max_length=100)
    audit: bool = False


# ---------------------------------------------------------------- notifications
NotifyKind = Literal["slack", "webhook", "email"]
NotifyTrigger = Literal["new_findings", "grade_drop", "scan_failed"]
SeverityName = Literal["info", "low", "medium", "high", "critical"]


def _default_triggers() -> list[NotifyTrigger]:
    return ["new_findings", "grade_drop", "scan_failed"]


class ChannelIn(BaseModel):
    kind: NotifyKind
    name: str = Field(default="", max_length=80)
    target: str = Field(default="", max_length=500)  # the incoming-webhook / endpoint URL (not used for e-mail)
    triggers: list[NotifyTrigger] = Field(default_factory=_default_triggers)
    min_severity: SeverityName = "high"


class ChannelPatch(BaseModel):
    name: str | None = Field(default=None, max_length=80)
    target: str | None = Field(default=None, max_length=500)
    triggers: list[NotifyTrigger] | None = None
    min_severity: SeverityName | None = None
    enabled: bool | None = None


class ChannelOut(BaseModel):
    id: str
    kind: NotifyKind
    name: str
    target_host: str | None = None  # the URL itself is a secret (Slack tokens live in the path) and is never returned
    triggers: list[str]
    min_severity: SeverityName
    enabled: bool
    last_status: str | None = None
    last_error: str = ""
    last_sent_at: datetime | None = None
    created_at: datetime
    secret: str | None = None  # signing key of a generic webhook; returned only when it is created or rotated


class ChannelList(BaseModel):
    email_available: bool
    email_address: str | None = None  # where e-mail alerts go (the project owner)
    channels: list[ChannelOut]


class DeliveryOut(ORM):
    id: str
    scan_id: str | None = None
    event: str
    reasons: list[str]
    status: str
    http_status: int | None = None
    error: str = ""
    created_at: datetime


# ---------------------------------------------------------------- members & quotas
MemberRole = Literal["viewer", "developer", "maintainer"]


class MemberIn(BaseModel):
    email: str = Field(max_length=320)
    role: MemberRole = "viewer"

    @field_validator("email")
    @classmethod
    def _email(cls, v: str) -> str:
        v = v.strip().lower()
        if not _EMAIL.match(v):
            raise ValueError("invalid e-mail address")
        return v


class MemberPatch(BaseModel):
    role: MemberRole


class MemberOut(BaseModel):
    user_id: str
    email: str
    display_name: str = ""
    role: str  # viewer | developer | maintainer | owner
    added_at: datetime | None = None


class MemberList(BaseModel):
    your_role: str
    members: list[MemberOut]
    roles: dict[str, str]  # role -> what it allows, lowest first


class QuotaOut(BaseModel):
    projects: dict[str, int]  # {"used": n, "limit": n}; a limit of 0 means unlimited
    scans_24h: dict[str, int]

