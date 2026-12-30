"""Server settings, loaded from environment variables prefixed ``SECURESCAN_`` (or a ``.env`` file)."""

from __future__ import annotations

import contextlib
import secrets
import warnings
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SECURESCAN_", env_file=".env", extra="ignore")

    environment: Literal["development", "production", "test"] = "development"
    database_url: str = "sqlite:///./data/securescan.db"
    auto_create_schema: bool = True  # dev/test convenience; production runs `alembic upgrade head` instead
    data_dir: Path = Path("./data")

    # --- auth
    secret_key: str = ""
    access_token_minutes: int = 30
    refresh_token_days: int = 7
    registration_open: bool = True
    cookie_secure: bool | None = None  # default: True in production
    login_rate_limit: int = 10  # attempts ...
    login_rate_window_seconds: int = 60  # ... per window per client

    # --- single sign-on (OpenID Connect, authorization-code flow with PKCE); enabled when an issuer is set
    oidc_issuer: str = ""  # e.g. https://accounts.example.com or https://login.microsoftonline.com/<tenant>/v2.0
    oidc_client_id: str = ""
    oidc_client_secret: str = ""
    oidc_scopes: str = "openid email profile"
    oidc_button_label: str = "Sign in with SSO"
    oidc_allowed_email_domains: Annotated[list[str], NoDecode] = Field(default_factory=list)  # empty: any
    oidc_auto_create_users: bool = True  # create an account on first SSO sign-in (else it must exist)
    oidc_link_existing_accounts: bool = True  # attach SSO to a password account with the same verified e-mail
    oidc_admin_emails: Annotated[list[str], NoDecode] = Field(default_factory=list)  # promoted to admin at sign-in
    oidc_allow_insecure_http: bool = False  # http:// identity provider (development only)
    password_login_enabled: bool = True  # False: SSO is the only way in (password login and registration refuse)

    # --- rate limiting across replicas (the default limiter lives in one process)
    rate_limit_backend: Literal["memory", "database", "redis"] = "memory"
    redis_url: str = ""  # redis://host:6379/0 for the redis backend
    rate_limit_fail_open: bool = True  # if the shared store is down: allow requests (True) or refuse them (False)

    # --- HTTP
    # accepts a comma-separated string from the environment (NoDecode stops pydantic-settings expecting JSON)
    cors_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["http://localhost:5173", "http://127.0.0.1:5173"])
    trusted_proxies: bool = False

    # --- scanning
    scan_mode: Literal["subprocess", "inline"] = "subprocess"
    scan_workers: int = 2
    # local: this process runs scans (one replica). external: the API only enqueues; run `securescan-worker` processes
    # (any number, any host sharing the database and the sources directory) to execute them.
    scan_executor: Literal["local", "external"] = "local"
    scan_lease_seconds: int = 60  # a running scan whose worker stops renewing this lease is considered lost
    scan_max_attempts: int = 2  # a lost scan is requeued until it was started this many times, then failed
    worker_poll_seconds: float = 1.0
    worker_grace_seconds: int = 30  # on SIGTERM a worker finishes its scans for this long, then hands them back
    worker_metrics_port: int = 0  # >0: expose Prometheus metrics of a worker process on this port
    scan_timeout_seconds: int = 300
    max_upload_mb: int = 25
    max_extracted_mb: int = 200
    max_archive_files: int = 10_000
    source_retention_days: int = 30

    # --- Git repositories (clone-and-scan, push webhooks)
    git_enabled: bool = True
    git_timeout_seconds: int = 120
    git_allowed_hosts: Annotated[list[str], NoDecode] = Field(default_factory=list)  # empty: any public host
    git_allow_private_hosts: bool = False  # loopback / private / link-local targets are refused unless set
    git_allow_insecure_http: bool = False  # plain http:// remotes
    git_allow_local_paths: bool = False  # file:// remotes and absolute paths (tests, air-gapped mirrors)
    quota_max_projects: int = 100  # per account (the owner); 0 = unlimited, platform admins are exempt
    quota_max_scans_per_day: int = 500  # per project owner, over a sliding 24 hours, collaborators' scans included
    max_active_scans_per_project: int = 5  # queued + running; protects the workers from a webhook flood
    webhook_rate_limit: int = 30  # deliveries ...
    webhook_rate_window_seconds: int = 60  # ... per window per project
    public_base_url: str = ""  # shown to users to build webhook URLs; empty: they see the path only

    # --- notifications (Slack-compatible webhooks, signed generic webhooks, e-mail to the project owner)
    # commit statuses reported back to the Git host for repository scans
    status_enabled: bool = True
    status_api_base: str = ""  # override of the host's API base (GitHub Enterprise, tests); empty: derived from the repository URL
    status_allow_private_hosts: bool = False
    status_allow_insecure_http: bool = False
    status_timeout_seconds: float = 10.0
    notify_enabled: bool = True
    notify_allowed_hosts: Annotated[list[str], NoDecode] = Field(default_factory=list)  # empty: any public host
    notify_allow_private_hosts: bool = False
    notify_allow_insecure_http: bool = False
    notify_timeout_seconds: float = 10.0
    notify_retry_delay_seconds: float = 2.0  # one retry after a network error or a 5xx answer
    notify_max_per_hour: int = 20  # deliveries per channel; further events are logged as skipped
    notify_max_channels_per_project: int = 10
    smtp_host: str = ""  # empty: e-mail channels are unavailable
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_starttls: bool = True
    smtp_from: str = "securescan@localhost"
    smtp_timeout_seconds: float = 15.0

    # --- AI assistance
    ai_provider: Literal["offline", "anthropic"] = "offline"
    anthropic_api_key: str = ""
    anthropic_model: str = "claude-opus-5-5"
    ai_timeout_seconds: int = 45

    # --- static front end (production single-container deployment)
    web_dist: Path | None = None

    # --- observability
    log_level: str = "INFO"
    log_json: bool = True
    metrics_enabled: bool = True
    metrics_token: str = ""  # when set, /metrics requires `Authorization: Bearer <token>`

    @field_validator("cors_origins", "git_allowed_hosts", "notify_allowed_hosts", "oidc_allowed_email_domains",
                     "oidc_admin_emails", mode="before")
    @classmethod
    def _split_origins(cls, v: object) -> object:
        if isinstance(v, str):
            return [x.strip() for x in v.split(",") if x.strip()]
        return v

    @property
    def oidc_enabled(self) -> bool:
        return bool(self.oidc_issuer and self.oidc_client_id)

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    @property
    def secure_cookies(self) -> bool:
        return self.is_production if self.cookie_secure is None else self.cookie_secure

    def ensure_secret(self) -> str:
        if self.secret_key:
            if self.is_production and len(self.secret_key) < 32:
                raise RuntimeError("SECURESCAN_SECRET_KEY must be at least 32 characters in production")
            return self.secret_key
        if self.is_production:
            raise RuntimeError("SECURESCAN_SECRET_KEY must be set in production")
        key_file = self.data_dir / ".dev_secret"
        try:
            if key_file.exists():
                existing = key_file.read_text(encoding="utf-8").strip()
                if existing:
                    self.secret_key = existing
                    return existing
            self.data_dir.mkdir(parents=True, exist_ok=True)
            key = secrets.token_urlsafe(48)
            try:
                with open(key_file, "x", encoding="utf-8") as fh:
                    fh.write(key)
                with contextlib.suppress(OSError):
                    key_file.chmod(0o600)
            except FileExistsError:
                existing = key_file.read_text(encoding="utf-8").strip()
                if existing:
                    key = existing
                else:
                    key_file.write_text(key, encoding="utf-8")
            self.secret_key = key
            return key
        except OSError:
            warnings.warn("could not persist a development secret; using an ephemeral key", stacklevel=2)
            self.secret_key = secrets.token_urlsafe(48)
            return self.secret_key

    @property
    def sources_dir(self) -> Path:
        return self.data_dir / "sources"

    @property
    def uploads_dir(self) -> Path:
        return self.data_dir / "uploads"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
