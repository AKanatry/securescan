"""Commit statuses: tell the Git host what SecureScan found in a commit, so a pull request shows it next to the other checks.

For a project that has an access token and ``report_status`` switched on, a repository scan posts

* ``pending``  once the scanned commit is known ("scanning"),
* ``success`` / ``failure`` when it finished: failure means the scan found **new** findings (compared with the previous full
  scan) at or above the project's threshold - the first scan of a project is a baseline and never fails,
* ``error`` when the scan itself could not run.

GitHub (``POST /repos/{owner}/{repo}/statuses/{sha}``, github.com or Enterprise) and GitLab
(``POST /projects/{path}/statuses/{sha}``) are supported. A pull request shows the status of its head commit, so a branch that
is pushed and scanned gates its pull request without any pull-request webhook.

The token needs permission to write commit statuses (GitHub: a fine-grained token with *Commit statuses: write*, or the
``repo:status`` scope; GitLab: ``api``). A reporting problem is logged and appended to the scan's diagnostics; it never
changes the scan's own result. The request goes through ``netguard`` like every other server-initiated call.
"""

from __future__ import annotations

import json
import logging
import re
import threading
from concurrent.futures import Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from urllib.parse import quote, urlsplit

from securescan_server import netguard, secretbox
from securescan_server.config import Settings
from securescan_server.db import Database
from securescan_server.models import Project, Scan
from securescan_server.notify import SEVERITY_LABEL, build_alert

log = logging.getLogger("securescan.statuses")

CONTEXT = "securescan"
_SHA = re.compile(r"^[0-9a-f]{40,64}$")
_PATH_PART = re.compile(r"^[A-Za-z0-9_.\-]+$")
_MAX_DESCRIPTION = 140  # GitHub's limit
_SEVERITY = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True, slots=True)
class Remote:
    provider: str  # github | gitlab
    api: str  # base URL of the API, no trailing slash
    project: str  # github: "owner/repo"; gitlab: the url-encoded full path


def parse_remote(url: str, settings: Settings) -> Remote | None:
    """Which API a repository URL talks to, or None when the host or path is not one we can report to."""
    parts = urlsplit(url)
    if parts.scheme not in {"https", "http"} or not parts.hostname:
        return None
    segments = [s for s in parts.path.removesuffix(".git").split("/") if s]
    if len(segments) < 2 or not all(_PATH_PART.match(s) for s in segments):
        return None
    host = parts.hostname.lower()
    provider = "gitlab" if "gitlab" in host else "github"
    if settings.status_api_base:
        api = settings.status_api_base.rstrip("/")
    elif provider == "gitlab":
        api = f"{parts.scheme}://{parts.netloc}/api/v4"
    elif host in {"github.com", "www.github.com"}:
        api = "https://api.github.com"
    else:
        api = f"{parts.scheme}://{parts.netloc}/api/v3"  # GitHub Enterprise Server
    if provider == "github":
        if len(segments) != 2:
            return None
        return Remote("github", api, "/".join(segments))
    return Remote("gitlab", api, quote("/".join(segments), safe=""))


def decide(alert, fail_on: str) -> tuple[str, str]:
    """``(state, description)`` for a finished scan."""
    if alert.status == "failed":
        reason = (alert.error or "the scan failed").strip().replace("\n", " ")[:70]
        return "error", f"SecureScan could not scan this commit: {reason}"
    grade = f", grade {alert.grade}" if alert.grade else ""
    if alert.baseline:
        return "success", f"Baseline scan: {alert.total} finding{'s' if alert.total != 1 else ''}{grade}"
    threshold = _SEVERITY.get(fail_on, 3)
    n = sum(1 for f in alert.new_findings if f["severity"] >= threshold)
    label = SEVERITY_LABEL.get(threshold, fail_on)
    if n:
        return "failure", f"{n} new finding{'s' if n != 1 else ''} at {label} severity or above{grade}"
    return "success", f"No new findings at {label} severity or above{grade}"


def _request(remote: Remote, token: str, sha: str, state: str, description: str, url: str | None) -> tuple[str, dict, bytes]:
    """The URL, headers and body of one status update."""
    if remote.provider == "github":
        target = f"{remote.api}/repos/{remote.project}/statuses/{sha}"
        payload: dict[str, str] = {"state": state, "context": CONTEXT, "description": description[:_MAX_DESCRIPTION]}
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                   "X-GitHub-Api-Version": "2022-11-28"}
    else:
        target = f"{remote.api}/projects/{remote.project}/statuses/{sha}"
        payload = {"state": {"failure": "failed", "error": "failed"}.get(state, state), "name": CONTEXT,
                   "description": description[:_MAX_DESCRIPTION]}
        headers = {"PRIVATE-TOKEN": token}
    if url:
        payload["target_url"] = url
    headers.update({"Content-Type": "application/json", "User-Agent": "SecureScan"})
    return target, headers, json.dumps(payload, separators=(",", ":")).encode()


def post_status(settings: Settings, remote: Remote, token: str, sha: str, state: str, description: str,
                url: str | None) -> tuple[bool, str]:
    """Send one update. Returns ``(ok, problem)``; ``problem`` never contains the token."""
    target_url, headers, body = _request(remote, token, sha, state, description, url)
    try:
        target = netguard.resolve_target(target_url, noun="status API URL", allow_http=settings.status_allow_insecure_http,
                                         allow_private=settings.status_allow_private_hosts)
    except netguard.UnsafeUrl as exc:
        return False, f"blocked: {exc}"
    try:
        status, _ = netguard.post(target, body, headers, settings.status_timeout_seconds)
    except OSError as exc:
        return False, f"could not connect to the Git host ({type(exc).__name__})"
    if 200 <= status < 300:
        return True, ""
    hint = {401: "the token was rejected", 403: "the token may not write commit statuses",
            404: "the repository or commit was not found (or the token cannot see it)",
            422: "the Git host rejected the status"}.get(status, f"the Git host answered HTTP {status}")
    return False, hint


class StatusReporter:
    def __init__(self, db: Database, settings: Settings) -> None:
        self.db = db
        self.settings = settings
        self._pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="status")
        self._pending: set[Future[None]] = set()
        self._lock = threading.Lock()

    def shutdown(self, *, wait: bool = False) -> None:
        self._pool.shutdown(wait=wait, cancel_futures=True)

    def scan_started(self, scan_id: str) -> None:
        self._submit(scan_id, "start")

    def scan_finished(self, scan_id: str) -> None:
        self._submit(scan_id, "finish")

    def _submit(self, scan_id: str, phase: str) -> None:
        if not self.settings.status_enabled:
            return
        future = self._pool.submit(self._safe, scan_id, phase)
        with self._lock:
            self._pending.add(future)
        future.add_done_callback(self._forget)

    def _forget(self, future: Future[None]) -> None:
        with self._lock:
            self._pending.discard(future)

    def wait_idle(self, timeout: float = 30.0) -> None:
        with self._lock:
            pending = list(self._pending)
        wait(pending, timeout=timeout)

    def _safe(self, scan_id: str, phase: str) -> None:
        try:
            self.handle(scan_id, phase)
        except Exception:
            log.exception("reporting the status of scan %s failed", scan_id)

    def handle(self, scan_id: str, phase: str) -> bool:
        """Post the status for ``phase`` ("start" | "finish"). Returns whether something was posted successfully."""
        with self.db.session() as s:
            scan = s.get(Scan, scan_id)
            if scan is None or scan.source_type != "git":
                return False
            project = s.get(Project, scan.project_id)
            if project is None or not project.report_status or not project.repo_token or not project.repo_url:
                return False
            sha = scan.commit_sha or ""
            if not _SHA.match(sha):
                return False  # a failure before the commit was known has nothing to attach a status to
            remote = parse_remote(project.repo_url, self.settings)
            token = secretbox.unseal(self.settings.ensure_secret(), project.repo_token)
            if remote is None or token is None:
                self._note(s, scan, "commit status not reported: " + (
                    "the repository host is not supported" if remote is None else "the stored token cannot be read"))
                return False
            if phase == "start":
                state, description = "pending", "SecureScan is analysing this commit"
                url = None
            else:
                if scan.status not in {"completed", "failed"}:
                    return False
                alert = build_alert(s, scan, self.settings)
                state, description = decide(alert, project.status_fail_on)
                url = alert.url
            ok, problem = post_status(self.settings, remote, token, sha, state, description, url)
            if not ok:
                log.warning("commit status for scan %s not reported: %s", scan_id, problem)
                self._note(s, scan, f"commit status not reported: {problem}")
            return ok

    @staticmethod
    def _note(s, scan: Scan, message: str) -> None:
        notes = list(scan.diagnostics or [])
        if not any(n.get("message") == message for n in notes):
            notes.append({"file": "", "level": "warning", "message": message})
            scan.diagnostics = notes


__all__ = ["CONTEXT", "Remote", "StatusReporter", "decide", "parse_remote", "post_status"]
