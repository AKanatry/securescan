"""Scan execution: a database-backed work queue, leases with heartbeats, cancellation, and crash recovery.

How a scan moves, whether one process or many run them:

* the API inserts it as ``queued``;
* an executor **claims** it with one conditional ``UPDATE ... WHERE status = 'queued'`` - exactly one claimant wins, on
  SQLite and PostgreSQL alike, with no extra infrastructure - which also stamps ``claimed_by``, a ``lease_expires_at`` and
  counts an attempt;
* while it runs, a heartbeat thread renews the lease and watches the ``cancel_requested`` flag (so ``cancel`` works from a
  different process than the one that runs the scan);
* if the worker disappears, its lease expires and any worker's **reaper** puts the scan back in the queue - until it has
  been started ``scan_max_attempts`` times, then it is failed;
* a result is only written if the worker still holds the scan, so a worker that was presumed dead and comes back cannot
  overwrite the outcome of the worker that took over.

``scan_executor = local`` runs scans in this process (one replica, the default); ``external`` leaves them to
``securescan-worker`` processes (see ``worker_main``).
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path

from sqlalchemy import or_, select, update

from securescan_server import metrics, secretbox
from securescan_server.config import Settings
from securescan_server.db import Database, utcnow
from securescan_server.gitsource import fetch_repository
from securescan_server.models import Scan
from securescan_server.runner import run_scan, sanitize_config
from securescan_server.service import ingest_result

log = logging.getLogger("securescan.worker")


class ScanCancelled(Exception):
    pass


class LeaseLost(Exception):
    """This worker no longer owns the scan (it was handed to someone else while we were presumed dead)."""


class ScanExecutor:
    def __init__(self, db: Database, settings: Settings) -> None:
        self.db = db
        self.settings = settings
        self.worker_id = f"{socket.gethostname()}:{os.getpid()}:{secrets.token_hex(3)}"[:80]
        self._pool = ThreadPoolExecutor(max_workers=max(1, settings.scan_workers), thread_name_prefix="scan")
        self._procs: dict[str, subprocess.Popen[bytes]] = {}
        self._cancelled: set[str] = set()
        self._lost: set[str] = set()
        self._lock = threading.Lock()
        self.on_finished: Callable[[str], None] | None = None  # called once a scan completed or failed
        self.on_started: Callable[[str], None] | None = None  # called once a repository scan knows its commit

    @property
    def lease(self) -> timedelta:
        return timedelta(seconds=max(3, self.settings.scan_lease_seconds))

    # ------------------------------------------------------------------ queue primitives
    def claim(self, scan_id: str) -> bool:
        """Take a queued scan. Exactly one caller wins, however many race for it."""
        now = utcnow()
        with self.db.session() as s:
            result = s.execute(update(Scan).where(Scan.id == scan_id, Scan.status == "queued").values(
                status="running", started_at=now, claimed_by=self.worker_id, lease_expires_at=now + self.lease,
                attempts=Scan.attempts + 1, error=None))
            return result.rowcount == 1  # type: ignore[attr-defined]

    def claim_next(self) -> str | None:
        """Claim the oldest queued scan, or None when the queue is empty."""
        with self.db.session() as s:
            candidates = list(s.scalars(select(Scan.id).where(Scan.status == "queued")
                                        .order_by(Scan.created_at).limit(8)))
        for scan_id in candidates:
            if self.claim(scan_id):
                return scan_id
        return None

    def reap(self) -> tuple[int, int]:
        """Deal with scans whose worker stopped renewing the lease. Returns ``(requeued, failed)``."""
        now = utcnow()
        requeued = failed = 0
        with self.db.session() as s:
            expired = list(s.execute(select(Scan.id, Scan.attempts).where(
                Scan.status == "running", or_(Scan.lease_expires_at.is_(None), Scan.lease_expires_at < now))))
        for scan_id, attempts in expired:
            retry = attempts < self.settings.scan_max_attempts
            values = ({"status": "queued", "claimed_by": None, "lease_expires_at": None, "started_at": None,
                       "error": f"the worker running this scan was lost (attempt {attempts}); retrying"}
                      if retry else
                      {"status": "failed", "lease_expires_at": None, "finished_at": now,
                       "error": f"the worker running this scan stopped responding (tried {attempts} times)"})
            with self.db.session() as s:
                won = s.execute(update(Scan).where(  # a conditional update: two reapers cannot both act on one scan
                    Scan.id == scan_id, Scan.status == "running",
                    or_(Scan.lease_expires_at.is_(None), Scan.lease_expires_at < now)).values(**values))
            if won.rowcount == 1:  # type: ignore[attr-defined]
                if retry:
                    requeued += 1
                    metrics.SCANS_QUEUED.inc()
                else:
                    failed += 1
                    metrics.SCANS_TOTAL.labels(status="failed").inc()
                    self._announce(scan_id)
                log.warning("scan %s: worker lost; %s", scan_id, "requeued" if retry else "failed")
        return requeued, failed

    def release_all(self) -> int:
        """Hand every scan this worker still holds back to the queue (a worker that is shutting down)."""
        with self.db.session() as s:
            result = s.execute(update(Scan).where(Scan.claimed_by == self.worker_id, Scan.status == "running").values(
                status="queued", claimed_by=None, lease_expires_at=None, started_at=None,
                error="the worker was stopped; the scan will be retried"))
            return int(result.rowcount or 0)  # type: ignore[attr-defined]

    # ------------------------------------------------------------------ lifecycle
    def recover(self) -> None:
        """After a restart of a single-process deployment: running scans were interrupted; queued ones are resumed.

        With external workers the API replicas must not touch other processes' scans, so this does nothing there.
        """
        if self.settings.scan_executor == "external":
            return
        with self.db.session() as s:
            for scan in s.scalars(select(Scan).where(Scan.status == "running")):
                scan.status, scan.error, scan.finished_at = "failed", "interrupted by a server restart", utcnow()
                scan.lease_expires_at = None
            queued = list(s.scalars(select(Scan.id).where(Scan.status == "queued")))
        for sid in queued:
            self.submit(sid)

    def shutdown(self, *, wait: bool = False) -> None:
        with self._lock:
            for p in self._procs.values():
                p.kill()
        self._pool.shutdown(wait=wait, cancel_futures=True)

    def submit(self, scan_id: str) -> None:
        """A scan was queued. Locally it is started now; with external workers they will find it in the database."""
        metrics.SCANS_QUEUED.inc()
        if self.settings.scan_executor == "local":
            self._pool.submit(self._run_local, scan_id)

    def _run_local(self, scan_id: str) -> None:
        if self.claim(scan_id):
            self.run_claimed(scan_id)

    def cancel(self, scan_id: str) -> bool:
        """Ask for a scan to stop. The flag reaches whichever process runs it; a local process is also stopped at once."""
        with self.db.session() as s:
            s.execute(update(Scan).where(Scan.id == scan_id, Scan.status.in_(("queued", "running")))
                      .values(cancel_requested=True))
        self._stop_local(scan_id)
        return True

    def _stop_local(self, scan_id: str) -> None:
        with self._lock:
            self._cancelled.add(scan_id)
            proc = self._procs.get(scan_id)
        if proc is not None:
            proc.kill()

    # ------------------------------------------------------------------ execution
    def run_claimed(self, scan_id: str) -> None:
        """Run a scan this executor has claimed, keeping the lease alive meanwhile."""
        started = time.perf_counter()
        stop = threading.Event()
        beat = threading.Thread(target=self._heartbeat, args=(scan_id, stop), name=f"lease-{scan_id[:6]}", daemon=True)
        beat.start()
        try:
            with self.db.session() as s:
                scan = s.get(Scan, scan_id)
                if scan is None or scan.claimed_by != self.worker_id or scan.status != "running":
                    return
                if scan.cancel_requested or scan_id in self._cancelled:
                    scan.status, scan.finished_at, scan.lease_expires_at = "cancelled", utcnow(), None
                    metrics.SCANS_TOTAL.labels(status="cancelled").inc()
                    return
                root = self.settings.sources_dir / scan_id
                config = sanitize_config({**(scan.project.settings or {}), **(scan.config or {})})
                remote = ((scan.project.repo_url, scan.branch or scan.project.repo_branch, scan.project.repo_token)
                          if scan.source_type == "git" else None)
            if remote is not None:
                shutil.rmtree(root, ignore_errors=True)  # a retried attempt must not see the leftovers of the last one
                self._fetch_repository(scan_id, root, *remote)
            payload = self._execute(scan_id, root, config)
            with self.db.session() as s:
                scan = s.get(Scan, scan_id)
                if scan is None or scan.claimed_by != self.worker_id or scan.status != "running" or scan_id in self._lost:
                    raise LeaseLost
                if scan.cancel_requested or scan_id in self._cancelled:
                    raise ScanCancelled
                ingest_result(s, scan, payload)
                scan.status, scan.finished_at, scan.lease_expires_at = "completed", utcnow(), None
            metrics.SCANS_TOTAL.labels(status="completed").inc()
            self._announce(scan_id)
        except LeaseLost:
            log.warning("scan %s was taken over by another worker; discarding this worker's result", scan_id)
        except ScanCancelled:
            self._finish(scan_id, "cancelled", None)
            metrics.SCANS_TOTAL.labels(status="cancelled").inc()
        except Exception as exc:
            if scan_id in self._lost:
                log.warning("scan %s was taken over by another worker (%s)", scan_id, type(exc).__name__)
            else:
                log.exception("scan %s failed", scan_id)
                if self._finish(scan_id, "failed", str(exc)[:500]):
                    metrics.SCANS_TOTAL.labels(status="failed").inc()
                    self._announce(scan_id)
        finally:
            stop.set()
            metrics.SCAN_SECONDS.observe(time.perf_counter() - started)
            with self._lock:
                self._procs.pop(scan_id, None)
                self._cancelled.discard(scan_id)
                self._lost.discard(scan_id)

    def _heartbeat(self, scan_id: str, stop: threading.Event) -> None:
        """Renew the lease and notice a cancellation requested elsewhere, until the scan ends."""
        interval = max(1.0, self.lease.total_seconds() / 3)
        while not stop.wait(interval):
            try:
                with self.db.session() as s:
                    renewed = s.execute(update(Scan).where(
                        Scan.id == scan_id, Scan.claimed_by == self.worker_id, Scan.status == "running",
                    ).values(lease_expires_at=utcnow() + self.lease))
                    cancel = s.scalar(select(Scan.cancel_requested).where(Scan.id == scan_id))
                if renewed.rowcount == 0:  # type: ignore[attr-defined]
                    with self._lock:
                        self._lost.add(scan_id)
                    self._stop_local(scan_id)  # somebody else owns it now: stop wasting the machine
                    return
                if cancel:
                    self._stop_local(scan_id)
            except Exception:
                log.exception("lease renewal for scan %s failed", scan_id)

    def _announce_started(self, scan_id: str) -> None:
        """Tell the status reporter that the scanned commit is known (a failure here never affects the scan)."""
        if self.on_started is not None:
            try:
                self.on_started(scan_id)
            except Exception:
                log.exception("start hook failed for scan %s", scan_id)

    def _announce(self, scan_id: str) -> None:
        """Tell the notifier a scan reached a final state; a notification problem never affects the scan."""
        if self.on_finished is not None:
            try:
                self.on_finished(scan_id)
            except Exception:
                log.exception("notification hook failed for scan %s", scan_id)

    def _fetch_repository(self, scan_id: str, root: Path, url: str | None, branch: str | None,
                          sealed_token: str | None = None) -> None:
        """Clone the project's repository into the scan's source directory and record the scanned commit."""
        if not url:
            raise RuntimeError("the project no longer has a repository configured")
        token = None
        if sealed_token:
            token = secretbox.unseal(self.settings.ensure_secret(), sealed_token)
            if token is None:
                raise RuntimeError("the stored access token cannot be read (the server's secret key changed): enter it again")

        def register(proc: subprocess.Popen[bytes]) -> None:
            with self._lock:
                self._procs[scan_id] = proc
                if scan_id in self._cancelled:
                    proc.kill()

        try:
            sha, resolved = fetch_repository(url, branch, root, self.settings, on_proc=register, token=token)
        except Exception:
            shutil.rmtree(root, ignore_errors=True)
            if scan_id in self._cancelled:
                raise ScanCancelled from None
            raise
        finally:
            with self._lock:
                self._procs.pop(scan_id, None)
        if scan_id in self._cancelled:
            raise ScanCancelled
        with self.db.session() as s:
            scan = s.get(Scan, scan_id)
            if scan is not None:
                scan.commit_sha, scan.branch = sha, (resolved or scan.branch)
        self._announce_started(scan_id)

    def _finish(self, scan_id: str, status: str, error: str | None) -> bool:
        """Record a scan's final state, but only if this worker still owns it."""
        with self.db.session() as s:
            scan = s.get(Scan, scan_id)
            if scan is None or scan.claimed_by != self.worker_id or scan.status != "running":
                return False
            scan.status, scan.error, scan.finished_at, scan.lease_expires_at = status, error, utcnow(), None
            return True

    def _execute(self, scan_id: str, root: Path, config: dict) -> dict:
        if self.settings.scan_mode == "inline":
            return run_scan(root, config)
        with tempfile.TemporaryDirectory(prefix="ss-run-") as tmp:
            cfg_path, out_path = Path(tmp) / "config.json", Path(tmp) / "out.json"
            cfg_path.write_text(json.dumps(config), "utf-8")
            proc = subprocess.Popen(
                [sys.executable, "-m", "securescan_server.runner", str(root), str(out_path), str(cfg_path)],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            )
            with self._lock:
                self._procs[scan_id] = proc
                if scan_id in self._cancelled:
                    proc.kill()
            try:
                _, err = proc.communicate(timeout=self.settings.scan_timeout_seconds)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
                raise RuntimeError(f"scan exceeded the {self.settings.scan_timeout_seconds}s time limit") from None
            if scan_id in self._lost:
                raise LeaseLost
            if scan_id in self._cancelled:
                raise ScanCancelled
            if not out_path.exists():
                tail = (err or b"").decode("utf-8", "replace")[-300:]
                raise RuntimeError(f"scan process exited with status {proc.returncode}: {tail}")
            data = json.loads(out_path.read_text("utf-8"))
            if "error" in data and "findings" not in data:
                raise RuntimeError(data["error"])
            return data


def purge_old_sources(settings: Settings, db: Database) -> int:
    """Delete source trees of scans older than the retention window. Returns directories removed."""
    cutoff = utcnow() - timedelta(days=settings.source_retention_days)
    removed = 0
    with db.session() as s:
        for sid, created in s.execute(select(Scan.id, Scan.created_at)):
            d = settings.sources_dir / sid
            if created < cutoff and d.exists():
                shutil.rmtree(d, ignore_errors=True)
                removed += 1
    return removed
