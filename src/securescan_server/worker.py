"""Background scan execution with timeouts, cancellation and crash recovery."""

from __future__ import annotations

import json
import logging
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from sqlalchemy import select

from securescan_server import metrics
from securescan_server.config import Settings
from securescan_server.db import Database, utcnow
from securescan_server.gitsource import fetch_repository
from securescan_server.models import Scan
from securescan_server.runner import run_scan, sanitize_config
from securescan_server.service import ingest_result

log = logging.getLogger("securescan.worker")


class ScanCancelled(Exception):
    pass


class ScanExecutor:
    def __init__(self, db: Database, settings: Settings) -> None:
        self.db = db
        self.settings = settings
        self._pool = ThreadPoolExecutor(max_workers=max(1, settings.scan_workers), thread_name_prefix="scan")
        self._procs: dict[str, subprocess.Popen[bytes]] = {}
        self._cancelled: set[str] = set()
        self._lock = threading.Lock()
        self.on_finished: Callable[[str], None] | None = None  # called once a scan completed or failed

    # ------------------------------------------------------------------ lifecycle
    def recover(self) -> None:
        """After a restart: running scans were interrupted; queued scans are picked up again."""
        with self.db.session() as s:
            for scan in s.scalars(select(Scan).where(Scan.status == "running")):
                scan.status, scan.error, scan.finished_at = "failed", "interrupted by a server restart", utcnow()
            queued = list(s.scalars(select(Scan.id).where(Scan.status == "queued")))
        for sid in queued:
            self.submit(sid)

    def shutdown(self) -> None:
        with self._lock:
            for p in self._procs.values():
                p.kill()
        self._pool.shutdown(wait=False, cancel_futures=True)

    def submit(self, scan_id: str) -> None:
        metrics.SCANS_QUEUED.inc()
        self._pool.submit(self._run, scan_id)

    def cancel(self, scan_id: str) -> bool:
        with self._lock:
            self._cancelled.add(scan_id)
            proc = self._procs.get(scan_id)
        if proc is not None:
            proc.kill()
        return True

    # ------------------------------------------------------------------ execution
    def _run(self, scan_id: str) -> None:
        started = time.perf_counter()
        try:
            with self.db.session() as s:
                scan = s.get(Scan, scan_id)
                if scan is None or scan.status != "queued":
                    return
                if scan_id in self._cancelled:
                    scan.status, scan.finished_at = "cancelled", utcnow()
                    return
                scan.status, scan.started_at = "running", utcnow()
                root = self.settings.sources_dir / scan_id
                config = sanitize_config({**(scan.project.settings or {}), **(scan.config or {})})
                remote = ((scan.project.repo_url, scan.branch or scan.project.repo_branch)
                          if scan.source_type == "git" else None)
            if remote is not None:
                self._fetch_repository(scan_id, root, *remote)
            payload = self._execute(scan_id, root, config)
            with self.db.session() as s:
                scan = s.get(Scan, scan_id)
                assert scan is not None
                if scan.status == "cancelled":
                    return
                ingest_result(s, scan, payload)
                scan.status, scan.finished_at = "completed", utcnow()
            metrics.SCANS_TOTAL.labels(status="completed").inc()
            self._announce(scan_id)
        except ScanCancelled:
            self._finish(scan_id, "cancelled", None)
            metrics.SCANS_TOTAL.labels(status="cancelled").inc()
        except Exception as exc:
            log.exception("scan %s failed", scan_id)
            self._finish(scan_id, "failed", str(exc)[:500])
            metrics.SCANS_TOTAL.labels(status="failed").inc()
            self._announce(scan_id)
        finally:
            metrics.SCAN_SECONDS.observe(time.perf_counter() - started)
            with self._lock:
                self._procs.pop(scan_id, None)
                self._cancelled.discard(scan_id)

    def _announce(self, scan_id: str) -> None:
        """Tell the notifier a scan reached a final state; a notification problem never affects the scan."""
        if self.on_finished is not None:
            try:
                self.on_finished(scan_id)
            except Exception:
                log.exception("notification hook failed for scan %s", scan_id)

    def _fetch_repository(self, scan_id: str, root: Path, url: str | None, branch: str | None) -> None:
        """Clone the project's repository into the scan's source directory and record the scanned commit."""
        if not url:
            raise RuntimeError("the project no longer has a repository configured")

        def register(proc: subprocess.Popen[bytes]) -> None:
            with self._lock:
                self._procs[scan_id] = proc
                if scan_id in self._cancelled:
                    proc.kill()

        try:
            sha, resolved = fetch_repository(url, branch, root, self.settings, on_proc=register)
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

    def _finish(self, scan_id: str, status: str, error: str | None) -> None:
        with self.db.session() as s:
            scan = s.get(Scan, scan_id)
            if scan is not None:
                scan.status, scan.error, scan.finished_at = status, error, utcnow()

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
    from datetime import timedelta

    cutoff = utcnow() - timedelta(days=settings.source_retention_days)
    removed = 0
    with db.session() as s:
        for sid, created in s.execute(select(Scan.id, Scan.created_at)):
            d = settings.sources_dir / sid
            if created < cutoff and d.exists():
                shutil.rmtree(d, ignore_errors=True)
                removed += 1
    return removed
