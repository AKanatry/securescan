"""``securescan-worker``: a process that runs queued scans. Start as many as you need, on any host that shares the database
and the sources directory with the API replicas (``SECURESCAN_SCAN_EXECUTOR=external`` on the API side).

    securescan-worker                    # run until stopped (SIGTERM / Ctrl+C)
    securescan-worker --exit-when-idle   # drain the queue once, then exit (cron jobs, tests)

On SIGTERM a worker stops taking new scans, lets the running ones finish for ``SECURESCAN_WORKER_GRACE_SECONDS``, and hands
whatever is left back to the queue so another worker picks it up.
"""

from __future__ import annotations

import argparse
import logging
import signal
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from securescan_server.config import Settings, get_settings
from securescan_server.db import Database
from securescan_server.logging_setup import configure_logging
from securescan_server.notify import Notifier
from securescan_server.statuses import StatusReporter
from securescan_server.worker import ScanExecutor

log = logging.getLogger("securescan.worker")


class WorkerLoop:
    def __init__(self, executor: ScanExecutor, settings: Settings, *, concurrency: int | None = None) -> None:
        self.executor = executor
        self.settings = settings
        self.concurrency = max(1, concurrency or settings.scan_workers)
        self._pool = ThreadPoolExecutor(max_workers=self.concurrency, thread_name_prefix="worker-scan")
        self._slots = threading.BoundedSemaphore(self.concurrency)
        self._active = 0
        self._lock = threading.Lock()
        self.completed = 0

    @property
    def active(self) -> int:
        with self._lock:
            return self._active

    def _run_one(self, scan_id: str) -> None:
        try:
            self.executor.run_claimed(scan_id)
        finally:
            with self._lock:
                self._active -= 1
                self.completed += 1
            self._slots.release()

    def run(self, stop: threading.Event, *, exit_when_idle: bool = False) -> None:
        reap_every = max(1.0, self.executor.lease.total_seconds() / 3)
        next_reap = 0.0
        log.info("worker %s started (concurrency %d, lease %ss)", self.executor.worker_id, self.concurrency,
                 self.settings.scan_lease_seconds)
        while not stop.is_set():
            if time.monotonic() >= next_reap:
                try:
                    self.executor.reap()
                except Exception:
                    log.exception("reaping lost scans failed")
                next_reap = time.monotonic() + reap_every
            if not self._slots.acquire(blocking=False):
                stop.wait(self.settings.worker_poll_seconds)
                continue
            try:
                scan_id = self.executor.claim_next()
            except Exception:
                self._slots.release()
                log.exception("claiming a scan failed")
                stop.wait(self.settings.worker_poll_seconds)
                continue
            if scan_id is None:
                self._slots.release()
                if exit_when_idle and self.active == 0:
                    return
                stop.wait(self.settings.worker_poll_seconds)
                continue
            with self._lock:
                self._active += 1
            self._pool.submit(self._run_one, scan_id)

    def drain(self, grace_seconds: float) -> int:
        """Wait for running scans; hand back (and stop) whatever is still running after the grace period."""
        deadline = time.monotonic() + max(0.0, grace_seconds)
        while self.active and time.monotonic() < deadline:
            time.sleep(0.2)
        handed_back = 0
        if self.active:
            handed_back = self.executor.release_all()
            self.executor.shutdown()  # kills the scan subprocesses; their results are discarded (the lease is gone)
            log.warning("handed %d unfinished scan(s) back to the queue", handed_back)
        self._pool.shutdown(wait=True, cancel_futures=True)
        return handed_back


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="securescan-worker", description=__doc__.split("\n")[0])
    parser.add_argument("--exit-when-idle", action="store_true", help="exit once the queue is empty and nothing is running")
    parser.add_argument("--concurrency", type=int, default=None, help="scans to run at once (default: SECURESCAN_SCAN_WORKERS)")
    args = parser.parse_args(argv)

    settings = get_settings()
    configure_logging(settings.log_level, settings.log_json)
    settings.ensure_secret()
    db = Database(settings.database_url)
    if settings.auto_create_schema:
        db.create_all()
    settings.sources_dir.mkdir(parents=True, exist_ok=True)
    executor = ScanExecutor(db, settings)
    notifier = Notifier(db, settings)
    reporter = StatusReporter(db, settings)

    def finished(scan_id: str) -> None:
        notifier.scan_finished(scan_id)
        reporter.scan_finished(scan_id)

    executor.on_finished = finished
    executor.on_started = reporter.scan_started
    if settings.worker_metrics_port:
        from prometheus_client import start_http_server

        start_http_server(settings.worker_metrics_port)
    loop = WorkerLoop(executor, settings, concurrency=args.concurrency)
    stop = threading.Event()

    def on_signal(signum: int, _frame: object) -> None:
        log.info("received signal %s: finishing running scans (up to %ss) and exiting", signum, settings.worker_grace_seconds)
        stop.set()

    signal.signal(signal.SIGINT, on_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, on_signal)
    try:
        loop.run(stop, exit_when_idle=args.exit_when_idle)
    finally:
        loop.drain(settings.worker_grace_seconds)
        notifier.wait_idle(10)
        reporter.wait_idle(10)
        notifier.shutdown()
        reporter.shutdown()
        db.dispose()
    log.info("worker %s stopped after %d scan(s)", executor.worker_id, loop.completed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
