"""The scan queue: claims, leases, the reaper, cancellation across processes, graceful shutdown, a real worker process."""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from datetime import timedelta

import pytest
from sqlalchemy import select, update

from securescan_server.config import Settings
from securescan_server.db import Database, utcnow
from securescan_server.models import FindingRecord, Scan
from securescan_server.worker import ScanCancelled, ScanExecutor
from securescan_server.worker_main import WorkerLoop
from tests.server.conftest import CLEAN_APP, VULN_APP, auth, make_zip, register


@pytest.fixture()
def settings(tmp_path) -> Settings:
    return Settings(
        environment="test", database_url=f"sqlite:///{(tmp_path / 'test.db').as_posix()}", data_dir=tmp_path / "data",
        secret_key="t" * 48, scan_mode="inline", scan_workers=2, scan_executor="external", scan_lease_seconds=3,
        scan_max_attempts=2, worker_poll_seconds=0.05, log_level="WARNING", log_json=False, login_rate_limit=500,
        max_upload_mb=2, max_extracted_mb=5, max_archive_files=200, max_active_scans_per_project=20)


@pytest.fixture()
def token(client) -> str:
    return register(client)["access_token"]


@pytest.fixture()
def project(client, token) -> str:
    return client.post("/api/projects", headers=auth(token), json={"name": "queue"}).json()["id"]


def enqueue(client, token, project, source=VULN_APP) -> str:
    r = client.post(f"/api/projects/{project}/scans", headers=auth(token),
                    files={"file": ("a.zip", make_zip({"app.py": source}), "application/zip")})
    assert r.status_code == 202, r.text
    time.sleep(0.02)  # distinct created_at, so the queue order is unambiguous
    return r.json()["id"]


def status_of(client, token, scan_id) -> dict:
    return client.get(f"/api/scans/{scan_id}", headers=auth(token)).json()


_CREATED_EXECUTORS: list[ScanExecutor] = []


@pytest.fixture(autouse=True)
def _dispose_created_executors():
    yield
    while _CREATED_EXECUTORS:
        ex = _CREATED_EXECUTORS.pop()
        ex.shutdown()
        ex.db.dispose()


def new_executor(settings) -> ScanExecutor:
    """Another process's executor: its own database engine and its own worker id."""
    ex = ScanExecutor(Database(settings.database_url), settings)
    _CREATED_EXECUTORS.append(ex)
    return ex


def row(client, scan_id) -> Scan:
    with client.app.state.ctx.db.session() as s:
        scan = s.get(Scan, scan_id)
        s.expunge(scan)
        return scan


def set_scan(client, scan_id, **values) -> None:
    with client.app.state.ctx.db.session() as s:
        s.execute(update(Scan).where(Scan.id == scan_id).values(**values))


def wait_until(predicate, timeout=20.0, interval=0.05):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return False


class TestExternalMode:
    def test_the_api_only_enqueues(self, client, token, project):
        scan_id = enqueue(client, token, project)
        time.sleep(0.5)
        assert status_of(client, token, scan_id)["status"] == "queued"
        assert row(client, scan_id).claimed_by is None

    def test_a_worker_runs_it_to_completion(self, client, token, project, settings):
        scan_id = enqueue(client, token, project)
        worker = new_executor(settings)
        assert worker.claim_next() == scan_id
        running = row(client, scan_id)
        assert running.status == "running" and running.claimed_by == worker.worker_id and running.attempts == 1
        assert running.lease_expires_at > utcnow()
        worker.run_claimed(scan_id)
        done = status_of(client, token, scan_id)
        assert done["status"] == "completed" and done["total_findings"] >= 2
        assert row(client, scan_id).lease_expires_at is None


class TestClaiming:
    def test_exactly_one_claimant_wins_a_race(self, client, token, project, settings):
        scan_id = enqueue(client, token, project)
        executors = [new_executor(settings) for _ in range(8)]
        results: list[bool] = []
        gate = threading.Barrier(len(executors))

        def go(e):
            gate.wait()
            results.append(e.claim(scan_id))

        threads = [threading.Thread(target=go, args=(e,)) for e in executors]
        [t.start() for t in threads]
        [t.join() for t in threads]
        assert results.count(True) == 1
        scan = row(client, scan_id)
        assert scan.attempts == 1 and scan.claimed_by in {e.worker_id for e in executors}

    def test_claim_next_is_oldest_first_and_skips_taken_scans(self, client, token, project, settings):
        ids = [enqueue(client, token, project) for _ in range(3)]
        a, b = new_executor(settings), new_executor(settings)
        assert [a.claim_next(), b.claim_next(), a.claim_next(), b.claim_next()] == [ids[0], ids[1], ids[2], None]

    def test_two_workers_never_run_the_same_scan(self, client, token, project, settings):
        ids = [enqueue(client, token, project, CLEAN_APP) for _ in range(6)]
        executors = [new_executor(settings) for _ in range(3)]
        ran: list[tuple[str, str]] = []
        lock = threading.Lock()
        for e in executors:
            original = e._execute

            def spy(scan_id, root, config, e=e, original=original):
                with lock:
                    ran.append((scan_id, e.worker_id))
                return original(scan_id, root, config)

            e._execute = spy  # type: ignore[method-assign]
        stops = []

        def work(e):
            loop = WorkerLoop(e, settings, concurrency=1)
            stop = threading.Event()
            stops.append(stop)
            loop.run(stop, exit_when_idle=True)
            loop.drain(5)

        threads = [threading.Thread(target=work, args=(e,)) for e in executors]
        [t.start() for t in threads]
        [t.join(60) for t in threads]
        assert sorted(s for s, _ in ran) == sorted(ids)  # each scan ran exactly once
        assert all(status_of(client, token, i)["status"] == "completed" for i in ids)

    def test_a_scan_cancelled_while_queued_is_never_run(self, client, token, project, settings):
        scan_id = enqueue(client, token, project)
        assert client.post(f"/api/scans/{scan_id}/cancel", headers=auth(token)).status_code == 202
        worker = new_executor(settings)

        def boom(*a, **k):
            raise AssertionError("a cancelled scan must not run")

        worker._execute = boom  # type: ignore[method-assign]
        assert worker.claim_next() == scan_id
        worker.run_claimed(scan_id)
        assert status_of(client, token, scan_id)["status"] == "cancelled"


class TestWorkerLoop:
    def test_drains_the_queue_and_exits(self, client, token, project, settings):
        ids = [enqueue(client, token, project, CLEAN_APP if i else VULN_APP) for i in range(3)]
        loop = WorkerLoop(new_executor(settings), settings, concurrency=2)
        loop.run(threading.Event(), exit_when_idle=True)
        loop.drain(10)
        assert loop.completed == 3
        assert [status_of(client, token, i)["status"] for i in ids] == ["completed"] * 3

    def test_concurrency_is_bounded(self, client, token, project, settings):
        for _ in range(5):
            enqueue(client, token, project, CLEAN_APP)
        executor = new_executor(settings)
        peak = 0
        current = 0
        lock = threading.Lock()
        original = executor._execute

        def slow(scan_id, root, config):
            nonlocal peak, current
            with lock:
                current += 1
                peak = max(peak, current)
            time.sleep(0.2)
            try:
                return original(scan_id, root, config)
            finally:
                with lock:
                    current -= 1

        executor._execute = slow  # type: ignore[method-assign]
        loop = WorkerLoop(executor, settings, concurrency=2)
        loop.run(threading.Event(), exit_when_idle=True)
        loop.drain(10)
        assert loop.completed == 5 and peak == 2

    def test_graceful_stop_hands_unfinished_scans_back(self, client, token, project, settings):
        scan_id = enqueue(client, token, project)
        executor = new_executor(settings)
        release = threading.Event()
        original = executor._execute

        def blocked(scan_id, root, config):
            release.wait(30)
            return original(scan_id, root, config)

        executor._execute = blocked  # type: ignore[method-assign]
        loop = WorkerLoop(executor, settings, concurrency=1)
        stop = threading.Event()
        runner = threading.Thread(target=loop.run, args=(stop,))
        runner.start()
        assert wait_until(lambda: loop.active == 1)
        stop.set()
        runner.join(5)
        assert loop.drain(0.3) == 1  # the grace period ran out: the scan goes back to the queue
        queued = row(client, scan_id)
        assert queued.status == "queued" and queued.claimed_by is None and "stopped" in queued.error
        release.set()  # the abandoned scan finishes later; its result must not be written
        time.sleep(0.8)
        assert row(client, scan_id).status == "queued"
        # ... and another worker takes it from the top
        other = new_executor(settings)
        assert other.claim_next() == scan_id
        other.run_claimed(scan_id)
        assert status_of(client, token, scan_id)["status"] == "completed"


class TestReaper:
    def test_requeues_then_fails_scans_whose_worker_vanished(self, client, token, project, settings):
        lost_once, lost_twice, alive, no_lease = (enqueue(client, token, project) for _ in range(4))
        past, future = utcnow() - timedelta(seconds=30), utcnow() + timedelta(seconds=30)
        set_scan(client, lost_once, status="running", claimed_by="dead:1", lease_expires_at=past, attempts=1)
        set_scan(client, lost_twice, status="running", claimed_by="dead:2", lease_expires_at=past, attempts=2)
        set_scan(client, alive, status="running", claimed_by="live:3", lease_expires_at=future, attempts=1)
        set_scan(client, no_lease, status="running", claimed_by="old:4", lease_expires_at=None, attempts=1)
        reaper = new_executor(settings)
        announced: list[str] = []
        reaper.on_finished = announced.append
        assert reaper.reap() == (2, 1)
        once, twice = row(client, lost_once), row(client, lost_twice)
        assert once.status == "queued" and once.claimed_by is None and "retrying" in once.error
        assert twice.status == "failed" and "stopped responding" in twice.error and twice.finished_at is not None
        assert row(client, alive).status == "running" and row(client, alive).claimed_by == "live:3"
        assert row(client, no_lease).status == "queued"
        assert announced == [lost_twice]  # a failed scan is announced (alerts); a retry is not

    def test_two_reapers_do_not_both_act(self, client, token, project, settings):
        scan_id = enqueue(client, token, project)
        set_scan(client, scan_id, status="running", claimed_by="dead:1", lease_expires_at=utcnow() - timedelta(seconds=9), attempts=1)
        reapers = [new_executor(settings) for _ in range(6)]
        gate = threading.Barrier(len(reapers))
        results: list[tuple[int, int]] = []

        def go(r):
            gate.wait()
            results.append(r.reap())

        threads = [threading.Thread(target=go, args=(r,)) for r in reapers]
        [t.start() for t in threads]
        [t.join() for t in threads]
        assert sum(r[0] for r in results) == 1 and sum(r[1] for r in results) == 0

    def test_a_requeued_scan_is_picked_up_and_completes(self, client, token, project, settings):
        scan_id = enqueue(client, token, project)
        set_scan(client, scan_id, status="running", claimed_by="dead:1", lease_expires_at=utcnow() - timedelta(seconds=9), attempts=1)
        worker = new_executor(settings)
        worker.reap()
        assert worker.claim_next() == scan_id and row(client, scan_id).attempts == 2
        worker.run_claimed(scan_id)
        assert status_of(client, token, scan_id)["status"] == "completed"
        assert status_of(client, token, scan_id)["error"] is None

    def test_api_replicas_do_not_touch_other_processes_scans_on_start(self, client, token, project):
        scan_id = enqueue(client, token, project)
        set_scan(client, scan_id, status="running", claimed_by="worker:9", lease_expires_at=utcnow() + timedelta(seconds=30), attempts=1)
        client.app.state.ctx.executor.recover()
        assert row(client, scan_id).status == "running"

    def test_local_mode_still_fails_scans_interrupted_by_a_restart(self, client, token, project, settings):
        scan_id = enqueue(client, token, project)
        set_scan(client, scan_id, status="running", claimed_by="me:1", attempts=1)
        local = ScanExecutor(client.app.state.ctx.db, settings.model_copy(update={"scan_executor": "local"}))
        local.recover()
        assert row(client, scan_id).status == "failed" and "restart" in row(client, scan_id).error


class TestLeases:
    def test_the_heartbeat_keeps_renewing_the_lease(self, client, token, project, settings):
        scan_id = enqueue(client, token, project)
        worker = new_executor(settings)
        original = worker._execute

        def slow(scan_id, root, config):
            time.sleep(2.6)
            return original(scan_id, root, config)

        worker._execute = slow  # type: ignore[method-assign]
        assert worker.claim_next() == scan_id
        first = row(client, scan_id).lease_expires_at
        t = threading.Thread(target=worker.run_claimed, args=(scan_id,))
        t.start()
        time.sleep(2.0)
        later = row(client, scan_id).lease_expires_at
        t.join(30)
        assert later > first  # renewed while the scan was running
        assert row(client, scan_id).status == "completed"

    def test_a_worker_that_was_presumed_dead_cannot_overwrite_its_replacement(self, client, token, project, settings):
        scan_id = enqueue(client, token, project)
        slow, fast = new_executor(settings), new_executor(settings)
        release = threading.Event()
        original = slow._execute

        def blocked(scan_id, root, config):
            release.wait(30)
            return original(scan_id, root, config)  # a perfectly good result - that arrives too late

        slow._execute = blocked  # type: ignore[method-assign]
        assert slow.claim_next() == scan_id
        t = threading.Thread(target=slow.run_claimed, args=(scan_id,))
        t.start()
        time.sleep(0.3)
        set_scan(client, scan_id, lease_expires_at=utcnow() - timedelta(seconds=5))  # its lease lapses (a long GC pause, say)
        assert fast.reap() == (1, 0)
        assert fast.claim_next() == scan_id
        fast.run_claimed(scan_id)
        winner = row(client, scan_id)
        assert winner.status == "completed" and winner.claimed_by == fast.worker_id
        with client.app.state.ctx.db.session() as s:
            count = len(list(s.scalars(select(FindingRecord.id).where(FindingRecord.scan_id == scan_id))))
        release.set()
        t.join(30)
        after = row(client, scan_id)
        assert after.status == "completed" and after.claimed_by == fast.worker_id
        with client.app.state.ctx.db.session() as s:
            assert len(list(s.scalars(select(FindingRecord.id).where(FindingRecord.scan_id == scan_id)))) == count  # not duplicated


class TestCancellation:
    def test_a_cancel_reaches_a_scan_running_in_another_process(self, client, token, project, settings):
        scan_id = enqueue(client, token, project)
        worker = new_executor(settings)

        def until_cancelled(sid, root, config):
            deadline = time.time() + 20
            while time.time() < deadline:
                if sid in worker._cancelled:
                    raise ScanCancelled
                time.sleep(0.05)
            raise AssertionError("the cancellation never reached the worker")

        worker._execute = until_cancelled  # type: ignore[method-assign]
        assert worker.claim_next() == scan_id
        t = threading.Thread(target=worker.run_claimed, args=(scan_id,))
        t.start()
        time.sleep(0.3)
        assert client.post(f"/api/scans/{scan_id}/cancel", headers=auth(token)).status_code == 202  # on the API "replica"
        t.join(30)
        assert not t.is_alive()
        scan = status_of(client, token, scan_id)
        assert scan["status"] == "cancelled"
        assert row(client, scan_id).lease_expires_at is None

    def test_cancelling_a_finished_scan_is_refused(self, client, token, project, settings):
        scan_id = enqueue(client, token, project, CLEAN_APP)
        worker = new_executor(settings)
        worker.claim_next()
        worker.run_claimed(scan_id)
        assert client.post(f"/api/scans/{scan_id}/cancel", headers=auth(token)).status_code == 409


class TestMetrics:
    def test_the_queue_is_visible_from_any_replica(self, client, token, project):
        enqueue(client, token, project)
        enqueue(client, token, project)
        text = client.get("/metrics").text
        depth = [line for line in text.splitlines() if line.startswith("securescan_queue_depth ")]
        oldest = [line for line in text.splitlines() if line.startswith("securescan_queue_oldest_seconds ")]
        assert depth and float(depth[0].split()[1]) == 2.0
        assert oldest and float(oldest[0].split()[1]) > 0


class TestRealWorkerProcess:
    def test_a_separate_process_runs_the_scan(self, client, token, project, settings):
        scan_id = enqueue(client, token, project)
        env = {**os.environ, "SECURESCAN_ENVIRONMENT": "test", "SECURESCAN_DATABASE_URL": settings.database_url,
               "SECURESCAN_DATA_DIR": str(settings.data_dir), "SECURESCAN_SECRET_KEY": settings.secret_key,
               "SECURESCAN_SCAN_EXECUTOR": "external", "SECURESCAN_WORKER_POLL_SECONDS": "0.1",
               "SECURESCAN_LOG_LEVEL": "WARNING", "SECURESCAN_LOG_JSON": "false", "SECURESCAN_SCAN_MODE": "subprocess"}
        proc = subprocess.run([sys.executable, "-m", "securescan_server.worker_main", "--exit-when-idle"], env=env,
                              capture_output=True, text=True, timeout=120)
        assert proc.returncode == 0, proc.stderr[-2000:]
        scan = status_of(client, token, scan_id)
        assert scan["status"] == "completed" and scan["total_findings"] >= 2
        claimed_by = row(client, scan_id).claimed_by
        assert claimed_by and f":{os.getpid()}:" not in claimed_by  # a different process did the work

    def test_the_worker_exits_cleanly_on_an_empty_queue(self, settings):
        env = {**os.environ, "SECURESCAN_ENVIRONMENT": "test", "SECURESCAN_DATABASE_URL": settings.database_url,
               "SECURESCAN_DATA_DIR": str(settings.data_dir), "SECURESCAN_SECRET_KEY": settings.secret_key,
               "SECURESCAN_LOG_LEVEL": "WARNING", "SECURESCAN_LOG_JSON": "false"}
        proc = subprocess.run([sys.executable, "-m", "securescan_server.worker_main", "--exit-when-idle"], env=env,
                              capture_output=True, text=True, timeout=60)
        assert proc.returncode == 0, proc.stderr[-2000:]
