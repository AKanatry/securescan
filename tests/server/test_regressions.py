"""Regression tests for incomplete rescans, concurrent scan admission, dev-secret sharing, and security hardening."""

from __future__ import annotations

import threading
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import select

from securescan_server import gitsource, secretbox
from securescan_server.config import Settings
from securescan_server.db import Database
from securescan_server.main import create_app
from securescan_server.models import FindingState, Project, Scan, TriageEvent
from securescan_server.service import incomplete_analysis, ingest_result
from securescan_server.statuses import StatusReporter
from securescan_server.worker import ScanExecutor
from tests.server.conftest import CLEAN_APP, VULN_APP, auth, make_zip, register, upload, wait_for_scan

CMD_INJ_APP = """\
import os
from flask import Flask, request

app = Flask(__name__)


@app.route("/")
def route():
    os.system(request.args["cmd"])
    return "ok"
"""

WEAK_HASH_HELPER = """\
import hashlib


def digest(data):
    return hashlib.md5(data).hexdigest()
"""

CLEAN_HELPER = """\
import hashlib


def digest(data):
    return hashlib.sha256(data).hexdigest()
"""


def _settings(tmp_path: Path, **overrides: object) -> Settings:
    return Settings(
        _env_file=None,
        environment=str(overrides.pop("environment", "test")),
        database_url=f"sqlite:///{(tmp_path / 'reg.db').as_posix()}",
        data_dir=tmp_path / "data",
        secret_key=str(overrides.pop("secret_key", "r" * 48)),
        scan_mode="inline",
        scan_workers=1,
        log_level="WARNING",
        log_json=False,
        login_rate_limit=500,
        **overrides,
    )


class TestIncompleteRescanLifecycle:
    def test_unparsable_rescan_keeps_skipped_file_findings_open_and_marks_clean_fixes(self, client, user_token, project):
        h = auth(user_token)
        pid = project["id"]

        # 1. Baseline scan: vulnerable app.py (SS002) and helper.py (SS020)
        s1 = upload(client, pid, h, {"app.py": CMD_INJ_APP, "helper.py": WEAK_HASH_HELPER}, label="baseline")
        d1 = wait_for_scan(client, s1["id"], h)
        assert d1["status"] == "completed" and d1["incomplete"] is False
        assert d1["total_findings"] == 2

        # 2. Rescan: app.py has a syntax error (skipped), while helper.py is genuinely fixed
        s2 = upload(client, pid, h, {"app.py": "def route(:\n", "helper.py": CLEAN_HELPER}, label="broken-app")
        d2 = wait_for_scan(client, s2["id"], h)
        assert d2["status"] == "completed"
        assert d2["incomplete"] is True
        assert d2["stats"]["files_skipped"] == 1
        assert any(diag["file"] == "app.py" for diag in d2["diagnostics"])
        # helper.py was analyzed cleanly so SS020 is fixed; app.py could not be analyzed so SS002 stays open
        assert d2["fixed_count"] == 1
        fixed_after_s2 = client.get(f"/api/projects/{pid}/fixed", headers=h).json()
        assert [item["rule_id"] for item in fixed_after_s2] == ["SS020"]

        # 3. Rescan: syntax error resolved, but command injection is still present -> not "new", still open
        s3 = upload(client, pid, h, {"app.py": CMD_INJ_APP, "helper.py": CLEAN_HELPER}, label="still-vuln")
        d3 = wait_for_scan(client, s3["id"], h)
        assert d3["status"] == "completed" and d3["incomplete"] is False
        assert d3["total_findings"] == 1
        assert d3["new_count"] == 0 and d3["fixed_count"] == 0

        # 4. Rescan: app.py is genuinely fixed -> SS002 is now marked fixed
        s4 = upload(client, pid, h, {"app.py": CLEAN_APP, "helper.py": CLEAN_HELPER}, label="repaired")
        d4 = wait_for_scan(client, s4["id"], h)
        assert d4["status"] == "completed" and d4["incomplete"] is False
        assert d4["total_findings"] == 0 and d4["fixed_count"] == 1
        fixed_after_s4 = client.get(f"/api/projects/{pid}/fixed", headers=h).json()
        assert {item["rule_id"] for item in fixed_after_s4} == {"SS002", "SS020"}

    def test_cross_file_template_finding_preserved_when_caller_file_fails_and_confirmed_history_accurate(
        self, client, user_token, project
    ):
        h = auth(user_token)
        pid = project["id"]
        app_py = (
            "from flask import Flask, request, render_template\n"
            "app = Flask(__name__)\n\n"
            "@app.route('/p')\n"
            "def view():\n"
            "    return render_template('page.html', body=request.args['b'])\n"
        )
        tpl = "<div>{{ body|safe }}</div>\n"

        s1 = upload(client, pid, h, {"app.py": app_py, "templates/page.html": tpl})
        wait_for_scan(client, s1["id"], h)
        items = client.get(f"/api/scans/{s1['id']}/findings", headers=h, params={"rule": "SS006"}).json()["items"]
        assert len(items) == 1
        # Mark it confirmed so we also verify the auto-fix triage event records from_status='confirmed'
        assert client.post(
            f"/api/findings/{items[0]['id']}/triage", headers=h, json={"status": "confirmed", "note": "verified"}
        ).status_code == 200

        # Break app.py while leaving templates/page.html intact: SS006's trace passes through app.py
        s2 = upload(client, pid, h, {"app.py": "def view(:\n", "templates/page.html": tpl})
        d2 = wait_for_scan(client, s2["id"], h)
        assert d2["incomplete"] is True and d2["fixed_count"] == 0
        assert client.get(f"/api/projects/{pid}/fixed", headers=h).json() == []

        # Fix the template vulnerability cleanly
        s3 = upload(client, pid, h, {"app.py": CLEAN_APP, "templates/page.html": "<div>{{ body }}</div>\n"})
        d3 = wait_for_scan(client, s3["id"], h)
        assert d3["incomplete"] is False and d3["fixed_count"] == 1
        fixed = client.get(f"/api/projects/{pid}/fixed", headers=h).json()
        assert [f["rule_id"] for f in fixed] == ["SS006"]

        with client.app.state.ctx.db.session() as db:
            events = list(
                db.scalars(
                    select(TriageEvent)
                    .where(TriageEvent.project_id == pid, TriageEvent.to_status == "fixed")
                )
            )
            assert len(events) == 1 and events[0].from_status == "confirmed"

    def test_globally_incomplete_scan_preserves_all_open_findings(self, client, user_token, project):
        h = auth(user_token)
        pid = project["id"]
        s1 = upload(client, pid, h, {"app.py": CMD_INJ_APP})
        wait_for_scan(client, s1["id"], h)

        with client.app.state.ctx.db.session() as db:
            scan = Scan(project_id=pid, status="running", source_type="upload", label="aborted-detectors")
            db.add(scan)
            db.flush()
            ingest_result(
                db,
                scan,
                {
                    "findings": [],
                    "diagnostics": [
                        {"file": "", "level": "warning", "message": "pattern detectors aborted: expression nesting too deep"}
                    ],
                    "stats": {"files_scanned": 1, "files_skipped": 0},
                },
            )
            scan.status = "completed"
            assert scan.fixed_count == 0
            states = list(db.scalars(select(FindingState).where(FindingState.project_id == pid)))
            assert states and all(st.status == "open" for st in states)

    def test_commit_status_diagnostic_does_not_mark_scan_incomplete(self):
        globally, files = incomplete_analysis(
            [{"file": "", "level": "warning", "message": "commit status not reported: the token was rejected"}],
            {"files_scanned": 2, "files_skipped": 0},
        )
        assert globally is False and files == set()


class TestScanAdmissionLimits:
    def test_upload_enforces_active_scan_limit_before_extraction(self, tmp_path):
        settings = _settings(tmp_path, scan_executor="external", max_active_scans_per_project=1)
        with TestClient(create_app(settings)) as client:
            register(client, "admin@example.com")
            headers = auth(register(client, "owner@example.com")["access_token"])
            pid = client.post("/api/projects", headers=headers, json={"name": "queue-limit"}).json()["id"]
            archive = make_zip({"app.py": "x = 1\n"})

            first = client.post(f"/api/projects/{pid}/scans", headers=headers, files={"file": ("a.zip", archive)})
            assert first.status_code == 202, first.text

            with patch("securescan_server.routes.projects.extract_zip") as extract_spy:
                second = client.post(f"/api/projects/{pid}/scans", headers=headers, files={"file": ("b.zip", archive)})
            assert second.status_code == 429
            assert second.headers.get("retry-after") == "30"
            extract_spy.assert_not_called()

            # Repository scan shares the same active-scan limit
            with patch("securescan_server.routes.repository.validate_repo_url", side_effect=lambda url, _: url):
                put = client.put(
                    f"/api/projects/{pid}/repository", headers=headers, json={"url": "https://example.com/demo.git"}
                )
            assert put.status_code == 200
            repo_scan = client.post(f"/api/projects/{pid}/scans/repository", headers=headers, json={})
            assert repo_scan.status_code == 429

            scans = client.get(f"/api/projects/{pid}/scans", headers=headers).json()
            assert scans["total"] == 1
            assert [p.name for p in settings.sources_dir.iterdir()] == [first.json()["id"]]

    def test_concurrent_mixed_submissions_respect_active_scan_limit(self, tmp_path):
        limit = 2
        settings = _settings(tmp_path, scan_executor="external", max_active_scans_per_project=limit)
        with TestClient(create_app(settings)) as client:
            register(client, "admin@example.com")
            headers = auth(register(client, "owner@example.com")["access_token"])
            pid = client.post("/api/projects", headers=headers, json={"name": "concurrent-limit"}).json()["id"]
            with patch("securescan_server.routes.repository.validate_repo_url", side_effect=lambda url, _: url):
                assert client.put(
                    f"/api/projects/{pid}/repository", headers=headers, json={"url": "https://example.com/demo.git"}
                ).status_code == 200

            archive = make_zip({"app.py": "x = 1\n"})
            workers = 8
            gate = threading.Barrier(workers)
            results: list[tuple[str, int, str | None]] = []
            lock = threading.Lock()

            def submit(idx: int) -> None:
                gate.wait()
                if idx % 2 == 0:
                    resp = client.post(
                        f"/api/projects/{pid}/scans", headers=headers, files={"file": (f"u{idx}.zip", archive)}
                    )
                    kind = "upload"
                else:
                    resp = client.post(f"/api/projects/{pid}/scans/repository", headers=headers, json={})
                    kind = "git"
                scan_id = resp.json().get("id") if resp.status_code == 202 else None
                with lock:
                    results.append((kind, resp.status_code, scan_id))

            threads = [threading.Thread(target=submit, args=(i,)) for i in range(workers)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=30)
            assert all(not t.is_alive() for t in threads)

            accepted = [r for r in results if r[1] == 202]
            rejected = [r for r in results if r[1] == 429]
            assert len(accepted) == limit, results
            assert len(rejected) == workers - limit, results

            # Only admitted upload scans may leave directories in sources_dir
            admitted_upload_ids = sorted(scan_id for kind, _, scan_id in accepted if kind == "upload" and scan_id)
            actual_source_dirs = sorted(p.name for p in settings.sources_dir.iterdir())
            assert actual_source_dirs == admitted_upload_ids

            scans = client.get(f"/api/projects/{pid}/scans", headers=headers).json()
            assert scans["total"] == limit

    def test_concurrent_uploads_respect_daily_scan_quota(self, tmp_path):
        settings = _settings(
            tmp_path, scan_executor="external", quota_max_scans_per_day=2, max_active_scans_per_project=10
        )
        with TestClient(create_app(settings)) as client:
            register(client, "admin@example.com")
            headers = auth(register(client, "owner@example.com")["access_token"])
            pid = client.post("/api/projects", headers=headers, json={"name": "daily-quota"}).json()["id"]
            archive = make_zip({"app.py": "x = 1\n"})
            workers = 6
            gate = threading.Barrier(workers)
            codes: list[int] = []
            lock = threading.Lock()

            def submit() -> None:
                gate.wait()
                resp = client.post(f"/api/projects/{pid}/scans", headers=headers, files={"file": ("u.zip", archive)})
                with lock:
                    codes.append(resp.status_code)

            threads = [threading.Thread(target=submit) for _ in range(workers)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=30)
            assert codes.count(202) == 2 and codes.count(429) == workers - 2


class TestGeneratedDevSecretSharing:
    def test_generated_dev_secret_encrypts_repo_tokens_and_survives_restart(self, tmp_path):
        token_value = "ghp_DevSecretTestToken1234567890"
        s1 = _settings(tmp_path, environment="development", secret_key="", scan_executor="external")

        with TestClient(create_app(s1)) as client1:
            key_file = s1.data_dir / ".dev_secret"
            assert key_file.is_file()
            generated_key = key_file.read_text(encoding="utf-8").strip()
            assert generated_key and s1.secret_key == generated_key

            reg = register(client1, "dev@example.com")
            headers = auth(reg["access_token"])
            pid = client1.post("/api/projects", headers=headers, json={"name": "private-repo"}).json()["id"]

            with patch("securescan_server.routes.repository.validate_repo_url", side_effect=lambda url, _: url):
                put = client1.put(
                    f"/api/projects/{pid}/repository",
                    headers=headers,
                    json={"url": "https://github.com/org/private.git", "token": token_value, "report_status": True},
                )
            assert put.status_code == 200, put.text
            assert put.json()["has_token"] is True and put.json()["report_status"] is True

        # Simulated restart with a fresh Settings object and empty secret_key -> must reuse .dev_secret
        s2 = _settings(tmp_path, environment="development", secret_key="", scan_executor="external")
        with TestClient(create_app(s2)) as client2:
            assert s2.secret_key == generated_key
            # JWT minted before restart remains valid
            assert client2.get("/api/auth/me", headers=headers).status_code == 200

            with client2.app.state.ctx.db.session() as db:
                proj = db.get(Project, pid)
                assert proj is not None and proj.repo_token is not None
                assert secretbox.unseal(s2.secret_key, proj.repo_token) == token_value

        # Separate worker / status reporter process starting with empty secret_key also resolves .dev_secret
        worker_settings = _settings(tmp_path, environment="development", secret_key="", scan_executor="external")
        worker_db = Database(worker_settings.database_url)
        executor = ScanExecutor(worker_db, worker_settings)
        reporter = StatusReporter(worker_db, worker_settings)
        try:
            with worker_db.session() as db:
                proj = db.get(Project, pid)
                assert proj is not None and proj.repo_token is not None
                assert secretbox.unseal(executor.settings.ensure_secret(), proj.repo_token) == token_value
                assert secretbox.unseal(reporter.settings.ensure_secret(), proj.repo_token) == token_value
        finally:
            executor.shutdown()
            reporter.shutdown()
            worker_db.dispose()


class TestAuditHardening:
    def test_gitlab_oauth2_basic_auth_is_scrubbed(self):
        token = "glpat-" + "SecretToken987654321"
        env = gitsource._auth_env("https://gitlab.example.com/group/repo.git", token)
        header = env["GIT_CONFIG_VALUE_0"]
        scrubbed = gitsource._scrub(f"failed with {header} and {token}", token)
        assert token not in scrubbed
        assert header.split()[-1] not in scrubbed

    def test_csv_export_neutralises_formula_in_filename_and_title(self, client, user_token, project):
        h = auth(user_token)
        scan = upload(client, project["id"], h, {"=cmd.py": VULN_APP})
        wait_for_scan(client, scan["id"], h)
        csv_text = client.get(f"/api/scans/{scan['id']}/export", headers=h, params={"format": "csv"}).text
        assert "',=cmd.py" not in csv_text
        assert "'=cmd.py" in csv_text

    def test_patch_project_rejects_blank_name(self, client, user_token, project):
        h = auth(user_token)
        r = client.patch(f"/api/projects/{project['id']}", headers=h, json={"name": "   "})
        assert r.status_code == 422
