"""Private repositories (access token, sealed at rest, never echoed) and commit statuses posted to the Git host."""

from __future__ import annotations

import json

import pytest

from securescan_server import gitsource, secretbox
from securescan_server.config import Settings
from securescan_server.models import Project, Scan
from securescan_server.notify import Alert
from securescan_server.statuses import decide, parse_remote
from tests.server.conftest import CLEAN_APP, VULN_APP, auth, upload, wait_for_scan
from tests.server.test_notifications import Receiver, make_project

TOKEN = "github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz"
SHA = "a" * 40


@pytest.fixture()
def settings(tmp_path) -> Settings:
    return Settings(
        environment="test", database_url=f"sqlite:///{(tmp_path / 'test.db').as_posix()}", data_dir=tmp_path / "data",
        secret_key="t" * 48, scan_mode="inline", scan_workers=1, log_level="WARNING", log_json=False,
        max_upload_mb=2, max_extracted_mb=5, max_archive_files=200, login_rate_limit=100,
        status_allow_private_hosts=True, status_allow_insecure_http=True, public_base_url="https://scan.example.com",
    )


@pytest.fixture()
def api():
    r = Receiver()
    yield r
    r.close()


def alert(**kw) -> Alert:
    base = dict(project_id="p", project_name="shop", scan_id="s", label="", status="completed", branch="main",
                commit_sha=SHA, url="https://scan.example.com/scans/s", grade="B", previous_grade="A", counts={}, total=3,
                new_count=0, fixed_count=0, owner_email="a@example.com", baseline=False)
    base.update(kw)
    return Alert(**base)


def finding(severity: int) -> dict:
    return {"rule_id": "SS001", "title": "t", "severity": severity, "severity_label": "x", "file": "a.py", "line": 1}


# ---------------------------------------------------------------------------------------------- units
class TestRemote:
    @pytest.mark.parametrize(("url", "provider", "api", "project"), [
        ("https://github.com/acme/widgets", "github", "https://api.github.com", "acme/widgets"),
        ("https://github.com/acme/widgets.git", "github", "https://api.github.com", "acme/widgets"),
        ("https://ghe.corp.example/acme/widgets", "github", "https://ghe.corp.example/api/v3", "acme/widgets"),
        ("https://gitlab.com/acme/widgets", "gitlab", "https://gitlab.com/api/v4", "acme%2Fwidgets"),
        ("https://gitlab.com/group/sub/widgets.git", "gitlab", "https://gitlab.com/api/v4", "group%2Fsub%2Fwidgets"),
    ])
    def test_hosts_map_to_their_api(self, settings, url, provider, api, project):
        remote = parse_remote(url, settings)
        assert (remote.provider, remote.api, remote.project) == (provider, api, project)

    @pytest.mark.parametrize("url", ["git@github.com:acme/widgets.git", "https://github.com/acme", "file:///srv/repo",
                                     "https://github.com/acme/wid gets", "https://github.com/a/b/c", "/srv/repo"])
    def test_anything_else_is_not_reported_to(self, settings, url):
        assert parse_remote(url, settings) is None


class TestDecision:
    def test_the_first_scan_is_a_baseline_and_never_fails(self):
        state, text = decide(alert(baseline=True, total=7), "high")
        assert state == "success" and "Baseline" in text and "7 findings" in text

    def test_new_findings_at_or_above_the_threshold_fail(self):
        a = alert(new_findings=[finding(3), finding(2), finding(4)])
        assert decide(a, "high")[0] == "failure" and "2 new findings at high severity" in decide(a, "high")[1]
        assert decide(a, "critical")[0] == "failure"
        assert decide(alert(new_findings=[finding(2)]), "high")[0] == "success"

    def test_a_failed_scan_is_an_error(self):
        state, text = decide(alert(status="failed", error="git could not fetch the repository", grade=None), "high")
        assert state == "error" and "could not scan" in text

    def test_the_description_fits_the_host_limit(self):
        assert len(decide(alert(status="failed", error="x" * 500, grade=None), "high")[1]) <= 140


class TestSecretBox:
    def test_round_trip_and_wrong_key(self):
        sealed = secretbox.seal("k" * 48, TOKEN)
        assert TOKEN not in sealed and secretbox.unseal("k" * 48, sealed) == TOKEN
        assert secretbox.unseal("other" * 12, sealed) is None
        assert secretbox.unseal("k" * 48, sealed[:-3] + "AAA") is None
        assert secretbox.seal("k" * 48, TOKEN) != sealed  # a random IV: equal tokens do not look equal

    @pytest.mark.parametrize("bad", ["", "short", "has space in it 12345", "line\nbreak12345", "tok\x00en12345", "é" * 12])
    def test_a_token_must_be_one_plain_word(self, bad):
        with pytest.raises(secretbox.SecretBoxError):
            secretbox.seal("k" * 48, bad)


class TestAuthenticatedClone:
    def test_the_token_goes_through_the_environment_only(self, tmp_path, monkeypatch):
        seen: dict = {}

        def fake_run(cmd, env, timeout, on_proc, cwd=None):
            seen["cmd"], seen["env"] = cmd, env
            return 128, f"fatal: Authentication failed for https://x:{TOKEN}@github.com/acme/widgets"

        monkeypatch.setattr(gitsource, "_run", fake_run)
        monkeypatch.setattr(gitsource.shutil, "which", lambda _: "git")
        monkeypatch.setattr(gitsource, "validate_repo_url", lambda url, s: url)
        settings = Settings(environment="test", database_url="sqlite://", secret_key="t" * 48)
        with pytest.raises(gitsource.RepositoryError) as exc:
            gitsource.fetch_repository("https://github.com/acme/widgets", None, tmp_path / "d", settings, token=TOKEN)
        assert TOKEN not in " ".join(seen["cmd"])  # nobody can read it from the process list
        assert TOKEN not in str(exc.value) and "access token" in str(exc.value)
        assert seen["env"]["GIT_CONFIG_COUNT"] == "1"
        assert seen["env"]["GIT_CONFIG_KEY_0"] == "http.https://github.com/.extraHeader"  # scoped to this host
        import base64
        assert base64.b64decode(seen["env"]["GIT_CONFIG_VALUE_0"].split()[-1]) == f"x-access-token:{TOKEN}".encode()

    def test_gitlab_uses_its_own_user_name_and_http_only(self):
        env = gitsource._auth_env("https://gitlab.example.com/g/p", TOKEN)
        import base64
        assert base64.b64decode(env["GIT_CONFIG_VALUE_0"].split()[-1]).startswith(b"oauth2:")
        with pytest.raises(gitsource.RepositoryError):
            gitsource._auth_env("file:///srv/repo", TOKEN)

    def test_no_token_leaves_the_environment_untouched(self, tmp_path, monkeypatch):
        seen: dict = {}

        def fake_run(cmd, env, timeout, on_proc, cwd=None):
            seen["env"] = env
            return 128, "fatal: repository not found"

        monkeypatch.setattr(gitsource, "_run", fake_run)
        monkeypatch.setattr(gitsource.shutil, "which", lambda _: "git")
        monkeypatch.setattr(gitsource, "validate_repo_url", lambda url, s: url)
        settings = Settings(environment="test", database_url="sqlite://", secret_key="t" * 48)
        with pytest.raises(gitsource.RepositoryError) as exc:
            gitsource.fetch_repository("https://github.com/acme/widgets", None, tmp_path / "d", settings)
        assert "GIT_CONFIG_COUNT" not in seen["env"] and "add an access token" in str(exc.value)


# ---------------------------------------------------------------------------------------------- the API
def connect(client, who, pid, **body):
    return client.put(f"/api/projects/{pid}/repository", headers=auth(who),
                      json={"url": "https://github.com/acme/widgets", **body})


class TestRepositoryApi:
    @pytest.fixture(autouse=True)
    def _public_host(self, monkeypatch):
        monkeypatch.setattr("securescan_server.routes.repository.validate_repo_url", lambda url, s: url)

    def test_the_token_is_sealed_and_never_returned(self, client, user_token):
        pid = make_project(client, user_token)
        r = connect(client, user_token, pid, token=TOKEN, report_status=True, status_fail_on="medium")
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["has_token"] and body["report_status"] and body["status_fail_on"] == "medium"
        for response in (r, client.get(f"/api/projects/{pid}/repository", headers=auth(user_token)),
                         client.get(f"/api/projects/{pid}", headers=auth(user_token))):
            assert TOKEN not in response.text
        with client.app.state.ctx.db.session() as s:
            stored = s.get(Project, pid).repo_token
        assert stored and TOKEN not in stored and secretbox.unseal("t" * 48, stored) == TOKEN
        for response in (r, client.get(f"/api/projects/{pid}/repository", headers=auth(user_token))):
            assert stored not in response.text  # not even the ciphertext leaves the server

    def test_omitting_the_token_keeps_it_and_an_empty_one_removes_it(self, client, user_token):
        pid = make_project(client, user_token)
        connect(client, user_token, pid, token=TOKEN)
        assert connect(client, user_token, pid, branch="main").json()["has_token"]
        kept = connect(client, user_token, pid, token="")
        assert not kept.json()["has_token"]

    def test_reporting_needs_a_token_and_a_sane_one(self, client, user_token):
        pid = make_project(client, user_token)
        assert connect(client, user_token, pid, report_status=True).status_code == 422
        assert connect(client, user_token, pid, token="has spaces inside it").status_code == 422
        assert connect(client, user_token, pid, token=TOKEN, report_status=True, status_fail_on="info").status_code == 422

    def test_disconnecting_forgets_the_token(self, client, user_token):
        pid = make_project(client, user_token)
        connect(client, user_token, pid, token=TOKEN, report_status=True)
        assert client.delete(f"/api/projects/{pid}/repository", headers=auth(user_token)).status_code == 204
        with client.app.state.ctx.db.session() as s:
            p = s.get(Project, pid)
            assert p.repo_token is None and p.report_status is False

    def test_only_maintainers_may_change_it(self, client, user_token):
        from tests.server.conftest import register
        pid = make_project(client, user_token)
        other = register(client, "bob@example.com")["access_token"]
        assert connect(client, other, pid, token=TOKEN).status_code == 404


# ---------------------------------------------------------------------------------------------- reporting
def settle(client, token, pid, source):
    scan = wait_for_scan(client, upload(client, pid, auth(token), {"app.py": source})["id"], auth(token))
    assert scan["status"] == "completed"
    client.app.state.ctx.reporter.wait_idle()  # the (upload) scan's own hook has run: later changes cannot race it
    return scan


def as_repository_scan(client, pid, scan_id, *, url="https://github.com/acme/widgets", sha=SHA, token=TOKEN, fail_on="high",
                       report=True):
    """Turn an uploaded scan into a repository scan of a project that reports statuses (no clone needed)."""
    ctx = client.app.state.ctx
    with ctx.db.session() as s:
        p = s.get(Project, pid)
        p.repo_url, p.report_status, p.status_fail_on = url, report, fail_on
        p.repo_token = secretbox.seal(ctx.settings.secret_key, token) if token else None
        scan = s.get(Scan, scan_id)
        scan.source_type, scan.commit_sha, scan.branch = "git", sha, "main"


class TestReporting:
    def test_baseline_then_regression_then_fixed(self, client, user_token, api):
        client.app.state.ctx.settings.status_api_base = f"http://127.0.0.1:{api.server.server_address[1]}"
        reporter = client.app.state.ctx.reporter
        pid = make_project(client, user_token)
        first = settle(client, user_token, pid, CLEAN_APP)
        as_repository_scan(client, pid, first["id"])
        assert reporter.handle(first["id"], "start")
        assert reporter.handle(first["id"], "finish")
        pending, baseline = (json.loads(r["body"]) for r in api.requests)
        assert api.requests[0]["path"] == f"/repos/acme/widgets/statuses/{SHA}"
        assert api.requests[0]["headers"]["Authorization"] == f"Bearer {TOKEN}"
        assert pending["state"] == "pending" and pending["context"] == "securescan"
        assert baseline["state"] == "success" and "Baseline" in baseline["description"]
        assert baseline["target_url"] == f"https://scan.example.com/scans/{first['id']}"

        api.requests.clear()
        second = settle(client, user_token, pid, VULN_APP)
        as_repository_scan(client, pid, second["id"], sha="b" * 40)
        assert reporter.handle(second["id"], "finish")
        failing = json.loads(api.requests[0]["body"])
        assert api.requests[0]["path"].endswith("/statuses/" + "b" * 40)
        assert failing["state"] == "failure" and "new finding" in failing["description"]

        api.requests.clear()
        as_repository_scan(client, pid, second["id"], sha="b" * 40, fail_on="critical")
        reporter.handle(second["id"], "finish")
        critical = json.loads(api.requests[0]["body"])
        assert "critical severity or above" in critical["description"]
        assert critical["state"] == "failure"  # the demo app has a critical command injection

        api.requests.clear()
        third = settle(client, user_token, pid, VULN_APP)  # the same findings again: none of them is new
        as_repository_scan(client, pid, third["id"], sha="c" * 40)
        reporter.handle(third["id"], "finish")
        assert json.loads(api.requests[0]["body"])["state"] == "success"
        assert "No new findings" in json.loads(api.requests[0]["body"])["description"]

    def test_gitlab_shape(self, client, user_token, api):
        client.app.state.ctx.settings.status_api_base = f"http://127.0.0.1:{api.server.server_address[1]}"
        pid = make_project(client, user_token)
        scan = settle(client, user_token, pid, CLEAN_APP)
        as_repository_scan(client, pid, scan["id"], url="https://gitlab.com/acme/widgets")
        assert client.app.state.ctx.reporter.handle(scan["id"], "finish")
        req = api.requests[0]
        assert req["path"] == f"/projects/acme%2Fwidgets/statuses/{SHA}"
        assert req["headers"]["PRIVATE-TOKEN"] == TOKEN and "Authorization" not in req["headers"]
        assert json.loads(req["body"])["state"] == "success" and json.loads(req["body"])["name"] == "securescan"

    def test_a_failed_scan_reports_an_error(self, client, user_token, api):
        client.app.state.ctx.settings.status_api_base = f"http://127.0.0.1:{api.server.server_address[1]}"
        pid = make_project(client, user_token)
        scan = settle(client, user_token, pid, CLEAN_APP)
        as_repository_scan(client, pid, scan["id"])
        with client.app.state.ctx.db.session() as s:
            row = s.get(Scan, scan["id"])
            row.status, row.error = "failed", "the repository requires authentication"
        client.app.state.ctx.reporter.handle(scan["id"], "finish")
        body = json.loads(api.requests[0]["body"])
        assert body["state"] == "error" and "requires authentication" in body["description"]

    @pytest.mark.parametrize(("code", "needle"), [(401, "rejected"), (403, "may not write commit statuses"),
                                                  (404, "not found")])
    def test_a_refusal_is_explained_without_the_token(self, client, user_token, api, code, needle):
        api.status = code
        client.app.state.ctx.settings.status_api_base = f"http://127.0.0.1:{api.server.server_address[1]}"
        pid = make_project(client, user_token)
        scan = settle(client, user_token, pid, CLEAN_APP)
        as_repository_scan(client, pid, scan["id"])
        assert client.app.state.ctx.reporter.handle(scan["id"], "finish") is False
        detail = client.get(f"/api/scans/{scan['id']}", headers=auth(user_token)).json()
        notes = [d["message"] for d in detail["diagnostics"]]
        assert any(needle in n for n in notes) and TOKEN not in json.dumps(detail)

    @pytest.mark.parametrize("variant", ["off", "no-token", "upload", "no-commit", "unsupported", "disabled"])
    def test_nothing_is_posted_when_it_is_not_set_up(self, client, user_token, api, variant):
        ctx = client.app.state.ctx
        ctx.settings.status_api_base = f"http://127.0.0.1:{api.server.server_address[1]}"
        pid = make_project(client, user_token)
        scan = settle(client, user_token, pid, CLEAN_APP)
        as_repository_scan(client, pid, scan["id"], report=variant != "off", token=None if variant == "no-token" else TOKEN,
                           url="https://example.org/just-one" if variant == "unsupported" else "https://github.com/acme/w",
                           sha="" if variant == "no-commit" else SHA)
        if variant == "upload":
            with ctx.db.session() as s:
                s.get(Scan, scan["id"]).source_type = "upload"
        if variant == "disabled":
            ctx.settings.status_enabled = False
            ctx.reporter.scan_finished(scan["id"])
            ctx.reporter.wait_idle()
        else:
            assert ctx.reporter.handle(scan["id"], "finish") is False
        assert api.requests == []

    def test_a_stored_token_that_cannot_be_read_is_explained(self, client, user_token, api):
        ctx = client.app.state.ctx
        ctx.settings.status_api_base = f"http://127.0.0.1:{api.server.server_address[1]}"
        pid = make_project(client, user_token)
        scan = settle(client, user_token, pid, CLEAN_APP)
        as_repository_scan(client, pid, scan["id"])
        ctx.settings.secret_key = "rotated" * 8
        assert ctx.reporter.handle(scan["id"], "finish") is False and api.requests == []
        notes = [d["message"] for d in client.get(f"/api/scans/{scan['id']}", headers=auth(user_token)).json()["diagnostics"]]
        assert any("cannot be read" in n for n in notes)

    def test_the_status_api_is_not_reachable_on_private_addresses_unless_allowed(self, client, user_token, api):
        ctx = client.app.state.ctx
        ctx.settings.status_api_base = f"http://127.0.0.1:{api.server.server_address[1]}"
        ctx.settings.status_allow_private_hosts = False
        pid = make_project(client, user_token)
        scan = settle(client, user_token, pid, CLEAN_APP)
        as_repository_scan(client, pid, scan["id"])
        assert ctx.reporter.handle(scan["id"], "finish") is False and api.requests == []


def test_a_repository_scan_posts_pending_when_the_commit_is_known_and_the_result_when_done(client, user_token, api, monkeypatch):
    """The whole path through the worker, with the clone replaced by a fixed checkout."""
    ctx = client.app.state.ctx
    ctx.settings.status_api_base = f"http://127.0.0.1:{api.server.server_address[1]}"

    def fake_fetch(url, branch, dest, settings, *, on_proc=None, token=None):
        assert token == TOKEN  # the worker unsealed the stored token for the clone
        dest.mkdir(parents=True, exist_ok=True)
        (dest / "app.py").write_text(CLEAN_APP, encoding="utf-8")
        return SHA, "main"

    monkeypatch.setattr("securescan_server.worker.fetch_repository", fake_fetch)
    pid = make_project(client, user_token)
    with ctx.db.session() as s:
        p = s.get(Project, pid)
        p.repo_url, p.report_status, p.status_fail_on = "https://github.com/acme/widgets", True, "high"
        p.repo_token = secretbox.seal(ctx.settings.secret_key, TOKEN)
    started = client.post(f"/api/projects/{pid}/scans/repository", headers=auth(user_token))
    assert started.status_code == 202, started.text
    scan = wait_for_scan(client, started.json()["id"], auth(user_token))
    ctx.reporter.wait_idle()
    assert scan["status"] == "completed" and scan["commit_sha"] == SHA
    states = [json.loads(r["body"])["state"] for r in api.requests]
    assert states == ["pending", "success"]
    assert {r["path"] for r in api.requests} == {f"/repos/acme/widgets/statuses/{SHA}"}


def test_gitlab_uses_its_own_state_names(client, user_token, api):
    client.app.state.ctx.settings.status_api_base = f"http://127.0.0.1:{api.server.server_address[1]}"
    pid = make_project(client, user_token)
    first = settle(client, user_token, pid, CLEAN_APP)
    second = settle(client, user_token, pid, VULN_APP)
    as_repository_scan(client, pid, first["id"], url="https://gitlab.com/acme/widgets")
    as_repository_scan(client, pid, second["id"], url="https://gitlab.com/acme/widgets", sha="d" * 40)
    client.app.state.ctx.reporter.handle(second["id"], "finish")
    assert json.loads(api.requests[0]["body"])["state"] == "failed"  # GitLab has no "failure"
    client.app.state.ctx.reporter.handle(second["id"], "start")
    assert json.loads(api.requests[1]["body"])["state"] == "pending"


def test_a_token_that_cannot_be_decrypted_fails_the_scan_with_an_explanation(client, user_token, monkeypatch):
    ctx = client.app.state.ctx
    monkeypatch.setattr("securescan_server.worker.fetch_repository", lambda *a, **k: pytest.fail("must not clone"))
    pid = make_project(client, user_token)
    with ctx.db.session() as s:
        p = s.get(Project, pid)
        p.repo_url = "https://github.com/acme/widgets"
        p.repo_token = secretbox.seal(ctx.settings.secret_key, TOKEN)
    ctx.settings.secret_key = "rotated" * 8
    started = client.post(f"/api/projects/{pid}/scans/repository", headers=auth(user_token))
    scan = wait_for_scan(client, started.json()["id"], auth(user_token))
    assert scan["status"] == "failed" and "cannot be read" in scan["error"] and TOKEN not in json.dumps(scan)
