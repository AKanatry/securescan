"""Git repositories: URL/branch validation, hardened cloning, the repository API and push webhooks."""

from __future__ import annotations

import hashlib
import hmac
import json
import shutil
import socket
import subprocess
from pathlib import Path

import pytest

from securescan_server.config import Settings
from securescan_server.gitsource import RepositoryError, fetch_repository, validate_branch, validate_repo_url
from securescan_server.models import Scan
from tests.server.conftest import CLEAN_APP, VULN_APP, auth, register, wait_for_scan

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


def git(repo: Path, *args: str) -> str:
    env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@example.com", "PATH": __import__("os").environ["PATH"],
           "SystemRoot": __import__("os").environ.get("SystemRoot", ""), "HOME": str(repo.parent)}
    out = subprocess.run(["git", "-c", "init.defaultBranch=main", "-c", "commit.gpgsign=false", *args], cwd=repo,
                         env=env, capture_output=True, text=True, check=True)
    return out.stdout.strip()


@pytest.fixture()
def repo(tmp_path: Path) -> Path:
    path = tmp_path / "remote"
    path.mkdir()
    git(path, "init")
    (path / "app.py").write_text(VULN_APP, encoding="utf-8")
    (path / "templates").mkdir()
    (path / "templates" / "page.html").write_text("{{ body|safe }}", encoding="utf-8")
    (path / "README.md").write_text("# readme", encoding="utf-8")
    (path / "node_modules").mkdir()
    (path / "node_modules" / "dep.py").write_text("x = 1\n", encoding="utf-8")
    git(path, "add", "-A")
    git(path, "commit", "-m", "first")
    return path


@pytest.fixture()
def settings(tmp_path: Path) -> Settings:
    return Settings(
        environment="test", database_url=f"sqlite:///{(tmp_path / 'test.db').as_posix()}", data_dir=tmp_path / "data",
        secret_key="t" * 48,
        scan_mode="inline", scan_workers=1, log_level="WARNING", log_json=False, metrics_enabled=True,
        max_upload_mb=2, max_extracted_mb=5, max_archive_files=200, login_rate_limit=100,
        git_allow_local_paths=True, max_active_scans_per_project=3, webhook_rate_limit=100,
    )


def strict(**kw) -> Settings:
    return Settings(environment="test", database_url="sqlite://", secret_key="t" * 48, **kw)


@pytest.fixture()
def dns(monkeypatch):
    """Resolve hostnames from a table instead of the network."""
    table: dict[str, list[str]] = {"github.com": ["140.82.112.3"], "internal.example": ["10.1.2.3"],
                                   "mixed.example": ["140.82.112.3", "192.168.0.9"], "v6.example": ["2606:4700::1111"],
                                   "mapped.example": ["::ffff:127.0.0.1"]}

    def fake(host, port, *a, **k):
        if host not in table:
            try:
                socket.inet_pton(socket.AF_INET, host)
                return [(2, 1, 6, "", (host, port))]
            except OSError:
                pass
            try:
                socket.inet_pton(socket.AF_INET6, host)
                return [(23, 1, 6, "", (host, port, 0, 0))]
            except OSError:
                raise socket.gaierror("no such host") from None
        return [(2, 1, 6, "", (ip, port)) for ip in table[host]]

    monkeypatch.setattr("securescan_server.netguard.socket.getaddrinfo", fake)
    return table


class TestUrlValidation:
    def test_public_https_is_accepted(self, dns):
        assert validate_repo_url("https://github.com/org/repo.git", strict()) == "https://github.com/org/repo.git"
        assert validate_repo_url("https://v6.example/org/repo", strict())

    @pytest.mark.parametrize("url", [
        "http://github.com/org/repo", "git://github.com/org/repo", "ssh://git@github.com/org/repo",
        "git@github.com:org/repo.git", "file:///etc", "/etc", "ftp://github.com/x", "javascript:alert(1)",
        "https://user:pw@github.com/org/repo", "https://user@github.com/org/repo", "https://github.com/a b",
        "https://github.com/org/repo#frag", "--upload-pack=touch /tmp/x", "-oProxyCommand=id",
        "https://github.com/x\nHost: evil", "https://github.com:notaport/x", "https:///nohost", "",
        "https://github.com/" + "a" * 600,
    ])
    def test_unsafe_or_unsupported_urls_are_refused(self, url, dns):
        with pytest.raises(RepositoryError):
            validate_repo_url(url, strict())

    @pytest.mark.parametrize("url", [
        "https://localhost/x", "https://127.0.0.1/x", "https://10.0.0.5/x", "https://192.168.1.1/x",
        "https://172.16.0.1/x", "https://169.254.169.254/latest/meta-data", "https://[::1]/x", "https://0.0.0.0/x",
        "https://100.64.0.1/x", "https://internal.example/x", "https://mixed.example/x", "https://mapped.example/x",
        "https://does-not-exist.example/x",
    ])
    def test_hosts_that_are_not_public_are_refused(self, url, dns):
        with pytest.raises(RepositoryError):
            validate_repo_url(url, strict())

    @pytest.mark.parametrize("host", ["2130706433", "0x7f000001", "0x7f.0.0.1", "127.1", "0177.0.0.1", "017700000001", "0"])
    def test_unusual_spellings_of_an_ip_address_are_refused_whatever_the_resolver_does(self, host, monkeypatch):
        # a resolver that expands these (glibc does) must not be able to smuggle loopback past the check
        monkeypatch.setattr("securescan_server.netguard.socket.getaddrinfo",
                            lambda h, p, *a, **k: [(2, 1, 6, "", ("93.184.216.34", p))])
        with pytest.raises(RepositoryError, match="canonical form"):
            validate_repo_url(f"https://{host}/x", strict())

    def test_canonical_public_ip_literal_is_fine(self, monkeypatch):
        monkeypatch.setattr("securescan_server.netguard.socket.getaddrinfo",
                            lambda h, p, *a, **k: [(2, 1, 6, "", (h, p))])
        assert validate_repo_url("https://93.184.216.34/x", strict())

    def test_private_hosts_can_be_allowed_explicitly(self, dns):
        assert validate_repo_url("https://internal.example/x", strict(git_allow_private_hosts=True))

    def test_plain_http_is_opt_in(self, dns):
        assert validate_repo_url("http://github.com/x", strict(git_allow_insecure_http=True))

    def test_allow_list(self, dns):
        s = strict(git_allowed_hosts=["github.com"])
        assert validate_repo_url("https://github.com/x", s)
        with pytest.raises(RepositoryError):
            validate_repo_url("https://v6.example/x", s)

    def test_local_paths_need_the_setting(self, repo, dns):
        with pytest.raises(RepositoryError):
            validate_repo_url(str(repo), strict())
        assert validate_repo_url(str(repo), strict(git_allow_local_paths=True)) == str(repo)
        with pytest.raises(RepositoryError):
            validate_repo_url(str(repo.parent), strict(git_allow_local_paths=True))  # not a repository


class TestBranch:
    @pytest.mark.parametrize("name", ["main", "feature/login-2", "release-1.2", "v1.0.0"])
    def test_accepted(self, name):
        assert validate_branch(name) == name

    @pytest.mark.parametrize("name", ["", "-x", "--upload-pack=x", "a..b", "a b", "a//b", "x.lock", "x/", "a;b", "a\nb",
                                      "$(id)", "a" * 101, ".hidden"])
    def test_rejected(self, name):
        with pytest.raises(RepositoryError):
            validate_branch(name)


class TestFetch:
    def test_copies_only_analysable_files_and_reports_the_commit(self, repo, settings, tmp_path):
        dest = tmp_path / "out"
        sha, branch = fetch_repository(str(repo), None, dest, settings)
        assert sha == git(repo, "rev-parse", "HEAD") and branch == "main"
        names = sorted(p.relative_to(dest).as_posix() for p in dest.rglob("*") if p.is_file())
        assert names == ["app.py", "templates/page.html"]  # no README, no node_modules, no .git

    def test_named_branch(self, repo, settings, tmp_path):
        git(repo, "checkout", "-b", "dev")
        (repo / "dev_only.py").write_text("y = 2\n", encoding="utf-8")
        git(repo, "add", "-A")
        git(repo, "commit", "-m", "dev")
        git(repo, "checkout", "main")
        sha, branch = fetch_repository(str(repo), "dev", tmp_path / "out", settings)
        assert branch == "dev" and (tmp_path / "out" / "dev_only.py").exists()
        assert sha == git(repo, "rev-parse", "dev")

    def test_unknown_branch(self, repo, settings, tmp_path):
        with pytest.raises(RepositoryError, match="branch"):
            fetch_repository(str(repo), "nope", tmp_path / "out", settings)

    def test_invalid_branch_never_reaches_git(self, repo, settings, tmp_path):
        with pytest.raises(RepositoryError):
            fetch_repository(str(repo), "--upload-pack=touch pwned", tmp_path / "out", settings)
        assert not (tmp_path / "pwned").exists() and not Path("pwned").exists()

    def test_not_a_repository(self, tmp_path, settings):
        (tmp_path / "empty").mkdir()
        with pytest.raises(RepositoryError):
            fetch_repository(str(tmp_path / "empty"), None, tmp_path / "out", settings)

    def test_file_count_limit(self, repo, settings, tmp_path):
        for i in range(5):
            (repo / f"m{i}.py").write_text("x = 1\n", encoding="utf-8")
        git(repo, "add", "-A")
        git(repo, "commit", "-m", "more")
        small = settings.model_copy(update={"max_archive_files": 3})
        with pytest.raises(RepositoryError, match="more than 3"):
            fetch_repository(str(repo), None, tmp_path / "out", small)

    def test_size_limit(self, repo, settings, tmp_path):
        (repo / "big.py").write_text("#" + "x" * 2_000_000 + "\n", encoding="utf-8")
        git(repo, "add", "-A")
        git(repo, "commit", "-m", "big")
        small = settings.model_copy(update={"max_extracted_mb": 1})
        with pytest.raises(RepositoryError, match="size limit"):
            fetch_repository(str(repo), None, tmp_path / "out", small)

    def test_repository_without_analysable_files(self, tmp_path, settings):
        path = tmp_path / "docs"
        path.mkdir()
        git(path, "init")
        (path / "a.md").write_text("x", encoding="utf-8")
        git(path, "add", "-A")
        git(path, "commit", "-m", "docs")
        with pytest.raises(RepositoryError, match="no analysable files"):
            fetch_repository(str(path), None, tmp_path / "out", settings)

    def test_disabled(self, repo, settings, tmp_path):
        with pytest.raises(RepositoryError, match="disabled"):
            fetch_repository(str(repo), None, tmp_path / "out", settings.model_copy(update={"git_enabled": False}))

    def test_clone_hooks_and_config_of_the_remote_do_not_run(self, repo, settings, tmp_path):
        hook = repo / ".git" / "hooks" / "post-checkout"
        hook.write_text(f"#!/bin/sh\ntouch '{tmp_path / 'hook-ran'}'\n", encoding="utf-8")
        hook.chmod(0o755)
        fetch_repository(str(repo), None, tmp_path / "out", settings)
        assert not (tmp_path / "hook-ran").exists()

    def test_symlinks_are_not_followed(self, repo, settings, tmp_path):
        outside = tmp_path / "secret.py"
        outside.write_text("TOKEN = 1\n", encoding="utf-8")
        try:
            (repo / "link.py").symlink_to(outside)
        except (OSError, NotImplementedError):
            pytest.skip("symlinks cannot be created here")
        git(repo, "add", "-A")
        git(repo, "commit", "-m", "link")
        fetch_repository(str(repo), None, tmp_path / "out", settings)
        copied = tmp_path / "out" / "link.py"
        assert not copied.exists() or copied.read_text(encoding="utf-8") != "TOKEN = 1\n"


def project_id(client, token, name="demo") -> str:
    r = client.post("/api/projects", headers=auth(token), json={"name": name})
    assert r.status_code == 201, r.text
    return r.json()["id"]


class TestRepositoryApi:
    def test_connect_scan_and_inspect(self, client, user_token, repo):
        h = auth(user_token)
        pid = project_id(client, user_token)
        r = client.put(f"/api/projects/{pid}/repository", headers=h, json={"url": str(repo), "branch": "main"})
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["configured"] and body["webhook_path"] == f"/api/webhooks/{pid}" and len(body["webhook_secret"]) >= 40
        # the secret is shown once
        again = client.get(f"/api/projects/{pid}/repository", headers=h).json()
        assert again["configured"] and again["webhook_secret"] is None
        assert client.put(f"/api/projects/{pid}/repository", headers=h, json={"url": str(repo)}).json()["webhook_secret"] is None
        # the project exposes the repository
        assert client.get(f"/api/projects/{pid}", headers=h).json()["repo_url"] == str(repo)

        r = client.post(f"/api/projects/{pid}/scans/repository", headers=h, json={})
        assert r.status_code == 202, r.text
        scan = wait_for_scan(client, r.json()["id"], h)
        assert scan["status"] == "completed", scan
        assert scan["source_type"] == "git" and scan["branch"] == "main"
        assert scan["commit_sha"] == git(repo, "rev-parse", "HEAD")
        findings = client.get(f"/api/scans/{scan['id']}/findings", headers=h).json()
        assert {i["rule_id"] for i in findings["items"]} >= {"SS001", "SS002"}
        files = client.get(f"/api/scans/{scan['id']}/files", headers=h).json()
        assert "README.md" not in json.dumps(files)

    def test_rotating_the_secret_invalidates_the_old_one(self, client, user_token, repo):
        h = auth(user_token)
        pid = project_id(client, user_token)
        old = client.put(f"/api/projects/{pid}/repository", headers=h, json={"url": str(repo)}).json()["webhook_secret"]
        new = client.post(f"/api/projects/{pid}/repository/webhook-secret", headers=h).json()["webhook_secret"]
        assert new and new != old
        assert deliver(client, pid, {"ref": "refs/heads/main"}, old).status_code == 401

    def test_disconnect(self, client, user_token, repo):
        h = auth(user_token)
        pid = project_id(client, user_token)
        secret = client.put(f"/api/projects/{pid}/repository", headers=h, json={"url": str(repo)}).json()["webhook_secret"]
        assert client.delete(f"/api/projects/{pid}/repository", headers=h).status_code == 204
        assert client.get(f"/api/projects/{pid}/repository", headers=h).json() == {
            "configured": False, "url": None, "branch": None, "webhook_path": None, "webhook_url": None,
            "webhook_secret": None, "has_token": False, "report_status": False, "status_fail_on": "high"}
        assert deliver(client, pid, {"ref": "refs/heads/main"}, secret).status_code == 404
        assert client.post(f"/api/projects/{pid}/scans/repository", headers=h, json={}).status_code == 409

    @pytest.mark.parametrize("url,branch", [("http://example.com/x", None), ("https://u:p@github.com/x", None),
                                           ("not a url", None), (None, "-bad")])
    def test_invalid_input_is_a_422(self, client, user_token, repo, url, branch):
        h = auth(user_token)
        pid = project_id(client, user_token)
        r = client.put(f"/api/projects/{pid}/repository", headers=h, json={"url": url or str(repo), "branch": branch})
        assert r.status_code == 422, r.text

    def test_other_users_cannot_touch_it(self, client, user_token, repo):
        pid = project_id(client, user_token)
        other = register(client, "bob@example.com")["access_token"]
        hb = auth(other)
        assert client.put(f"/api/projects/{pid}/repository", headers=hb, json={"url": str(repo)}).status_code == 404
        assert client.get(f"/api/projects/{pid}/repository", headers=hb).status_code == 404
        assert client.post(f"/api/projects/{pid}/scans/repository", headers=hb, json={}).status_code == 404
        assert client.post(f"/api/projects/{pid}/repository/webhook-secret", headers=hb).status_code == 404

    def test_authentication_is_required(self, client, user_token):
        pid = project_id(client, user_token)
        assert client.put(f"/api/projects/{pid}/repository", json={"url": "https://github.com/x"}).status_code == 401

    def test_a_scan_of_a_vanished_repository_fails_with_a_message(self, client, user_token, repo):
        h = auth(user_token)
        pid = project_id(client, user_token)
        client.put(f"/api/projects/{pid}/repository", headers=h, json={"url": str(repo)})
        shutil.rmtree(repo, onerror=lambda f, p, e: (Path(p).chmod(0o700), f(p)))
        scan = wait_for_scan(client, client.post(f"/api/projects/{pid}/scans/repository", headers=h, json={}).json()["id"], h)
        assert scan["status"] == "failed" and scan["error"]

    def test_queue_cap(self, client, user_token, repo):
        h = auth(user_token)
        pid = project_id(client, user_token)
        client.put(f"/api/projects/{pid}/repository", headers=h, json={"url": str(repo)})
        db = client.app.state.ctx.db
        with db.session() as s:
            for _ in range(3):
                s.add(Scan(project_id=pid, status="running", source_type="git"))
        r = client.post(f"/api/projects/{pid}/scans/repository", headers=h, json={})
        assert r.status_code == 429 and r.headers["retry-after"]


def sign(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def deliver(client, pid, payload, secret, event="push", gitlab=False, raw: bytes | None = None, signature: str | None = None):
    body = raw if raw is not None else json.dumps(payload).encode()
    headers = {"Content-Type": "application/json"}
    if gitlab:
        headers.update({"X-Gitlab-Event": "Push Hook", "X-Gitlab-Token": secret})
    else:
        headers.update({"X-GitHub-Event": event, "X-Hub-Signature-256": signature or sign(secret, body)})
    return client.post(f"/api/webhooks/{pid}", content=body, headers=headers)


@pytest.fixture()
def connected(client, user_token, repo):
    h = auth(user_token)
    pid = project_id(client, user_token)
    secret = client.put(f"/api/projects/{pid}/repository", headers=h,
                        json={"url": str(repo), "branch": "main"}).json()["webhook_secret"]
    return pid, secret, h, git(repo, "rev-parse", "HEAD")


class TestWebhook:
    def test_push_to_the_branch_queues_and_completes_a_scan(self, client, connected):
        pid, secret, h, sha = connected
        r = deliver(client, pid, {"ref": "refs/heads/main", "after": sha}, secret)
        assert r.status_code == 202 and r.json()["status"] == "queued", r.text
        scan = wait_for_scan(client, r.json()["scan_id"], h)
        assert scan["status"] == "completed" and scan["commit_sha"] == sha and scan["source_type"] == "git"
        assert scan["label"].startswith("main@" + sha[:7])

    def test_gitlab_token(self, client, connected):
        pid, secret, _, sha = connected
        r = deliver(client, pid, {"ref": "refs/heads/main", "checkout_sha": sha}, secret, gitlab=True)
        assert r.status_code == 202 and r.json()["status"] == "queued"
        assert deliver(client, pid, {"ref": "refs/heads/main", "checkout_sha": sha}, "wrong" * 10, gitlab=True).status_code == 401

    def test_signature_is_checked_before_anything_else(self, client, connected):
        pid, secret, _, sha = connected
        payload = {"ref": "refs/heads/main", "after": sha}
        assert deliver(client, pid, payload, secret, signature="sha256=" + "0" * 64).status_code == 401
        assert deliver(client, pid, payload, "x" * 43).status_code == 401
        no_sig = client.post(f"/api/webhooks/{pid}", json=payload, headers={"X-GitHub-Event": "push"})
        assert no_sig.status_code == 401
        # a body changed after signing is rejected
        body = json.dumps(payload).encode()
        assert deliver(client, pid, None, secret, raw=body + b" ", signature=sign(secret, body)).status_code == 401
        # garbage with a valid signature is a client error, not a crash
        junk = b"not json"
        assert deliver(client, pid, None, secret, raw=junk).status_code == 422

    def test_unknown_project(self, client):
        assert deliver(client, "0" * 32, {"ref": "refs/heads/main"}, "s").status_code == 404

    def test_project_without_a_repository(self, client, user_token):
        pid = project_id(client, user_token, "plain")
        assert deliver(client, pid, {"ref": "refs/heads/main"}, "s").status_code == 404

    def test_ping(self, client, connected):
        pid, secret, *_ = connected
        r = deliver(client, pid, {"zen": "x"}, secret, event="ping")
        assert r.status_code == 202 and r.json() == {"status": "pong"}

    @pytest.mark.parametrize("payload,reason", [
        ({"ref": "refs/heads/other", "after": "a" * 40}, "branch"),
        ({"ref": "refs/tags/v1", "after": "a" * 40}, "branch push"),
        ({"ref": "refs/heads/main", "after": "0" * 40, "deleted": True}, "no commit"),
        ({"ref": "refs/heads/main", "after": "not-a-sha"}, "no commit"),
        ({"ref": "refs/heads/main"}, "no commit"),
    ])
    def test_pushes_that_must_not_scan(self, client, connected, payload, reason):
        pid, secret, h, _ = connected
        r = deliver(client, pid, payload, secret)
        assert r.json()["status"] == "ignored" and reason in r.json()["reason"]
        assert client.get(f"/api/projects/{pid}/scans", headers=h).json()["total"] == 0

    def test_other_events_are_ignored(self, client, connected):
        pid, secret, *_ = connected
        assert deliver(client, pid, {"action": "opened"}, secret, event="pull_request").json()["status"] == "ignored"

    def test_the_same_commit_is_not_scanned_twice(self, client, connected):
        pid, secret, h, sha = connected
        first = deliver(client, pid, {"ref": "refs/heads/main", "after": sha}, secret).json()
        wait_for_scan(client, first["scan_id"], h)
        second = deliver(client, pid, {"ref": "refs/heads/main", "after": sha}, secret).json()
        assert second["status"] == "ignored" and second["scan_id"] == first["scan_id"]

    def test_default_branch_is_used_when_none_is_configured(self, client, user_token, repo):
        h = auth(user_token)
        pid = project_id(client, user_token, "nobranch")
        secret = client.put(f"/api/projects/{pid}/repository", headers=h, json={"url": str(repo)}).json()["webhook_secret"]
        sha = git(repo, "rev-parse", "HEAD")
        other = deliver(client, pid, {"ref": "refs/heads/feature", "after": sha, "repository": {"default_branch": "main"}}, secret)
        assert other.json()["status"] == "ignored"
        unknown = deliver(client, pid, {"ref": "refs/heads/main", "after": sha}, secret)
        assert unknown.json()["status"] == "ignored"  # the payload does not say which branch is the default
        ok = deliver(client, pid, {"ref": "refs/heads/main", "after": sha, "repository": {"default_branch": "main"}}, secret)
        assert ok.json()["status"] == "queued"

    def test_branch_names_that_could_hurt_are_never_cloned(self, client, user_token, repo):
        h = auth(user_token)
        pid = project_id(client, user_token, "evil")
        secret = client.put(f"/api/projects/{pid}/repository", headers=h, json={"url": str(repo)}).json()["webhook_secret"]
        payload = {"ref": "refs/heads/--upload-pack=x", "after": "a" * 40,
                   "repository": {"default_branch": "--upload-pack=x"}}
        assert deliver(client, pid, payload, secret).json()["status"] == "ignored"

    def test_oversized_payload(self, client, connected):
        pid, *_ = connected
        r = client.post(f"/api/webhooks/{pid}", content=b"x" * (1024 * 1024 + 1),
                        headers={"X-GitHub-Event": "push", "X-Hub-Signature-256": "sha256=0"})
        assert r.status_code == 413

    def test_rate_limit(self, client, connected):
        pid, secret, *_ = connected
        client.app.state.ctx.settings.webhook_rate_limit = 3
        codes = [deliver(client, pid, {"zen": "x"}, secret, event="ping").status_code for _ in range(5)]
        assert codes[:3] == [202, 202, 202] and codes[3:] == [429, 429]

    def test_cap_on_active_scans(self, client, connected):
        pid, secret, _, sha = connected
        with client.app.state.ctx.db.session() as s:
            for _ in range(3):
                s.add(Scan(project_id=pid, status="queued", source_type="git"))
        assert deliver(client, pid, {"ref": "refs/heads/main", "after": sha}, secret).status_code == 429


def test_clean_code_has_no_findings_through_git(client, user_token, tmp_path, settings):
    path = tmp_path / "clean"
    path.mkdir()
    git(path, "init")
    (path / "app.py").write_text(CLEAN_APP, encoding="utf-8")
    git(path, "add", "-A")
    git(path, "commit", "-m", "clean")
    h = auth(user_token)
    pid = project_id(client, user_token, "clean")
    client.put(f"/api/projects/{pid}/repository", headers=h, json={"url": str(path)})
    scan = wait_for_scan(client, client.post(f"/api/projects/{pid}/scans/repository", headers=h, json={}).json()["id"], h)
    assert scan["status"] == "completed" and scan["total_findings"] == 0


class TestGitScansAreFirstClass:
    """A project fed from Git must behave like one fed by uploads: grade, trends, new/fixed deltas, dashboard."""

    def scan_repo(self, client, h, pid):
        r = client.post(f"/api/projects/{pid}/scans/repository", headers=h, json={})
        assert r.status_code == 202, r.text
        return wait_for_scan(client, r.json()["id"], h)

    def test_latest_scan_grade_and_dashboard(self, client, user_token, repo):
        h = auth(user_token)
        pid = project_id(client, user_token)
        client.put(f"/api/projects/{pid}/repository", headers=h, json={"url": str(repo)})
        scan = self.scan_repo(client, h, pid)
        project = client.get(f"/api/projects/{pid}", headers=h).json()
        assert project["latest_scan"]["id"] == scan["id"] and project["grade"] in {"C", "D", "F"}
        assert project["active_counts"]["critical"] + project["active_counts"]["high"] >= 1
        dash = client.get("/api/dashboard", headers=h).json()
        assert dash["projects"] == 1 and any(p["name"] == "demo" for p in dash["projects_health"])
        listed = client.get("/api/projects", headers=h).json()[0]
        assert listed["latest_scan"]["id"] == scan["id"]

    def test_second_scan_reports_fixed_and_new(self, client, user_token, repo):
        h = auth(user_token)
        pid = project_id(client, user_token)
        client.put(f"/api/projects/{pid}/repository", headers=h, json={"url": str(repo)})
        first = self.scan_repo(client, h, pid)
        assert first["new_count"] == first["total_findings"] > 0 and first["fixed_count"] == 0
        (repo / "app.py").write_text(CLEAN_APP, encoding="utf-8")  # the vulnerabilities are fixed in Git
        git(repo, "add", "-A")
        git(repo, "commit", "-m", "fix")
        second = self.scan_repo(client, h, pid)
        assert second["total_findings"] < first["total_findings"]
        assert second["fixed_count"] >= 2 and second["new_count"] == 0
        fixed = client.get(f"/api/projects/{pid}/fixed", headers=h).json()
        assert {f["rule_id"] for f in fixed} >= {"SS001", "SS002"}

    def test_uploads_and_git_scans_form_one_history(self, client, user_token, repo):
        from tests.server.conftest import upload
        h = auth(user_token)
        pid = project_id(client, user_token)
        client.put(f"/api/projects/{pid}/repository", headers=h, json={"url": str(repo)})
        first = wait_for_scan(client, upload(client, pid, h, {"app.py": VULN_APP})["id"], h)
        second = self.scan_repo(client, h, pid)
        assert second["new_count"] == 0 and second["total_findings"] >= first["total_findings"] - 1
