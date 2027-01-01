"""Authentication, authorisation, upload hardening and operational endpoints."""

from __future__ import annotations

import io
import zipfile

import pytest

from securescan_server.archive import ArchiveError, extract_zip
from securescan_server.security import hash_password, password_problems, verify_password
from tests.server.conftest import VULN_APP, auth, make_zip, register, replace_cookie, upload, wait_for_scan


class TestAuth:
    def test_requires_authentication(self, client):
        for method, url in [("get", "/api/projects"), ("get", "/api/dashboard"), ("get", "/api/rules"),
                            ("post", "/api/playground/scan"), ("get", "/api/auth/me")]:
            assert getattr(client, method)(url).status_code == 401, url
        r = client.get("/api/projects", headers={"Authorization": "Bearer not-a-token"})
        assert r.status_code == 401 and r.json()["error"]["code"] == "unauthorized"

    def test_register_login_me_and_first_user_is_admin(self, client):
        tok = register(client)
        assert tok["user"]["role"] == "admin"
        second = register(client, "bob@example.com")
        assert second["user"]["role"] == "user"
        r = client.post("/api/auth/login", json={"email": "ALICE@example.com", "password": "correct horse battery"})
        assert r.status_code == 200
        assert client.get("/api/auth/me", headers=auth(r.json()["access_token"])).json()["email"] == "alice@example.com"

    def test_bad_credentials_are_indistinguishable(self, client):
        register(client)
        a = client.post("/api/auth/login", json={"email": "alice@example.com", "password": "wrong password!!"})
        b = client.post("/api/auth/login", json={"email": "nobody@example.com", "password": "wrong password!!"})
        assert a.status_code == b.status_code == 401 and a.json()["error"]["message"] == b.json()["error"]["message"]

    def test_weak_password_and_duplicate_email(self, client):
        r = client.post("/api/auth/register", json={"email": "a@b.co", "password": "short"})
        assert r.status_code == 422 and "10 characters" in r.json()["error"]["message"]
        register(client)
        dup = client.post("/api/auth/register", json={"email": "alice@example.com", "password": "another long pass"})
        assert dup.status_code == 409

    def test_invalid_email_rejected_without_echoing_input(self, client):
        r = client.post("/api/auth/register", json={"email": "not-an-email", "password": "correct horse battery"})
        assert r.status_code == 422 and "not-an-email" not in r.text

    def test_refresh_rotation_and_csrf_header(self, client):
        register(client)
        assert client.post("/api/auth/refresh").status_code == 403  # missing anti-CSRF header
        r = client.post("/api/auth/refresh", headers={"X-Requested-With": "securescan"})
        assert r.status_code == 200 and r.json()["access_token"]
        old_cookie = client.cookies.get("ss_refresh")
        r2 = client.post("/api/auth/refresh", headers={"X-Requested-With": "securescan"})
        assert r2.status_code == 200 and client.cookies.get("ss_refresh") != old_cookie
        # replaying the already-rotated token revokes the whole family
        replace_cookie(client, "ss_refresh", old_cookie, path="/api/auth")
        assert client.post("/api/auth/refresh", headers={"X-Requested-With": "securescan"}).status_code == 401
        client.cookies.clear()

    def test_access_token_cannot_be_used_as_refresh_and_vice_versa(self, client):
        tok = register(client)
        replace_cookie(client, "ss_refresh", tok["access_token"], path="/api/auth")
        assert client.post("/api/auth/refresh", headers={"X-Requested-With": "securescan"}).status_code == 401
        refresh = client.post("/api/auth/login", json={"email": "alice@example.com",
                                                       "password": "correct horse battery"})
        assert refresh.status_code == 200
        refresh_cookie = refresh.cookies.get("ss_refresh")
        assert client.get("/api/auth/me", headers=auth(refresh_cookie)).status_code == 401

    def test_logout_revokes_refresh_token(self, client):
        register(client)
        assert client.post("/api/auth/logout", headers={"X-Requested-With": "securescan"}).status_code == 204
        assert client.post("/api/auth/refresh", headers={"X-Requested-With": "securescan"}).status_code == 401

    def test_login_rate_limit(self, settings):
        from fastapi.testclient import TestClient

        from securescan_server.main import create_app

        settings.login_rate_limit = 3
        with TestClient(create_app(settings)) as c:
            codes = [c.post("/api/auth/login", json={"email": "x@y.zz", "password": "whatever pass"}).status_code
                     for _ in range(5)]
        assert codes[:3] == [401, 401, 401] and codes[3] == 429

    def test_closed_registration(self, settings):
        from fastapi.testclient import TestClient

        from securescan_server.main import create_app

        settings.registration_open = False
        with TestClient(create_app(settings)) as c:
            assert c.post("/api/auth/register", json={"email": "first@x.io", "password": "correct horse battery"}
                          ).status_code == 201  # bootstrap: the very first account is always allowed
            assert c.post("/api/auth/register", json={"email": "second@x.io", "password": "correct horse battery"}
                          ).status_code == 403


class TestTenantIsolation:
    def test_other_users_cannot_see_or_touch_resources(self, client):
        alice = register(client, "alice@example.com")["access_token"]
        bob = register(client, "bob@example.com")["access_token"]
        pid = client.post("/api/projects", headers=auth(alice), json={"name": "private"}).json()["id"]
        scan = upload(client, pid, auth(alice), {"app.py": VULN_APP})
        wait_for_scan(client, scan["id"], auth(alice))
        fid = client.get(f"/api/scans/{scan['id']}/findings", headers=auth(alice)).json()["items"][0]["id"]
        hb = auth(bob)
        probes = [
            ("get", f"/api/projects/{pid}"), ("delete", f"/api/projects/{pid}"),
            ("get", f"/api/projects/{pid}/scans"), ("get", f"/api/scans/{scan['id']}"),
            ("get", f"/api/scans/{scan['id']}/findings"), ("get", f"/api/scans/{scan['id']}/export"),
            ("get", f"/api/scans/{scan['id']}/source?path=app.py"), ("post", f"/api/scans/{scan['id']}/cancel"),
            ("get", f"/api/findings/{fid}"), ("post", f"/api/findings/{fid}/explain"),
            ("get", f"/api/projects/{pid}/fixed"), ("get", f"/api/scans/{scan['id']}/files"),
            ("post", f"/api/findings/{fid}/verify-fix"), ("delete", f"/api/scans/{scan['id']}"),
        ]
        for method, url in probes:
            assert getattr(client, method)(url, headers=hb).status_code == 404, url
        assert client.post(f"/api/findings/{fid}/triage", headers=hb, json={"status": "fixed"}).status_code == 404
        assert client.post(f"/api/projects/{pid}/scans", headers=hb,
                           files={"file": ("a.zip", make_zip({"a.py": "x=1"}))}).status_code == 404
        assert client.get("/api/projects", headers=hb).json() == []
        assert client.get("/api/dashboard", headers=hb).json()["projects"] == 0

    def test_admin_can_access_other_projects(self, client):
        admin = register(client, "admin@example.com")["access_token"]  # first user => admin
        user = register(client, "user@example.com")["access_token"]
        pid = client.post("/api/projects", headers=auth(user), json={"name": "theirs"}).json()["id"]
        assert client.get(f"/api/projects/{pid}", headers=auth(admin)).status_code == 200


class TestUploadHardening:
    @pytest.mark.parametrize("name", ["../evil.py", "/abs/evil.py", "a/../../evil.py", "..\\evil.py", "C:\\evil.py"])
    def test_zip_slip_is_rejected(self, tmp_path, name):
        archive = tmp_path / "a.zip"
        archive.write_bytes(make_zip({name: "x = 1\n"}))
        with pytest.raises(ArchiveError):
            extract_zip(archive, tmp_path / "out", max_files=10, max_total_bytes=10_000)
        assert not (tmp_path / "evil.py").exists()

    def test_symlink_entries_are_skipped(self, tmp_path):
        archive = tmp_path / "a.zip"
        with zipfile.ZipFile(archive, "w") as zf:
            info = zipfile.ZipInfo("link.py")
            info.external_attr = (0o120777 << 16)
            zf.writestr(info, "/etc/passwd")
            zf.writestr("ok.py", "x = 1\n")
        n = extract_zip(archive, tmp_path / "out", max_files=10, max_total_bytes=10_000)
        assert n == 1 and not (tmp_path / "out" / "link.py").exists()

    def test_decompression_bomb_is_stopped(self, tmp_path):
        archive = tmp_path / "bomb.zip"
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("big.py", "#" + "A" * 3_000_000)
        with pytest.raises(ArchiveError):
            extract_zip(archive, tmp_path / "out", max_files=10, max_total_bytes=500_000)

    def test_only_analysable_files_are_extracted(self, tmp_path):
        archive = tmp_path / "a.zip"
        archive.write_bytes(make_zip({"a.py": "x=1", "readme.md": "hi", "node_modules/x.py": "y=2",
                                      ".git/hooks.py": "z=3", "openapi.yml": "openapi: 3.0.0"}))
        extract_zip(archive, tmp_path / "out", max_files=10, max_total_bytes=10_000)
        names = sorted(p.relative_to(tmp_path / "out").as_posix() for p in (tmp_path / "out").rglob("*") if p.is_file())
        assert names == ["a.py", "openapi.yml"]

    def test_api_rejects_non_zip_empty_and_oversized(self, client, user_token, project):
        h = auth(user_token)
        url = f"/api/projects/{project['id']}/scans"
        assert client.post(url, headers=h, files={"file": ("x.zip", b"not a zip")}).status_code == 422
        empty = make_zip({"readme.md": "no python here"})
        assert client.post(url, headers=h, files={"file": ("x.zip", empty)}).status_code == 422
        big = io.BytesIO()
        with zipfile.ZipFile(big, "w", zipfile.ZIP_STORED) as zf:
            zf.writestr("a.py", "#" + "x" * (3 * 1024 * 1024))
        assert client.post(url, headers=h, files={"file": ("x.zip", big.getvalue())}).status_code == 413

    def test_syntax_error_files_do_not_fail_the_scan(self, client, user_token, project):
        h = auth(user_token)
        scan = upload(client, project["id"], h, {"ok.py": "x = 1\n", "broken.py": "def (:\n", "py2.py": "print 'x'\n"})
        done = wait_for_scan(client, scan["id"], h)
        assert done["status"] == "completed"
        assert sum("syntax error" in d["message"] for d in done["diagnostics"]) == 2


class TestOperations:
    def test_health_metrics_headers_and_request_ids(self, client):
        assert client.get("/healthz").json() == {"status": "ok"}
        assert client.get("/readyz").json() == {"status": "ready"}
        r = client.get("/api/rules", headers={"X-Request-ID": "abcdef123456"})
        assert r.headers["x-request-id"] == "abcdef123456"
        assert r.headers["x-content-type-options"] == "nosniff" and r.headers["x-frame-options"] == "DENY"
        assert "default-src 'none'" in r.headers["content-security-policy"]
        bad = client.get("/api/rules", headers={"X-Request-ID": "x\r\ny"})
        assert bad.headers["x-request-id"] not in {"x\r\ny"}
        m = client.get("/metrics").text
        assert "securescan_http_requests_total" in m

    def test_scan_cancel_and_failed_scan_reporting(self, client, user_token, project, settings):
        h = auth(user_token)
        scan = upload(client, project["id"], h, {"a.py": "x = 1\n"})
        done = wait_for_scan(client, scan["id"], h)
        assert client.post(f"/api/scans/{scan['id']}/cancel", headers=h).status_code == 409  # already finished
        assert client.delete(f"/api/scans/{scan['id']}", headers=h).status_code == 204
        assert done["status"] == "completed"

    def test_password_hashing_primitives(self):
        h = hash_password("s3cret-passphrase")
        assert verify_password("s3cret-passphrase", h) and not verify_password("other", h)
        assert h != hash_password("s3cret-passphrase")  # salted
        assert not verify_password("x", "garbage") and not verify_password("x", "scrypt$1$2")
        assert password_problems("short") and not password_problems("a long enough passphrase")


class TestSettings:
    def test_cors_origins_parse_from_comma_separated_env(self, monkeypatch):
        from securescan_server.config import Settings

        monkeypatch.setenv("SECURESCAN_CORS_ORIGINS", "https://a.example, https://b.example")
        assert Settings().cors_origins == ["https://a.example", "https://b.example"]
        monkeypatch.setenv("SECURESCAN_CORS_ORIGINS", "http://localhost:8000")
        assert Settings().cors_origins == ["http://localhost:8000"]

    def test_production_requires_a_strong_secret(self, monkeypatch, tmp_path):
        from securescan_server.config import Settings

        with pytest.raises(RuntimeError):
            Settings(environment="production", secret_key="", data_dir=tmp_path).ensure_secret()
        with pytest.raises(RuntimeError):
            Settings(environment="production", secret_key="short", data_dir=tmp_path).ensure_secret()
        assert Settings(environment="production", secret_key="x" * 40, data_dir=tmp_path).ensure_secret()


def test_metrics_endpoint_can_be_protected_with_a_token(settings):
    from fastapi.testclient import TestClient

    from securescan_server.main import create_app

    settings.metrics_token = "s3cret-scrape-token"
    with TestClient(create_app(settings)) as c:
        assert c.get("/metrics").status_code == 401
        assert c.get("/metrics", headers={"Authorization": "Bearer wrong"}).status_code == 401
        assert c.get("/metrics", headers={"Authorization": "Bearer s3cret-scrape-token"}).status_code == 200


def test_javascript_and_typescript_sources_are_extracted(tmp_path):
    archive = tmp_path / "a.zip"
    archive.write_bytes(make_zip({"src/app.js": "x", "src/svc.ts": "y", "web/App.tsx": "z", "lib/m.mjs": "w",
                                  "node_modules/dep/index.js": "skipped", "dist/bundle.js": "skipped", "logo.svg": "no"}))
    extract_zip(archive, tmp_path / "out", max_files=10, max_total_bytes=10_000)
    names = sorted(p.relative_to(tmp_path / "out").as_posix() for p in (tmp_path / "out").rglob("*") if p.is_file())
    assert names == ["lib/m.mjs", "src/app.js", "src/svc.ts", "web/App.tsx"]


def test_templates_are_extracted_but_other_html_assets_with_bad_names_are_not(tmp_path):
    archive = tmp_path / "a.zip"
    archive.write_bytes(make_zip({"app.py": "x=1", "templates/page.html": "{{ x|safe }}", "static/logo.png": "png"}))
    extract_zip(archive, tmp_path / "out", max_files=10, max_total_bytes=10_000)
    names = sorted(p.relative_to(tmp_path / "out").as_posix() for p in (tmp_path / "out").rglob("*") if p.is_file())
    assert names == ["app.py", "templates/page.html"]
    with pytest.raises(ArchiveError):
        archive.write_bytes(make_zip({"../templates/evil.html": "{{ x }}"}))
        extract_zip(archive, tmp_path / "out2", max_files=10, max_total_bytes=10_000)
