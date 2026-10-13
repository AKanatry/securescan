"""Project members, roles and per-tenant quotas."""

from __future__ import annotations

import pytest

from securescan_server.deps import ROLE_ORDER
from securescan_server.models import ProjectMember
from tests.server.conftest import CLEAN_APP, VULN_APP, auth, make_zip, register, upload, wait_for_scan

ROLES = ["viewer", "developer", "maintainer"]


@pytest.fixture()
def team(client):
    """An admin (the first account), the project owner, one user per role, and a stranger."""
    people = {"admin": register(client, "admin@example.com")["access_token"]}
    for name in ["owner", "viewer", "developer", "maintainer", "stranger"]:
        people[name] = register(client, f"{name}@example.com")["access_token"]
    return people


@pytest.fixture()
def shared(client, team):
    """A project owned by ``owner`` with one finished scan, shared with viewer / developer / maintainer."""
    h = auth(team["owner"])
    pid = client.post("/api/projects", headers=h, json={"name": "shop"}).json()["id"]
    scan = wait_for_scan(client, upload(client, pid, h, {"app.py": VULN_APP})["id"], h)
    for role in ROLES:
        r = client.post(f"/api/projects/{pid}/members", headers=h, json={"email": f"{role}@example.com", "role": role})
        assert r.status_code == 201, r.text
    finding = client.get(f"/api/scans/{scan['id']}/findings", headers=h).json()["items"][0]
    return {"pid": pid, "scan": scan["id"], "finding": finding["id"], "file": finding["file"]}


def endpoints(s):
    """(method, path, json, required role) for everything a role may or may not do."""
    pid, scan, fid = s["pid"], s["scan"], s["finding"]
    return [
        ("get", f"/api/projects/{pid}", None, "viewer"),
        ("get", f"/api/projects/{pid}/scans", None, "viewer"),
        ("get", f"/api/projects/{pid}/fixed", None, "viewer"),
        ("get", f"/api/projects/{pid}/members", None, "viewer"),
        ("get", f"/api/projects/{pid}/repository", None, "viewer"),
        ("get", f"/api/scans/{scan}", None, "viewer"),
        ("get", f"/api/scans/{scan}/findings", None, "viewer"),
        ("get", f"/api/scans/{scan}/files", None, "viewer"),
        ("get", f"/api/scans/{scan}/surface", None, "viewer"),
        ("get", f"/api/scans/{scan}/source?path={s['file']}", None, "viewer"),
        ("get", f"/api/scans/{scan}/export?format=json", None, "viewer"),
        ("get", f"/api/findings/{fid}", None, "viewer"),
        ("post", f"/api/findings/{fid}/triage", {"status": "confirmed", "note": "x"}, "developer"),
        ("post", f"/api/findings/{fid}/explain", {}, "developer"),
        ("post", f"/api/scans/{scan}/cancel", None, "developer"),
        ("post", f"/api/projects/{pid}/scans/repository", {}, "developer"),  # 409 (no repository) once allowed
        ("patch", f"/api/projects/{pid}", {"description": "x"}, "maintainer"),
        ("put", f"/api/projects/{pid}/repository", {"url": "http://example.com/x"}, "maintainer"),  # 422 once allowed
        ("delete", f"/api/projects/{pid}/repository", None, "maintainer"),
        ("post", f"/api/projects/{pid}/repository/webhook-secret", None, "maintainer"),
        ("get", f"/api/projects/{pid}/notifications", None, "maintainer"),
        ("post", f"/api/projects/{pid}/members", {"email": "nobody@example.com", "role": "viewer"}, "maintainer"),  # 404
    ]


class TestRoleMatrix:
    @pytest.mark.parametrize("role", ["viewer", "developer", "maintainer", "owner", "admin"])
    def test_every_endpoint_needs_exactly_its_role(self, client, team, shared, role):
        h = auth(team[role])
        effective = "owner" if role == "admin" else role
        for method, path, body, need in endpoints(shared):
            kw = {"json": body} if body is not None else {}
            r = getattr(client, method)(path, headers=h, **kw)
            if ROLE_ORDER[effective] >= ROLE_ORDER[need]:
                denied = r.status_code == 403 or (r.status_code == 404 and "project not found" in r.text)
                assert not denied, (role, method, path, r.status_code, r.text)
            else:
                assert r.status_code == 403, (role, method, path, r.status_code)
                assert role in r.json()["error"]["message"] and need in r.json()["error"]["message"]

    def test_a_stranger_sees_nothing_and_cannot_tell_a_project_exists(self, client, team, shared):
        h = auth(team["stranger"])
        for method, path, body, _ in endpoints(shared):
            kw = {"json": body} if body is not None else {}
            assert getattr(client, method)(path, headers=h, **kw).status_code == 404, (method, path)
        assert client.get("/api/projects/" + "0" * 32, headers=h).status_code == 404  # same answer as a real one
        assert client.get("/api/projects", headers=h).json() == []

    def test_only_the_owner_deletes_the_project(self, client, team, shared):
        pid = shared["pid"]
        for role in ROLES:
            assert client.delete(f"/api/projects/{pid}", headers=auth(team[role])).status_code == 403
        assert client.delete(f"/api/projects/{pid}", headers=auth(team["owner"])).status_code == 204

    def test_deleting_a_scan_needs_a_maintainer(self, client, team, shared):
        scan = shared["scan"]
        for role in ("viewer", "developer"):
            assert client.delete(f"/api/scans/{scan}", headers=auth(team[role])).status_code == 403
        assert client.delete(f"/api/scans/{scan}", headers=auth(team["maintainer"])).status_code == 204

    def test_a_developer_can_upload_a_viewer_cannot(self, client, team, shared):
        pid = shared["pid"]
        zip_file = {"file": ("a.zip", make_zip({"app.py": CLEAN_APP}), "application/zip")}
        assert client.post(f"/api/projects/{pid}/scans", headers=auth(team["viewer"]), files=zip_file).status_code == 403
        r = client.post(f"/api/projects/{pid}/scans", headers=auth(team["developer"]),
                        files={"file": ("a.zip", make_zip({"app.py": CLEAN_APP}), "application/zip")})
        assert r.status_code == 202
        assert wait_for_scan(client, r.json()["id"], auth(team["developer"]))["status"] == "completed"

    def test_triage_by_a_developer_is_recorded_for_everyone(self, client, team, shared):
        fid = shared["finding"]
        r = client.post(f"/api/findings/{fid}/triage", headers=auth(team["developer"]),
                        json={"status": "false_positive", "note": "reviewed"})
        assert r.status_code == 200
        seen_by_viewer = client.get(f"/api/findings/{fid}", headers=auth(team["viewer"])).json()
        assert seen_by_viewer["status"] == "false_positive"


class TestVisibility:
    def test_shared_projects_are_listed_with_the_callers_role(self, client, team, shared):
        for role in ROLES:
            projects = client.get("/api/projects", headers=auth(team[role])).json()
            assert [(p["name"], p["role"], p["owner_email"]) for p in projects] == [("shop", role, "owner@example.com")]
            assert projects[0]["latest_scan"]["id"] == shared["scan"]
        mine = client.get("/api/projects", headers=auth(team["owner"])).json()
        assert [p["role"] for p in mine] == ["owner"]

    def test_the_dashboard_includes_shared_projects(self, client, team, shared):
        dash = client.get("/api/dashboard", headers=auth(team["viewer"])).json()
        assert dash["projects"] == 1 and [p["name"] for p in dash["projects_health"]] == ["shop"]
        assert client.get("/api/dashboard", headers=auth(team["stranger"])).json()["projects"] == 0

    def test_project_detail_says_what_the_caller_may_do(self, client, team, shared):
        for role in ROLES:
            assert client.get(f"/api/projects/{shared['pid']}", headers=auth(team[role])).json()["role"] == role
        patched = client.patch(f"/api/projects/{shared['pid']}", headers=auth(team["maintainer"]),
                               json={"description": "d"}).json()
        assert patched["role"] == "maintainer"

    def test_members_list_shows_the_owner_first(self, client, team, shared):
        data = client.get(f"/api/projects/{shared['pid']}/members", headers=auth(team["viewer"])).json()
        assert data["your_role"] == "viewer"
        assert [(m["email"], m["role"]) for m in data["members"]] == [
            ("owner@example.com", "owner"), ("viewer@example.com", "viewer"),
            ("developer@example.com", "developer"), ("maintainer@example.com", "maintainer")]
        assert list(data["roles"]) == ["viewer", "developer", "maintainer", "owner"]


class TestManagingMembers:
    def test_add_change_and_remove(self, client, team, shared):
        h, pid = auth(team["owner"]), shared["pid"]
        client.delete(f"/api/projects/{pid}/members/{self.user_id(client, team, 'viewer', pid)}", headers=h)
        assert client.get(f"/api/projects/{pid}", headers=auth(team["viewer"])).status_code == 404  # access ends at once
        r = client.post(f"/api/projects/{pid}/members", headers=h, json={"email": "VIEWER@example.com", "role": "developer"})
        assert r.status_code == 201 and r.json()["role"] == "developer"  # e-mail match ignores case
        uid = r.json()["user_id"]
        r = client.patch(f"/api/projects/{pid}/members/{uid}", headers=h, json={"role": "viewer"})
        assert r.status_code == 200 and r.json()["role"] == "viewer"
        assert client.get(f"/api/projects/{pid}", headers=auth(team["viewer"])).json()["role"] == "viewer"

    @staticmethod
    def user_id(client, team, name, pid) -> str:
        members = client.get(f"/api/projects/{pid}/members", headers=auth(team["owner"])).json()["members"]
        return next(m["user_id"] for m in members if m["email"] == f"{name}@example.com")

    def test_rules(self, client, team, shared):
        h, pid = auth(team["owner"]), shared["pid"]
        owner_id = self.user_id(client, team, "owner", pid)
        dev_id = self.user_id(client, team, "developer", pid)
        add = lambda body: client.post(f"/api/projects/{pid}/members", headers=h, json=body)  # noqa: E731
        assert add({"email": "ghost@example.com", "role": "viewer"}).status_code == 404
        assert add({"email": "developer@example.com", "role": "viewer"}).status_code == 409  # already a member
        assert add({"email": "owner@example.com", "role": "viewer"}).status_code == 409  # the owner is not a member
        assert add({"email": "stranger@example.com", "role": "owner"}).status_code == 422  # no way to grant ownership
        assert add({"email": "stranger@example.com", "role": "superuser"}).status_code == 422
        assert add({"email": "not-an-email", "role": "viewer"}).status_code == 422
        assert client.patch(f"/api/projects/{pid}/members/{owner_id}", headers=h, json={"role": "viewer"}).status_code == 409
        assert client.delete(f"/api/projects/{pid}/members/{owner_id}", headers=h).status_code == 409
        assert client.patch(f"/api/projects/{pid}/members/{'0' * 32}", headers=h, json={"role": "viewer"}).status_code == 404
        assert client.patch(f"/api/projects/{pid}/members/{dev_id}", headers=h, json={"role": "owner"}).status_code == 422

    def test_a_maintainer_manages_members_a_developer_does_not(self, client, team, shared):
        pid = shared["pid"]
        body = {"email": "stranger@example.com", "role": "viewer"}
        assert client.post(f"/api/projects/{pid}/members", headers=auth(team["developer"]), json=body).status_code == 403
        assert client.post(f"/api/projects/{pid}/members", headers=auth(team["maintainer"]), json=body).status_code == 201
        assert client.get(f"/api/projects/{pid}", headers=auth(team["stranger"])).json()["role"] == "viewer"

    def test_anyone_can_leave_but_not_remove_others(self, client, team, shared):
        pid = shared["pid"]
        viewer_id = self.user_id(client, team, "viewer", pid)
        dev_id = self.user_id(client, team, "developer", pid)
        assert client.delete(f"/api/projects/{pid}/members/{dev_id}", headers=auth(team["viewer"])).status_code == 403
        assert client.delete(f"/api/projects/{pid}/members/{viewer_id}", headers=auth(team["viewer"])).status_code == 204
        assert client.get(f"/api/projects/{pid}", headers=auth(team["viewer"])).status_code == 404

    def test_a_demoted_member_loses_privileges_immediately(self, client, team, shared):
        pid = shared["pid"]
        dev_id = self.user_id(client, team, "developer", pid)
        fid = shared["finding"]
        triage = {"status": "confirmed", "note": "x"}
        assert client.post(f"/api/findings/{fid}/triage", headers=auth(team["developer"]), json=triage).status_code == 200
        client.patch(f"/api/projects/{pid}/members/{dev_id}", headers=auth(team["owner"]), json={"role": "viewer"})
        assert client.post(f"/api/findings/{fid}/triage", headers=auth(team["developer"]), json=triage).status_code == 403

    def test_inviting_is_rate_limited(self, client, team, shared):
        h, pid = auth(team["owner"]), shared["pid"]
        codes = [client.post(f"/api/projects/{pid}/members", headers=h,
                             json={"email": f"nobody{i}@example.com", "role": "viewer"}).status_code for i in range(32)]
        used_by_fixture = 3  # the shared project already invited its three members
        allowed = 30 - used_by_fixture
        assert codes[:allowed] == [404] * allowed and codes[allowed:] == [429] * (32 - allowed)

    def test_deleting_the_project_removes_the_memberships(self, client, team, shared):
        client.delete(f"/api/projects/{shared['pid']}", headers=auth(team["owner"]))
        with client.app.state.ctx.db.session() as s:
            assert s.query(ProjectMember).count() == 0

    def test_deactivated_accounts_cannot_be_invited(self, client, team, shared):
        from securescan_server.models import User

        with client.app.state.ctx.db.session() as s:
            s.query(User).filter(User.email == "stranger@example.com").update({"is_active": False})
        r = client.post(f"/api/projects/{shared['pid']}/members", headers=auth(team["owner"]),
                        json={"email": "stranger@example.com", "role": "viewer"})
        assert r.status_code == 404

    def test_member_cap(self, client, team, shared, monkeypatch):
        monkeypatch.setattr("securescan_server.routes.members.MAX_MEMBERS", 3)
        r = client.post(f"/api/projects/{shared['pid']}/members", headers=auth(team["owner"]),
                        json={"email": "stranger@example.com", "role": "viewer"})
        assert r.status_code == 409 and "at most 3" in r.json()["error"]["message"]

    def test_authentication_is_required(self, client, shared):
        assert client.get(f"/api/projects/{shared['pid']}/members").status_code == 401
        assert client.post(f"/api/projects/{shared['pid']}/members", json={"email": "a@b.co"}).status_code == 401


class TestQuotas:
    def test_project_quota_is_per_account_and_admins_are_exempt(self, client, team):
        client.app.state.ctx.settings.quota_max_projects = 2
        h = auth(team["owner"])
        assert [client.post("/api/projects", headers=h, json={"name": n}).status_code for n in ("a", "b", "c")] == [201, 201, 403]
        r = client.post("/api/projects", headers=h, json={"name": "d"})
        assert "project quota" in r.json()["error"]["message"]
        assert client.post("/api/projects", headers=auth(team["viewer"]), json={"name": "mine"}).status_code == 201
        for n in ("x", "y", "z"):
            assert client.post("/api/projects", headers=auth(team["admin"]), json={"name": n}).status_code == 201

    def test_scan_quota_counts_the_owners_projects_and_collaborators(self, client, team, shared):
        client.app.state.ctx.settings.quota_max_scans_per_day = 3  # one scan exists already
        pid = shared["pid"]

        def zip_():
            return {"file": ("a.zip", make_zip({"app.py": CLEAN_APP}), "application/zip")}

        assert client.post(f"/api/projects/{pid}/scans", headers=auth(team["developer"]), files=zip_()).status_code == 202
        assert client.post(f"/api/projects/{pid}/scans", headers=auth(team["owner"]), files=zip_()).status_code == 202
        r = client.post(f"/api/projects/{pid}/scans", headers=auth(team["developer"]), files=zip_())
        assert r.status_code == 429 and int(r.headers["retry-after"]) >= 60
        assert "scan quota" in r.json()["error"]["message"]
        # another tenant is unaffected
        other = client.post("/api/projects", headers=auth(team["viewer"]), json={"name": "mine"}).json()["id"]
        assert client.post(f"/api/projects/{other}/scans", headers=auth(team["viewer"]), files=zip_()).status_code == 202

    def test_repository_scans_use_the_same_quota(self, client, team, shared, tmp_path):
        s = client.app.state.ctx.settings
        s.git_allow_local_paths = True
        s.quota_max_scans_per_day = 1  # the shared fixture already used it
        fake = tmp_path / "repo"
        (fake / ".git").mkdir(parents=True)
        h = auth(team["owner"])
        client.put(f"/api/projects/{shared['pid']}/repository", headers=h, json={"url": str(fake)})
        assert client.post(f"/api/projects/{shared['pid']}/scans/repository", headers=h, json={}).status_code == 429

    def test_zero_means_unlimited(self, client, team):
        s = client.app.state.ctx.settings
        s.quota_max_projects = 0
        s.quota_max_scans_per_day = 0
        h = auth(team["owner"])
        assert all(client.post("/api/projects", headers=h, json={"name": f"p{i}"}).status_code == 201 for i in range(5))
        assert client.get("/api/quota", headers=h).json()["projects"] == {"used": 5, "limit": 0}

    def test_usage_endpoint(self, client, team, shared):
        s = client.app.state.ctx.settings
        s.quota_max_projects, s.quota_max_scans_per_day = 10, 20
        data = client.get("/api/quota", headers=auth(team["owner"])).json()
        assert data == {"projects": {"used": 1, "limit": 10}, "scans_24h": {"used": 1, "limit": 20}}
        # a collaborator owns nothing, so nothing counts against them
        assert client.get("/api/quota", headers=auth(team["developer"])).json()["projects"]["used"] == 0
        assert client.get("/api/quota", headers=auth(team["admin"])).json()["projects"]["limit"] == 0
        assert client.get("/api/quota").status_code == 401
