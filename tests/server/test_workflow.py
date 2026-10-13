"""End-to-end API workflow: upload -> scan -> findings -> triage -> AI -> export."""

from __future__ import annotations

from tests.server.conftest import CLEAN_APP, VULN_APP, auth, upload, wait_for_scan


def test_full_scan_workflow(client, user_token, project):
    h = auth(user_token)
    scan = upload(client, project["id"], h, {"app.py": VULN_APP})
    done = wait_for_scan(client, scan["id"], h)
    assert done["status"] == "completed", done
    assert done["total_findings"] >= 3
    assert done["counts"]["critical"] >= 1
    assert done["new_count"] == done["total_findings"]  # first scan: everything is new
    assert done["grade"] in {"C", "D", "F"}

    page = client.get(f"/api/scans/{scan['id']}/findings", headers=h).json()
    assert page["total"] == done["total_findings"]
    top = page["items"][0]
    assert top["priority"] >= page["items"][-1]["priority"]  # sorted by priority

    sqli = client.get(f"/api/scans/{scan['id']}/findings", headers=h, params={"rule": "SS001"}).json()
    assert sqli["total"] == 1
    detail = client.get(f"/api/findings/{sqli['items'][0]['id']}", headers=h).json()
    assert detail["traces"] and detail["traces"][0]["steps"][0]["kind"] == "source"
    assert detail["priority_factors"]


def test_filters_and_search(client, user_token, project):
    h = auth(user_token)
    scan = upload(client, project["id"], h, {"app.py": VULN_APP})
    wait_for_scan(client, scan["id"], h)
    base = f"/api/scans/{scan['id']}/findings"
    crit = client.get(base, headers=h, params={"severity": "critical"}).json()
    assert crit["total"] >= 1 and all(i["severity"] == "critical" for i in crit["items"])
    q = client.get(base, headers=h, params={"q": "md5"}).json()
    assert q["total"] == 1
    assert client.get(base, headers=h, params={"sort": "bogus"}).status_code == 200  # falls back to default sort
    files = client.get(f"/api/scans/{scan['id']}/files", headers=h).json()
    assert files and files[0]["file"] == "app.py"


def test_rescan_tracks_new_and_fixed_findings_and_triage_carries_over(client, user_token, project):
    h = auth(user_token)
    s1 = upload(client, project["id"], h, {"app.py": VULN_APP})
    d1 = wait_for_scan(client, s1["id"], h)
    items = client.get(f"/api/scans/{s1['id']}/findings", headers=h).json()["items"]
    target = next(i for i in items if i["rule_id"] == "SS020")
    r = client.post(f"/api/findings/{target['id']}/triage", headers=h,
                    json={"status": "false_positive", "note": "checksum only"})
    assert r.status_code == 200 and r.json()["status"] == "false_positive"

    s2 = upload(client, project["id"], h, {"app.py": VULN_APP})
    d2 = wait_for_scan(client, s2["id"], h)
    assert d2["new_count"] == 0 and d2["fixed_count"] == 0
    again = client.get(f"/api/scans/{s2['id']}/findings", headers=h, params={"status": "false_positive"}).json()
    assert [i["rule_id"] for i in again["items"]] == ["SS020"]  # triage state survived the rescan
    default_view = client.get(f"/api/scans/{s2['id']}/findings", headers=h).json()
    assert default_view["total"] == d1["total_findings"] - 1  # false positives are hidden by default

    s3 = upload(client, project["id"], h, {"app.py": CLEAN_APP})
    d3 = wait_for_scan(client, s3["id"], h)
    assert d3["total_findings"] == 0 and d3["fixed_count"] >= 2
    fixed = client.get(f"/api/projects/{project['id']}/fixed", headers=h).json()
    assert {f["rule_id"] for f in fixed} >= {"SS001", "SS002"}


def test_explain_offline_then_verify_mechanical_fix(client, user_token, project):
    h = auth(user_token)
    scan = upload(client, project["id"], h, {"app.py": VULN_APP})
    wait_for_scan(client, scan["id"], h)
    md5 = client.get(f"/api/scans/{scan['id']}/findings", headers=h, params={"rule": "SS020"}).json()["items"][0]
    r = client.post(f"/api/findings/{md5['id']}/explain", headers=h)
    assert r.status_code == 200, r.text
    ai = r.json()["ai"]
    assert ai["provider"] == "offline" and ai["fix_steps"] and ai["fixed_code"]["origin"] == "mechanical"
    assert "sha256" in ai["fixed_code"]["replacement"]
    v = client.post(f"/api/findings/{md5['id']}/verify-fix", headers=h).json()["ai"]["verification"]
    assert v["verified"] is True, v


def test_verification_rejects_fix_that_does_not_resolve(client, user_token, project, settings):
    from securescan_server.ai.verify import verify_fix

    h = auth(user_token)
    scan = upload(client, project["id"], h, {"app.py": VULN_APP})
    wait_for_scan(client, scan["id"], h)
    sqli = client.get(f"/api/scans/{scan['id']}/findings", headers=h, params={"rule": "SS001"}).json()["items"][0]
    root = settings.sources_dir / scan["id"]
    bad = {"start_line": sqli["line"], "end_line": sqli["line"],
           "replacement": "    cur.execute(\"SELECT * FROM users WHERE name = '%s'\" % name)  # still bad"}
    assert verify_fix(root, "app.py", "SS001", sqli["line"], bad)["verified"] is False
    syntax = {"start_line": sqli["line"], "end_line": sqli["line"], "replacement": "    cur.execute((("}
    assert verify_fix(root, "app.py", "SS001", sqli["line"], syntax)["verified"] is False


def test_exports(client, user_token, project):
    h = auth(user_token)
    scan = upload(client, project["id"], h, {"app.py": VULN_APP})
    wait_for_scan(client, scan["id"], h)
    sarif = client.get(f"/api/scans/{scan['id']}/export", headers=h, params={"format": "sarif"}).json()
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"]
    assert sarif["runs"][0]["results"][0]["codeFlows"]
    assert client.get(f"/api/scans/{scan['id']}/export", headers=h, params={"format": "csv"}).text.startswith("rule_id")
    assert client.get(f"/api/scans/{scan['id']}/export", headers=h, params={"format": "xml"}).status_code == 422


def test_source_viewer_and_path_validation(client, user_token, project):
    h = auth(user_token)
    scan = upload(client, project["id"], h, {"app.py": VULN_APP})
    wait_for_scan(client, scan["id"], h)
    ok = client.get(f"/api/scans/{scan['id']}/source", headers=h, params={"path": "app.py"}).json()
    assert "Flask" in ok["content"] and ok["annotations"]
    for bad in ["../../etc/passwd", "/etc/passwd", "..\\..\\secrets", "a/../../x"]:
        r = client.get(f"/api/scans/{scan['id']}/source", headers=h, params={"path": bad})
        assert r.status_code in {400, 404}, bad


def test_dashboard_and_rules(client, user_token, project):
    h = auth(user_token)
    empty = client.get("/api/dashboard", headers=h).json()
    assert empty["total_active"] == 0
    scan = upload(client, project["id"], h, {"app.py": VULN_APP})
    wait_for_scan(client, scan["id"], h)
    d = client.get("/api/dashboard", headers=h).json()
    assert d["total_active"] >= 3 and d["top_rules"] and d["top_files"] and d["trend"]
    assert d["grade"] in {"C", "D", "F"}
    rules = client.get("/api/rules", headers=h).json()
    assert len(rules) >= 25 and client.get("/api/rules/SS001", headers=h).json()["cwe"] == 89


def test_playground_scan(client, user_token):
    r = client.post("/api/playground/scan", headers=auth(user_token),
                    json={"source": "import os, sys\nos.system(sys.argv[1])\n"})
    assert r.status_code == 200 and r.json()["findings"][0]["rule_id"] == "SS002"
    assert client.post("/api/playground/scan", headers=auth(user_token),
                       json={"source": "x", "filename": "../evil.py"}).status_code == 422


def test_playground_scans_javascript(client, user_token):
    js = "const { exec } = require('child_process');\nrequire('express')().get('/a', (req, res) => exec(req.query.c));\n"
    r = client.post("/api/playground/scan", headers=auth(user_token), json={"source": js, "filename": "app.js"})
    assert r.status_code == 200 and [f["rule_id"] for f in r.json()["findings"]] == ["SS002"]
    assert client.post("/api/playground/scan", headers=auth(user_token),
                       json={"source": "x", "filename": "notes.txt"}).status_code == 422


def test_project_settings_are_validated(client, user_token):
    h = auth(user_token)
    bad = client.post("/api/projects", headers=h, json={"name": "p1", "settings": {"custom_rules": ["/etc/passwd"]}})
    assert bad.status_code == 422  # server-side paths can never be supplied by users
    ok = client.post("/api/projects", headers=h, json={"name": "p2", "settings": {"disable_rules": ["SS020"]}})
    assert ok.status_code == 201
    dup = client.post("/api/projects", headers=h, json={"name": "p2"})
    assert dup.status_code == 409


def test_project_delete_removes_sources(client, user_token, project, settings):
    h = auth(user_token)
    scan = upload(client, project["id"], h, {"app.py": VULN_APP})
    wait_for_scan(client, scan["id"], h)
    assert (settings.sources_dir / scan["id"]).exists()
    assert client.delete(f"/api/projects/{project['id']}", headers=h).status_code == 204
    assert not (settings.sources_dir / scan["id"]).exists()
    assert client.get(f"/api/scans/{scan['id']}", headers=h).status_code == 404


def test_dashboard_priority_queue_owasp_and_project_health(client, user_token, project):
    h = auth(user_token)
    scan = upload(client, project["id"], h, {"app.py": VULN_APP})
    wait_for_scan(client, scan["id"], h)
    d = client.get("/api/dashboard", headers=h).json()
    q = d["priority_queue"]
    assert q and q[0]["priority"] >= q[-1]["priority"] and q[0]["project"] == "demo"
    assert any("Injection" in o["category"] for o in d["owasp"])
    ph = d["projects_health"][0]
    assert ph["grade"] in {"C", "D", "F"} and ph["total"] >= 3 and ph["trend"] == [ph["total"]]
    assert d["new_since_last"] >= 3


def test_attack_surface_lists_entry_points_with_reachable_findings(client, user_token, project):
    h = auth(user_token)
    scan = upload(client, project["id"], h, {"app.py": VULN_APP})
    wait_for_scan(client, scan["id"], h)
    surface = client.get(f"/api/scans/{scan['id']}/surface", headers=h).json()
    routes = {e["route"]: e for e in surface}
    assert set(routes) == {"/user", "/ping"}
    assert routes["/ping"]["severity"] == "critical" and routes["/ping"]["findings"][0]["title"].startswith("OS command")
    assert routes["/user"]["methods"] == ["GET"] and routes["/user"]["counts"]["high"] == 1
    assert surface[0]["severity"] == "critical"  # most dangerous endpoint first


def test_template_findings_survive_upload_and_are_viewable(client, user_token, project):
    h = auth(user_token)
    app_py = (
        "from flask import Flask, request, render_template\n"
        "app = Flask(__name__)\n\n"
        "@app.route('/p')\n"
        "def view():\n"
        "    return render_template('page.html', body=request.args['b'])\n"
    )
    scan = upload(client, project["id"], h, {"app.py": app_py, "templates/page.html": "<div>{{ body|safe }}</div>\n"})
    done = wait_for_scan(client, scan["id"], h)
    assert done["status"] == "completed", done
    items = client.get(f"/api/scans/{scan['id']}/findings", headers=h, params={"rule": "SS006"}).json()["items"]
    assert [i["file"] for i in items] == ["templates/page.html"]
    detail = client.get(f"/api/findings/{items[0]['id']}", headers=h).json()
    assert [s["kind"] for s in detail["traces"][0]["steps"]] == ["source", "call", "sink"]
    src = client.get(f"/api/scans/{scan['id']}/source", headers=h, params={"path": "templates/page.html"}).json()
    assert "body|safe" in src["content"] and any(a["line"] == 1 for a in src["annotations"])
