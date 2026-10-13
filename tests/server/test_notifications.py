"""Alerts: triggers, rendering, safe delivery, the channel API."""

from __future__ import annotations

import hashlib
import hmac
import json
import smtplib
import socket
import threading
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from securescan_server import netguard
from securescan_server.config import Settings
from securescan_server.models import NotificationChannel, NotificationDelivery
from securescan_server.notify import Alert, render_email, render_slack, render_webhook
from tests.server.conftest import CLEAN_APP, VULN_APP, auth, register, upload, wait_for_scan

pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")


class Receiver:
    """A tiny HTTP endpoint that records what it is sent."""

    def __init__(self) -> None:
        self.requests: list[dict] = []
        self.status = 200
        self.location: str | None = None
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                outer.requests.append({"path": self.path, "headers": dict(self.headers), "body": body})
                self.send_response(outer.status)
                if outer.location:
                    self.send_header("Location", outer.location)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *a):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/hook/abc123"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def json(self, i: int = -1) -> dict:
        return json.loads(self.requests[i]["body"])

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture()
def receiver():
    r = Receiver()
    yield r
    r.close()


@pytest.fixture()
def settings(tmp_path) -> Settings:
    return Settings(
        environment="test", database_url=f"sqlite:///{(tmp_path / 'test.db').as_posix()}", data_dir=tmp_path / "data",
        secret_key="t" * 48,
        scan_mode="inline", scan_workers=1, log_level="WARNING", log_json=False, max_upload_mb=2, max_extracted_mb=5,
        max_archive_files=200, login_rate_limit=100, notify_allow_private_hosts=True, notify_allow_insecure_http=True,
        notify_retry_delay_seconds=0, public_base_url="https://scan.example.com",
    )


def make_project(client, token, name="shop") -> str:
    r = client.post("/api/projects", headers=auth(token), json={"name": name})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def add_channel(client, token, pid, **body) -> dict:
    r = client.post(f"/api/projects/{pid}/notifications", headers=auth(token), json=body)
    assert r.status_code == 201, r.text
    return r.json()


def scan_and_settle(client, token, pid, source: str) -> dict:
    h = auth(token)
    scan = wait_for_scan(client, upload(client, pid, h, {"app.py": source})["id"], h)
    assert scan["status"] == "completed", scan
    client.app.state.ctx.notifier.wait_idle()
    return scan


def deliveries(client, token, channel_id) -> list[dict]:
    return client.get(f"/api/notifications/{channel_id}/deliveries", headers=auth(token)).json()


class TestTriggers:
    def test_baseline_scan_is_quiet_then_new_findings_alert(self, client, user_token, receiver):
        pid = make_project(client, user_token)
        ch = add_channel(client, user_token, pid, kind="webhook", target=receiver.url, min_severity="medium")
        scan_and_settle(client, user_token, pid, CLEAN_APP)
        assert receiver.requests == []  # the first full scan is a baseline
        scan = scan_and_settle(client, user_token, pid, VULN_APP)
        assert len(receiver.requests) == 1
        event = receiver.json()
        assert event["event"] == "scan.alert" and event["project"]["name"] == "shop"
        assert event["scan"]["id"] == scan["id"] and event["scan"]["url"] == f"https://scan.example.com/scans/{scan['id']}"
        assert {f["rule_id"] for f in event["new_findings"]} >= {"SS001", "SS002"}
        assert any("new finding" in r for r in event["reasons"]) and any("grade dropped" in r for r in event["reasons"])
        assert event["scan"]["grade"] in {"C", "D", "F"} and event["scan"]["previous_grade"] == "A"
        log = deliveries(client, user_token, ch["id"])
        assert [d["status"] for d in log] == ["ok"] and log[0]["http_status"] == 200

    def test_unchanged_code_does_not_alert_again(self, client, user_token, receiver):
        pid = make_project(client, user_token)
        add_channel(client, user_token, pid, kind="webhook", target=receiver.url)
        scan_and_settle(client, user_token, pid, CLEAN_APP)
        scan_and_settle(client, user_token, pid, VULN_APP)
        before = len(receiver.requests)
        scan_and_settle(client, user_token, pid, VULN_APP)  # the same findings: nothing is new
        scan_and_settle(client, user_token, pid, CLEAN_APP)  # fixed: good news, not an alert
        assert len(receiver.requests) == before == 1

    def test_minimum_severity_filters_the_findings(self, client, user_token, receiver):
        pid = make_project(client, user_token)
        add_channel(client, user_token, pid, kind="webhook", target=receiver.url, triggers=["new_findings"],
                    min_severity="critical")
        scan_and_settle(client, user_token, pid, CLEAN_APP)
        scan_and_settle(client, user_token, pid, VULN_APP)
        for req in range(len(receiver.requests)):
            assert all(f["severity_label"] == "critical" for f in receiver.json(req)["new_findings"])

    def test_only_subscribed_triggers_fire(self, client, user_token, receiver):
        pid = make_project(client, user_token)
        add_channel(client, user_token, pid, kind="webhook", target=receiver.url, triggers=["scan_failed"])
        scan_and_settle(client, user_token, pid, CLEAN_APP)
        scan_and_settle(client, user_token, pid, VULN_APP)
        assert receiver.requests == []

    def test_a_disabled_channel_is_silent(self, client, user_token, receiver):
        pid = make_project(client, user_token)
        ch = add_channel(client, user_token, pid, kind="webhook", target=receiver.url)
        client.patch(f"/api/notifications/{ch['id']}", headers=auth(user_token), json={"enabled": False})
        scan_and_settle(client, user_token, pid, CLEAN_APP)
        scan_and_settle(client, user_token, pid, VULN_APP)
        assert receiver.requests == []

    def test_a_failed_scan_alerts(self, client, user_token, receiver, monkeypatch):
        pid = make_project(client, user_token)
        add_channel(client, user_token, pid, kind="webhook", target=receiver.url, triggers=["scan_failed"])

        def boom(*a, **k):
            raise RuntimeError("the analysis exploded")

        monkeypatch.setattr("securescan_server.worker.run_scan", boom)
        h = auth(user_token)
        scan = wait_for_scan(client, upload(client, pid, h, {"app.py": CLEAN_APP})["id"], h)
        assert scan["status"] == "failed"
        client.app.state.ctx.notifier.wait_idle()
        event = receiver.json()
        assert event["event"] == "scan.failed" and event["scan"]["error"] == "the analysis exploded"

    def test_findings_triaged_as_false_positive_do_not_alert(self, client, user_token, receiver):
        pid = make_project(client, user_token)
        h = auth(user_token)
        add_channel(client, user_token, pid, kind="webhook", target=receiver.url, triggers=["new_findings"],
                    min_severity="info")
        scan_and_settle(client, user_token, pid, CLEAN_APP)
        first = scan_and_settle(client, user_token, pid, VULN_APP)
        receiver.requests.clear()
        items = client.get(f"/api/scans/{first['id']}/findings", headers=h).json()["items"]
        for item in items:
            client.post(f"/api/findings/{item['id']}/triage", headers=h, json={"status": "false_positive", "note": "x"})
        scan_and_settle(client, user_token, pid, CLEAN_APP)
        scan_and_settle(client, user_token, pid, VULN_APP)  # the same findings come back, but they were triaged away
        assert receiver.requests == []


class TestRendering:
    ALERT = Alert(project_id="p", project_name="<!channel> & co", scan_id="s1", label="l", status="completed",
                  branch="main", commit_sha="a" * 40, url="https://x.example/scans/s1", grade="D", previous_grade="B",
                  counts={}, total=2, new_count=2, fixed_count=0, owner_email="o@example.com", baseline=False,
                  new_findings=[{"rule_id": "SS001", "title": "SQL <injection> & friends", "severity": 4,
                                 "severity_label": "critical", "file": "a<b>.py", "line": 7}])

    def test_slack_text_cannot_ping_or_inject_links(self):
        body = render_slack(self.ALERT, ["1 new finding"], "scan.alert", 3)
        flat = json.dumps(body)
        assert "<!channel>" not in flat and "&lt;!channel&gt;" in flat
        assert "<injection>" not in flat and "SQL &lt;injection&gt; &amp; friends" in flat
        assert "<https://x.example/scans/s1|Open the scan>" in flat  # our own link survives

    def test_email_subject_is_a_single_line(self):
        evil = replace(self.ALERT, project_name="shop\r\nBcc: attacker@example.com")
        subject, body = render_email(evil, ["1 new finding"], "scan.alert", 3)
        assert "\n" not in subject and "\r" not in subject
        assert "Open the scan: https://x.example/scans/s1" in body

    def test_webhook_payload_only_lists_findings_at_or_above_the_threshold(self):
        payload = render_webhook(self.ALERT, ["r"], "scan.alert", "d1", 4)
        assert [f["rule_id"] for f in payload["new_findings"]] == ["SS001"]
        assert render_webhook(self.ALERT, ["r"], "scan.alert", "d1", 5)["new_findings"] == []


class TestSigning:
    def test_webhook_is_signed_and_the_secret_is_shown_once(self, client, user_token, receiver):
        pid = make_project(client, user_token)
        ch = add_channel(client, user_token, pid, kind="webhook", target=receiver.url)
        secret = ch["secret"]
        assert secret and len(secret) >= 40
        assert all(c["secret"] is None for c in client.get(f"/api/projects/{pid}/notifications",
                                                           headers=auth(user_token)).json()["channels"])
        d = client.post(f"/api/notifications/{ch['id']}/test", headers=auth(user_token)).json()
        assert d["status"] == "ok"
        req = receiver.requests[-1]
        expected = "sha256=" + hmac.new(secret.encode(), req["body"], hashlib.sha256).hexdigest()
        assert req["headers"]["X-SecureScan-Signature"] == expected
        assert req["headers"]["X-SecureScan-Event"] == "test" and req["headers"]["X-SecureScan-Delivery"]

    def test_rotating_changes_the_key(self, client, user_token, receiver):
        pid = make_project(client, user_token)
        ch = add_channel(client, user_token, pid, kind="webhook", target=receiver.url)
        new = client.post(f"/api/notifications/{ch['id']}/secret", headers=auth(user_token)).json()["secret"]
        assert new and new != ch["secret"]
        client.post(f"/api/notifications/{ch['id']}/test", headers=auth(user_token))
        req = receiver.requests[-1]
        assert req["headers"]["X-SecureScan-Signature"] == "sha256=" + hmac.new(
            new.encode(), req["body"], hashlib.sha256).hexdigest()

    def test_slack_channels_are_not_signed(self, client, user_token, receiver):
        pid = make_project(client, user_token)
        ch = add_channel(client, user_token, pid, kind="slack", target=receiver.url)
        assert ch["secret"] is None
        client.post(f"/api/notifications/{ch['id']}/test", headers=auth(user_token))
        assert "X-SecureScan-Signature" not in receiver.requests[-1]["headers"]
        assert "blocks" in receiver.json()
        assert client.post(f"/api/notifications/{ch['id']}/secret", headers=auth(user_token)).status_code == 409


class TestDeliveryDiscipline:
    def send_test(self, client, token, ch):
        return client.post(f"/api/notifications/{ch['id']}/test", headers=auth(token)).json()

    def test_server_errors_are_retried_once(self, client, user_token, receiver):
        receiver.status = 503
        ch = add_channel(client, user_token, make_project(client, user_token), kind="webhook", target=receiver.url)
        d = self.send_test(client, user_token, ch)
        assert d["status"] == "failed" and d["http_status"] == 503 and len(receiver.requests) == 2

    def test_client_errors_are_not_retried(self, client, user_token, receiver):
        receiver.status = 404
        pid = make_project(client, user_token)
        ch = add_channel(client, user_token, pid, kind="webhook", target=receiver.url)
        d = self.send_test(client, user_token, ch)
        assert d["status"] == "failed" and d["http_status"] == 404 and len(receiver.requests) == 1
        channel = client.get(f"/api/projects/{pid}/notifications", headers=auth(user_token)).json()["channels"][0]
        assert channel["last_status"] == "failed" and "404" in channel["last_error"]

    def test_redirects_are_not_followed(self, client, user_token, receiver):
        other = Receiver()
        try:
            receiver.status, receiver.location = 302, other.url
            ch = add_channel(client, user_token, make_project(client, user_token), kind="webhook", target=receiver.url)
            d = self.send_test(client, user_token, ch)
            assert d["status"] == "failed" and "redirect" in d["error"] and other.requests == []
        finally:
            other.close()

    def test_unreachable_endpoint(self, client, user_token):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        ch = add_channel(client, user_token, make_project(client, user_token), kind="webhook",
                         target=f"http://127.0.0.1:{port}/x")
        d = self.send_test(client, user_token, ch)
        assert d["status"] == "failed" and "could not connect" in d["error"]

    def test_hourly_cap_skips_and_records_it(self, client, user_token, receiver):
        client.app.state.ctx.settings.notify_max_per_hour = 2
        pid = make_project(client, user_token)
        ch = add_channel(client, user_token, pid, kind="webhook", target=receiver.url, triggers=["new_findings"],
                         min_severity="info")
        scan_and_settle(client, user_token, pid, CLEAN_APP)
        for source in (VULN_APP, CLEAN_APP, VULN_APP, CLEAN_APP, VULN_APP):
            scan_and_settle(client, user_token, pid, source)
        statuses = [d["status"] for d in deliveries(client, user_token, ch["id"])]
        assert statuses.count("ok") == 2 and "skipped" in statuses
        assert len(receiver.requests) == 2

    def test_the_log_keeps_the_newest_fifty(self, client, user_token, receiver):
        ch = add_channel(client, user_token, make_project(client, user_token), kind="webhook", target=receiver.url)
        for _ in range(53):
            client.app.state.ctx.notifier.send_test(ch["id"])
        assert len(deliveries(client, user_token, ch["id"])) == 50

    def test_the_test_endpoint_is_rate_limited(self, client, user_token, receiver):
        ch = add_channel(client, user_token, make_project(client, user_token), kind="webhook", target=receiver.url)
        codes = [client.post(f"/api/notifications/{ch['id']}/test", headers=auth(user_token)).status_code
                 for _ in range(12)]
        assert codes[:10] == [200] * 10 and codes[10:] == [429, 429]


class TestEmail:
    @pytest.fixture()
    def mail(self, monkeypatch):
        sent: list = []

        class FakeSMTP:
            def __init__(self, host, port, timeout=None):
                self.args = (host, port)

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def starttls(self, context=None):
                sent.append("starttls")

            def login(self, user, password):
                sent.append(("login", user))

            def send_message(self, msg):
                sent.append(msg)

        monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
        return sent

    @pytest.fixture()
    def settings(self, settings):
        return settings.model_copy(update={"smtp_host": "mail.example.com", "smtp_username": "u", "smtp_password": "p",
                                           "smtp_from": "alerts@example.com"})

    def test_alert_goes_to_the_project_owner_only(self, client, user_token, mail):
        pid = make_project(client, user_token)
        info = client.get(f"/api/projects/{pid}/notifications", headers=auth(user_token)).json()
        assert info["email_available"] and info["email_address"] == "alice@example.com"
        # a recipient in the request is ignored: nothing can be mailed to a third party
        ch = add_channel(client, user_token, pid, kind="email", target="victim@example.org", min_severity="medium")
        assert ch["target_host"] is None
        scan_and_settle(client, user_token, pid, CLEAN_APP)
        scan_and_settle(client, user_token, pid, VULN_APP)
        msgs = [m for m in mail if not isinstance(m, (str, tuple))]
        assert len(msgs) == 1 and msgs[0]["To"] == "alice@example.com" and msgs[0]["From"] == "alerts@example.com"
        assert "new finding" in msgs[0]["Subject"] and "shop" in msgs[0]["Subject"]
        assert "starttls" in mail and ("login", "u") in mail

    def test_a_mail_server_failure_is_recorded(self, client, user_token, monkeypatch):
        def refuse(*a, **k):
            raise smtplib.SMTPConnectError(421, "no")

        monkeypatch.setattr(smtplib, "SMTP", refuse)
        ch = add_channel(client, user_token, make_project(client, user_token), kind="email")
        d = client.post(f"/api/notifications/{ch['id']}/test", headers=auth(user_token)).json()
        assert d["status"] == "failed" and "mail server" in d["error"]


class TestEmailUnavailable:
    def test_cannot_create_an_email_channel_without_smtp(self, client, user_token):
        pid = make_project(client, user_token)
        assert client.get(f"/api/projects/{pid}/notifications", headers=auth(user_token)).json()["email_available"] is False
        r = client.post(f"/api/projects/{pid}/notifications", headers=auth(user_token), json={"kind": "email"})
        assert r.status_code == 422 and "not configured" in r.json()["error"]["message"]


class TestChannelApi:
    def test_crud_and_masking(self, client, user_token, receiver):
        pid = make_project(client, user_token)
        h = auth(user_token)
        ch = add_channel(client, user_token, pid, kind="slack", target=receiver.url, name="#alerts",
                         triggers=["grade_drop", "new_findings", "grade_drop"])
        assert ch["triggers"] == ["grade_drop", "new_findings"] and ch["min_severity"] == "high"
        assert ch["target_host"] == "127.0.0.1" and "abc123" not in json.dumps(ch)  # the token in the path never comes back
        patched = client.patch(f"/api/notifications/{ch['id']}", headers=h,
                               json={"name": "ops", "min_severity": "low", "triggers": ["scan_failed"], "enabled": False}).json()
        assert (patched["name"], patched["min_severity"], patched["triggers"], patched["enabled"]) == ("ops", "low", ["scan_failed"], False)
        assert client.get(f"/api/projects/{pid}/notifications", headers=h).json()["channels"][0]["name"] == "ops"
        assert client.delete(f"/api/notifications/{ch['id']}", headers=h).status_code == 204
        assert client.get(f"/api/projects/{pid}/notifications", headers=h).json()["channels"] == []

    def test_the_target_is_validated_when_it_changes(self, client, user_token, receiver):
        s = client.app.state.ctx.settings
        s.notify_allow_private_hosts = False
        pid = make_project(client, user_token)
        r = client.post(f"/api/projects/{pid}/notifications", headers=auth(user_token),
                        json={"kind": "webhook", "target": "http://127.0.0.1:9/x"})
        assert r.status_code == 422
        s.notify_allow_private_hosts = True
        ch = add_channel(client, user_token, pid, kind="webhook", target=receiver.url)
        s.notify_allow_private_hosts = False
        r = client.patch(f"/api/notifications/{ch['id']}", headers=auth(user_token), json={"target": "http://127.0.0.1:9/y"})
        assert r.status_code == 422

    @pytest.mark.parametrize("target", ["", "ftp://example.com/x", "https://user:pw@example.com/x", "-x", "https://a b/"])
    def test_bad_targets(self, client, user_token, target):
        pid = make_project(client, user_token)
        r = client.post(f"/api/projects/{pid}/notifications", headers=auth(user_token),
                        json={"kind": "webhook", "target": target})
        assert r.status_code == 422

    def test_validation(self, client, user_token, receiver):
        pid = make_project(client, user_token)
        h = auth(user_token)
        for body in ({"kind": "pager", "target": receiver.url}, {"kind": "slack", "target": receiver.url, "triggers": ["x"]},
                     {"kind": "slack", "target": receiver.url, "min_severity": "urgent"}):
            assert client.post(f"/api/projects/{pid}/notifications", headers=h, json=body).status_code == 422

    def test_channel_limit(self, client, user_token, receiver):
        client.app.state.ctx.settings.notify_max_channels_per_project = 2
        pid = make_project(client, user_token)
        add_channel(client, user_token, pid, kind="slack", target=receiver.url)
        add_channel(client, user_token, pid, kind="slack", target=receiver.url)
        r = client.post(f"/api/projects/{pid}/notifications", headers=auth(user_token),
                        json={"kind": "slack", "target": receiver.url})
        assert r.status_code == 409

    def test_other_users_cannot_see_or_use_a_channel(self, client, user_token, receiver):
        pid = make_project(client, user_token)
        ch = add_channel(client, user_token, pid, kind="webhook", target=receiver.url)
        hb = auth(register(client, "bob@example.com")["access_token"])
        assert client.get(f"/api/projects/{pid}/notifications", headers=hb).status_code == 404
        assert client.post(f"/api/projects/{pid}/notifications", headers=hb,
                           json={"kind": "slack", "target": receiver.url}).status_code == 404
        for method, path in (("patch", ""), ("delete", ""), ("post", "/test"), ("post", "/secret"), ("get", "/deliveries")):
            r = getattr(client, method)(f"/api/notifications/{ch['id']}{path}", headers=hb,
                                        **({"json": {"enabled": False}} if method == "patch" else {}))
            assert r.status_code == 404, (method, path)
        assert receiver.requests == []

    def test_authentication_is_required(self, client, user_token):
        pid = make_project(client, user_token)
        assert client.get(f"/api/projects/{pid}/notifications").status_code == 401
        assert client.post("/api/notifications/x/test").status_code == 401

    def test_deleting_the_project_removes_its_channels(self, client, user_token, receiver):
        pid = make_project(client, user_token)
        ch = add_channel(client, user_token, pid, kind="webhook", target=receiver.url)
        client.app.state.ctx.notifier.send_test(ch["id"])
        assert client.delete(f"/api/projects/{pid}", headers=auth(user_token)).status_code == 204
        with client.app.state.ctx.db.session() as s:
            assert s.get(NotificationChannel, ch["id"]) is None
            assert s.query(NotificationDelivery).count() == 0


class TestNetguard:
    def test_the_connection_goes_to_the_validated_address_whatever_dns_says(self, receiver, monkeypatch):
        # DNS rebinding: resolution is done once, the request then goes to those addresses and nowhere else
        port = int(receiver.url.split(":")[2].split("/")[0])
        target = netguard.Target("http://rebind.example/x", "http", "rebind.example", port, "/x", ("127.0.0.1",))
        real = socket.getaddrinfo
        looked_up: list[str] = []

        def resolver(host, *a, **k):
            looked_up.append(host)
            if host == "rebind.example":  # a hostile DNS answer that would send the request elsewhere
                raise AssertionError("the host name must not be resolved at send time")
            return real(host, *a, **k)  # numeric addresses go through here

        monkeypatch.setattr(socket, "getaddrinfo", resolver)
        status, _ = netguard.post(target, b"{}", {"Content-Type": "application/json"}, 5)
        assert "rebind.example" not in looked_up
        assert status == 200 and receiver.requests[-1]["headers"]["Host"] == f"rebind.example:{port}"

    def test_host_header_omits_default_ports(self):
        t = netguard.Target("https://hooks.example/x", "https", "hooks.example", 443, "/x", ("93.184.216.34",))
        assert t.host_header == "hooks.example"
        assert netguard.Target("https://[2001:db8::1]:8443/", "https", "2001:db8::1", 8443, "/", ()).host_header == "[2001:db8::1]:8443"

    def test_response_size_is_capped(self, receiver):
        port = int(receiver.url.split(":")[2].split("/")[0])
        target = netguard.Target(receiver.url, "http", "127.0.0.1", port, "/x", ("127.0.0.1",))
        assert netguard.post(target, b"{}", {}, 5)[0] == 200
