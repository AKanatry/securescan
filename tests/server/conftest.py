from __future__ import annotations

import io
import time
import zipfile
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from securescan_server.config import Settings
from securescan_server.main import create_app

VULN_APP = '''
import hashlib
import os
import sqlite3

from flask import Flask, request

app = Flask(__name__)


@app.route("/user")
def user():
    name = request.args.get("name")
    cur = sqlite3.connect("db").cursor()
    cur.execute("SELECT * FROM users WHERE name = '%s'" % name)
    return "ok"


@app.route("/ping")
def ping():
    os.system("ping " + request.args["host"])
    return "ok"


def digest(data):
    return hashlib.md5(data).hexdigest()
'''

CLEAN_APP = '''
import sqlite3

from flask import Flask, request

app = Flask(__name__)


@app.route("/user")
def user():
    cur = sqlite3.connect("db").cursor()
    cur.execute("SELECT * FROM users WHERE name = ?", (request.args.get("name"),))
    return "ok"
'''


def make_zip(files: dict[str, str | bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


@pytest.fixture()
def settings(tmp_path: Path) -> Settings:
    return Settings(
        environment="test", database_url=f"sqlite:///{(tmp_path / 'test.db').as_posix()}", data_dir=tmp_path / "data",
        secret_key="t" * 48,
        scan_mode="inline", scan_workers=1, log_level="WARNING", log_json=False, metrics_enabled=True,
        max_upload_mb=2, max_extracted_mb=5, max_archive_files=200, login_rate_limit=100,
    )


@pytest.fixture()
def client(settings: Settings) -> Iterator[TestClient]:
    app = create_app(settings)
    with TestClient(app) as c:
        yield c


def register(client: TestClient, email: str = "alice@example.com", password: str = "correct horse battery") -> dict:
    r = client.post("/api/auth/register", json={"email": email, "password": password, "display_name": "Alice"})
    assert r.status_code == 201, r.text
    return r.json()


def auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def replace_cookie(client: TestClient, name: str, value: str, path: str) -> None:
    """Swap a cookie the server set. ``cookies.set`` alone adds a second one under another domain: both are then sent,
    and which one the server reads depends on the HTTP client's version."""
    if client.cookies.get(name) is not None:
        client.cookies.delete(name)
    client.cookies.set(name, value, path=path)
    assert [c.value for c in client.cookies.jar if c.name == name] == [value]


@pytest.fixture()
def user_token(client: TestClient) -> str:
    return register(client)["access_token"]


def wait_for_scan(client: TestClient, scan_id: str, headers: dict, timeout: float = 30.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = client.get(f"/api/scans/{scan_id}", headers=headers)
        assert r.status_code == 200, r.text
        if r.json()["status"] in {"completed", "failed", "cancelled"}:
            return r.json()
        time.sleep(0.05)
    raise AssertionError("scan did not finish in time")


def upload(client: TestClient, project_id: str, headers: dict, files: dict, label: str = "t") -> dict:
    r = client.post(f"/api/projects/{project_id}/scans", headers=headers, data={"label": label},
                    files={"file": ("code.zip", make_zip(files), "application/zip")})
    assert r.status_code == 202, r.text
    return r.json()


@pytest.fixture()
def project(client: TestClient, user_token: str) -> dict:
    r = client.post("/api/projects", headers=auth(user_token), json={"name": "demo", "ai_enabled": True})
    assert r.status_code == 201, r.text
    return r.json()
