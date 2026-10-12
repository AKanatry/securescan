"""Integration test against a real uvicorn server.

The in-process TestClient waits for the *entire* ASGI call (including post-response dependency teardown), so it
cannot reveal commit/response ordering bugs. Here every request goes over a real socket immediately after the last.
"""

from __future__ import annotations

import socket
import threading
import time

import httpx
import pytest
import uvicorn

from securescan_server.main import create_app
from tests.server.conftest import VULN_APP, make_zip


@pytest.fixture()
def live_server(settings, tmp_path):
    # a file-backed database like a real deployment: the shared in-memory StaticPool connection used by the
    # in-process tests would let one thread's rollback discard another thread's uncommitted write
    settings.database_url = f"sqlite:///{(tmp_path / 'live.db').as_posix()}"
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(create_app(settings), host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(timeout=10)


def test_writes_are_visible_to_the_very_next_request(live_server):
    with httpx.Client(base_url=live_server, timeout=30) as c:
        tok = c.post("/api/auth/register", json={"email": "live@example.com", "password": "correct horse battery"}).json()
        c.headers["Authorization"] = f"Bearer {tok['access_token']}"
        for i in range(15):
            pid = c.post("/api/projects", json={"name": f"p{i}"}).json()["id"]
            # immediately use the resource that was created in the previous response
            r = c.post(f"/api/projects/{pid}/scans", files={"file": ("a.zip", make_zip({"app.py": VULN_APP}))})
            assert r.status_code == 202, (i, r.text)
            assert c.get(f"/api/projects/{pid}").status_code == 200
        # the user created in the first request must also be visible to the very next one
        assert c.get("/api/auth/me").json()["email"] == "live@example.com"
