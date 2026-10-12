"""List endpoints must issue a constant number of SQL statements, however many projects the user has."""

from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy import event

from tests.server.conftest import VULN_APP, auth, upload, wait_for_scan


def _make_projects(client: TestClient, headers: dict, count: int, start: int = 0) -> None:
    for i in range(start, start + count):
        p = client.post("/api/projects", headers=headers, json={"name": f"p{i}"}).json()
        wait_for_scan(client, upload(client, p["id"], headers, {"app.py": VULN_APP})["id"], headers)


def _statements(client: TestClient, path: str, headers: dict) -> int:
    engine = client.app.state.ctx.db.engine
    seen: list[str] = []

    def record(conn, cursor, statement, *args):
        if statement.lstrip().upper().startswith("SELECT"):
            seen.append(statement)

    event.listen(engine, "before_cursor_execute", record)
    try:
        assert client.get(path, headers=headers).status_code == 200
    finally:
        event.remove(engine, "before_cursor_execute", record)
    return len(seen)


def test_dashboard_and_project_list_do_not_query_per_project(client, user_token):
    h = auth(user_token)
    _make_projects(client, h, 2)
    small = {p: _statements(client, p, h) for p in ("/api/dashboard", "/api/projects")}
    _make_projects(client, h, 4, start=2)
    large = {p: _statements(client, p, h) for p in ("/api/dashboard", "/api/projects")}
    assert large == small, f"query count grew with the number of projects: {small} -> {large}"
