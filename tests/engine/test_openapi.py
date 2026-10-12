"""OpenAPI/connexion entry points."""

from __future__ import annotations

from tests.engine.helpers import scan_project

SPEC = """
openapi: 3.0.1
info: {title: t, version: "1"}
paths:
  /users/{username}:
    get:
      operationId: handlers.users.get_user
      parameters:
        - {name: username, in: path, required: true, schema: {type: string}}
  /items/{item_id}:
    get:
      operationId: handlers.users.get_item
      parameters:
        - {name: item_id, in: path, required: true, schema: {type: integer}}
"""

HANDLERS = """
import sqlite3

def get_user(username):
    cur = sqlite3.connect("x").cursor()
    cur.execute("SELECT * FROM u WHERE n = '%s'" % username)

def get_item(item_id):
    cur = sqlite3.connect("x").cursor()
    cur.execute("SELECT * FROM i WHERE id = %s" % item_id)
"""


def test_operation_ids_become_entry_points_and_integer_params_are_validated():
    res = scan_project({"openapi.yml": SPEC, "handlers/__init__.py": "", "handlers/users.py": HANDLERS})
    sqli = [f for f in res.findings if f.rule_id == "SS001"]
    assert len(sqli) == 1
    assert "get_user" in sqli[0].traces[0].steps[0].message


def test_without_spec_nothing_is_reported_by_default():
    res = scan_project({"handlers/__init__.py": "", "handlers/users.py": HANDLERS})
    assert not [f for f in res.findings if f.rule_id == "SS001"]


def test_connexion_router_controller_extension():
    spec = """
swagger: "2.0"
info: {title: t, version: "1"}
paths:
  /run:
    x-swagger-router-controller: handlers.cmd
    post:
      operationId: run
      parameters:
        - {name: body, in: body, schema: {type: object}}
"""
    handlers = "import os\n\ndef run(body):\n    os.system(body['c'])\n"
    res = scan_project({"swagger.yaml": spec, "handlers/__init__.py": "", "handlers/cmd.py": handlers})
    assert any(f.rule_id == "SS002" for f in res.findings)
