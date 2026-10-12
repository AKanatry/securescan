"""Attack-surface inventory."""

from __future__ import annotations

from tests.engine.helpers import scan, scan_project

SRC = """
from flask import Flask, request
from flask_login import login_required
import os
app = Flask(__name__)

@app.route("/ping/<host>", methods=["GET", "POST"])
def ping(host):
    os.system("ping " + host)
    return "ok"

@app.get("/items/<int:item_id>")
@login_required
def item(item_id):
    return "x"

@app.route("/q")
def q():
    os.system(request.args["c"])
    return "ok"
"""


def test_routes_methods_auth_params_and_reachable_findings():
    eps = {e["route"]: e for e in scan(SRC).entry_points}
    assert eps["/ping/<host>"]["methods"] == ["GET", "POST"] and eps["/ping/<host>"]["severity"] == "critical"
    assert eps["/ping/<host>"]["params"] == [{"name": "host", "validated": False}]
    assert eps["/items/<int:item_id>"]["auth"] == "required"
    assert eps["/items/<int:item_id>"]["auth_via"] == "@login_required"
    assert eps["/q"]["auth"] == "unknown" and eps["/q"]["auth_via"] is None  # no evidence is not "public"
    assert eps["/items/<int:item_id>"]["params"][0]["validated"] is True  # int converter
    assert eps["/items/<int:item_id>"]["findings"] == []
    assert len(eps["/q"]["findings"]) == 1
    # most dangerous endpoints first
    assert [e["route"] for e in scan(SRC).entry_points][-1] == "/items/<int:item_id>"


def test_auth_is_recognised_inside_the_handler_body():
    src = """
from flask import Flask, abort, request
app = Flask(__name__)

@app.route("/me")
def me():
    user = token_validator(request.headers.get("Authorization"))
    return user

@app.route("/admin")
def admin():
    if not request.user.is_staff:
        abort(403)
    return "ok"

@app.route("/gate")
def gate():
    abort(401)

@app.route("/open")
def open_():
    abort(404)  # not an authentication check
    return "ok"
"""
    eps = {e["route"]: (e["auth"], e["auth_via"]) for e in scan(src).entry_points}
    assert eps["/me"] == ("required", "calls token_validator()")
    assert eps["/admin"] == ("required", "checks is_staff")
    assert eps["/gate"] == ("required", "rejects with abort()")
    assert eps["/open"] == ("unknown", None)


def test_openapi_operations_become_entry_points_with_route_and_method():
    spec = """
openapi: 3.0.1
info: {title: t, version: "1"}
paths:
  /users/{name}:
    get:
      operationId: handlers.get_user
      parameters:
        - {name: name, in: path, required: true, schema: {type: string}}
"""
    handlers = "import os\n\ndef get_user(name):\n    os.system(name)\n"
    eps = scan_project({"openapi.yml": spec, "handlers.py": handlers}).entry_points
    assert eps[0]["route"] == "/users/{name}" and eps[0]["methods"] == ["GET"] and eps[0]["severity"] == "critical"
    assert eps[0]["auth"] == "unknown"


def test_openapi_auth_comes_from_security_requirements_or_the_handler_body():
    spec = """
openapi: 3.0.1
info: {title: t, version: "1"}
security:
  - bearerAuth: []
paths:
  /a:
    get: {operationId: handlers.a}
  /b:
    get:
      operationId: handlers.b
      security: []
  /c:
    get: {operationId: handlers.c, security: [{apiKey: []}]}
  /d:
    get:
      operationId: handlers.d
      security: []
"""
    handlers = """
def a(): pass
def b(): pass
def c(): pass
def d():
    token_validator("x")
"""
    eps = {e["route"]: (e["auth"], e["auth_via"]) for e in scan_project({"openapi.yml": spec, "handlers.py": handlers}).entry_points}
    assert eps["/a"] == ("required", "OpenAPI bearerAuth")  # document-level default
    assert eps["/b"] == ("unknown", None)  # explicitly public, no other evidence
    assert eps["/c"] == ("required", "OpenAPI apiKey")  # operation-level override
    assert eps["/d"] == ("required", "calls token_validator()")  # falls back to the handler body


def test_class_based_view_methods_and_non_handlers():
    src = """
from django.views import View
import os

class V(View):
    def post(self, request, slug):
        os.system(slug)

def helper(x):
    os.system(x)
"""
    eps = scan(src).entry_points
    assert [(e["name"], e["methods"]) for e in eps] == [("V.post", ["POST"])]
