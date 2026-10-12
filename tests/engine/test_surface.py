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
    assert eps["/items/<int:item_id>"]["auth"] is True
    assert eps["/items/<int:item_id>"]["params"][0]["validated"] is True  # int converter
    assert eps["/items/<int:item_id>"]["findings"] == []
    assert len(eps["/q"]["findings"]) == 1
    # most dangerous endpoints first
    assert [e["route"] for e in scan(SRC).entry_points][-1] == "/items/<int:item_id>"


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
