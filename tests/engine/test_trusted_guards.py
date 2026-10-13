"""Equality and containment guards against values that are not literals."""

from __future__ import annotations

from tests.engine.helpers import FLASK_HEAD, rule_ids

PATH_HEAD = FLASK_HEAD + """
from pathlib import Path
from flask import abort, send_file

ROOT = Path("/srv/storage").resolve()
"""


class TestPathContainment:
    def test_base_or_inside_base_is_accepted(self):
        src = PATH_HEAD + """
def safe_join(base, name):
    candidate = (base / name).resolve()
    if base not in candidate.parents and candidate != base:
        abort(403)
    return candidate

@app.route("/f/<path:name>")
def view(name):
    return send_file(safe_join(ROOT, name))
"""
        assert "SS004" not in rule_ids(src)

    def test_or_form_of_the_same_check(self):
        # the equivalent `or` spelling: what remains is strictly inside base
        src = PATH_HEAD + """
def join(base, name):
    candidate = (base / name).resolve()
    if base not in candidate.parents or candidate == base:
        abort(403)
    return candidate

@app.route("/f/<path:name>")
def view(name):
    return send_file(join(ROOT, name))
"""
        assert "SS004" not in rule_ids(src)

    def test_missing_normalisation_still_reports(self):
        src = PATH_HEAD + """
def safe_join(base, name):
    candidate = base / name
    if base not in candidate.parents and candidate != base:
        abort(403)
    return candidate

@app.route("/f/<path:name>")
def view(name):
    return send_file(safe_join(ROOT, name))
"""
        assert "SS004" in rule_ids(src)  # candidate was never resolved, so ".." can still escape


class TestEqualityAgainstVariables:
    def test_equal_to_a_trusted_variable(self):
        src = FLASK_HEAD + """
import os, shlex
EXPECTED = os.environ.get("EXPECTED", "status")

@app.route("/x")
def view():
    cmd = request.args["c"]
    if cmd != EXPECTED:
        abort(400)
    os.system("run " + cmd)
    return "ok"

from flask import abort
"""
        assert "SS002" not in rule_ids(src)

    def test_equal_to_a_tainted_variable_proves_nothing(self):
        src = FLASK_HEAD + """
import os
from flask import abort

@app.route("/x")
def view():
    cmd = request.args["c"]
    other = request.args["d"]
    if cmd != other:
        abort(400)
    os.system("run " + cmd)
    return "ok"
"""
        assert "SS002" in rule_ids(src)

    def test_equal_to_a_field_of_a_tainted_object(self):
        src = FLASK_HEAD + """
import os
from flask import abort

@app.route("/x")
def view():
    body = request.get_json()
    cmd = request.args["c"]
    if cmd != body.token:
        abort(400)
    os.system("run " + cmd)
    return "ok"
"""
        assert "SS002" in rule_ids(src)

    def test_equal_to_a_call_result_is_not_assumed_trusted(self):
        src = FLASK_HEAD + """
import os
from flask import abort

@app.route("/x")
def view():
    cmd = request.args["c"]
    if cmd != load_expected():
        abort(400)
    os.system("run " + cmd)
    return "ok"

def load_expected():
    return "x"
"""
        assert "SS002" in rule_ids(src)

    def test_the_guarded_branch_itself_is_not_trusted(self):
        # inside the branch that handles the *mismatch* nothing is proven
        src = FLASK_HEAD + """
import os
EXPECTED = "status"

@app.route("/x")
def view():
    cmd = request.args["c"]
    if cmd != EXPECTED:
        os.system("run " + cmd)
    return "ok"
"""
        assert "SS002" in rule_ids(src)


class TestContainmentInVariables:
    def test_membership_in_a_configured_collection(self):
        src = FLASK_HEAD + """
import os
from flask import abort

ALLOWED = [n.strip() for n in os.environ.get("ALLOWED", "").split(",")]

@app.route("/x")
def view():
    name = request.args["n"]
    if name not in ALLOWED:
        abort(400)
    os.system("run " + name)
    return "ok"
"""
        assert "SS002" not in rule_ids(src)

    def test_membership_in_attacker_controlled_data(self):
        src = FLASK_HEAD + """
import os
from flask import abort

@app.route("/x")
def view():
    data = request.get_json()
    name = request.args["n"]
    if name not in data:
        abort(400)
    os.system("run " + name)
    return "ok"
"""
        assert "SS002" in rule_ids(src)

    def test_membership_in_a_collection_built_from_input(self):
        src = FLASK_HEAD + """
import os
from flask import abort

@app.route("/x")
def view():
    names = request.args.getlist("n")
    name = request.args["n"]
    if name not in names:
        abort(400)
    os.system("run " + name)
    return "ok"
"""
        assert "SS002" in rule_ids(src)
