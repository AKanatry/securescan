"""Inter-procedural analysis: summaries, classes, recursion, multi-module projects."""

from __future__ import annotations

from tests.engine.helpers import FLASK_HEAD, rule_ids, scan, scan_project


def test_flow_through_helper_returning_value():
    src = FLASK_HEAD + '''
import os

def build(cmd):
    return "run " + cmd

@app.route("/x")
def view():
    os.system(build(request.args["c"]))
    return "ok"
'''
    assert "SS002" in rule_ids(src)


def test_flow_into_helper_sink_reports_at_sink_with_call_trace():
    src = FLASK_HEAD + '''
import os

def run(cmd):
    os.system(cmd)

@app.route("/x")
def view():
    run(request.args["c"])
    return "ok"
'''
    res = scan(src)
    f = next(x for x in res.findings if x.rule_id == "SS002")
    assert f.location.line == 7  # reported where the vulnerable call is, inside the helper
    kinds = [s.kind for s in f.traces[0].steps]
    assert kinds[0] == "source" and "call" in kinds and kinds[-1] == "sink"
    assert "interprocedural" in f.tags


def test_sanitizer_inside_helper_is_respected():
    src = FLASK_HEAD + '''
import os, shlex

def run(cmd):
    os.system("echo " + shlex.quote(cmd))

@app.route("/x")
def view():
    run(request.args["c"])
    return "ok"
'''
    assert "SS002" not in rule_ids(src)


def test_helper_that_discards_argument_is_safe():
    src = FLASK_HEAD + '''
import os

def ignore(x):
    return "constant"

@app.route("/x")
def view():
    os.system(ignore(request.args["c"]))
    return "ok"
'''
    assert "SS002" not in rule_ids(src)


def test_two_level_call_chain():
    src = FLASK_HEAD + '''
import os

def level2(c):
    os.system(c)

def level1(c):
    level2("x " + c)

@app.route("/x")
def view():
    level1(request.args["c"])
    return "ok"
'''
    assert "SS002" in rule_ids(src)


def test_recursion_terminates_and_propagates():
    src = FLASK_HEAD + '''
import os

def walk(n, acc):
    if n == 0:
        return acc
    return walk(n - 1, acc + "x")

@app.route("/x")
def view():
    os.system(walk(3, request.args["c"]))
    return "ok"
'''
    assert "SS002" in rule_ids(src)


def test_mutual_recursion_terminates():
    src = '''
import os, sys

def a(x, n):
    if n:
        return b(x, n - 1)
    return x

def b(x, n):
    return a(x, n)

os.system(a(sys.argv[1], 3))
'''
    assert "SS002" in rule_ids(src)


def test_keyword_and_default_argument_mapping():
    src = FLASK_HEAD + '''
import os

def run(prefix, cmd="ls"):
    os.system(prefix + cmd)

@app.route("/x")
def view():
    run("echo ", cmd=request.args["c"])
    return "ok"
'''
    assert "SS002" in rule_ids(src)


def test_keyword_only_safe_param_not_flagged():
    src = FLASK_HEAD + '''
import os

def run(prefix, cmd="ls"):
    os.system(prefix + cmd)

@app.route("/x")
def view():
    run("echo ", request.args["c"].isdigit() and "1" or "2")
    return "ok"
'''
    assert "SS002" not in rule_ids(src)


def test_method_call_on_self_and_field_flow():
    src = FLASK_HEAD + '''
import os

class Runner:
    def __init__(self, cmd):
        self.cmd = cmd

    def go(self):
        os.system(self.cmd)

@app.route("/x")
def view():
    Runner(request.args["c"]).go()
    return "ok"
'''
    assert "SS002" in rule_ids(src)


def test_instance_stored_then_method_called():
    src = FLASK_HEAD + '''
import os

class Runner:
    def __init__(self, cmd):
        self.cmd = cmd

    def go(self):
        os.system(self.cmd)

@app.route("/x")
def view():
    r = Runner(request.args["c"])
    r.go()
    return "ok"
'''
    assert "SS002" in rule_ids(src)


def test_class_field_set_in_one_method_used_in_another():
    src = FLASK_HEAD + '''
import os

class Job:
    def load(self):
        self.cmd = request.args["c"]

    def run(self):
        os.system(self.cmd)

@app.route("/x")
def view():
    j = Job()
    j.load()
    j.run()
    return "ok"
'''
    assert "SS002" in rule_ids(src)


def test_inheritance_method_resolution():
    src = FLASK_HEAD + '''
import os

class Base:
    def run(self, c):
        os.system(c)

class Child(Base):
    pass

@app.route("/x")
def view():
    Child().run(request.args["c"])
    return "ok"
'''
    assert "SS002" in rule_ids(src)


def test_nested_function_call():
    src = FLASK_HEAD + '''
import os

@app.route("/x")
def view():
    def inner(c):
        os.system(c)
    inner(request.args["c"])
    return "ok"
'''
    assert "SS002" in rule_ids(src)


def test_module_level_global_taint():
    src = '''
import os, sys

CMD = sys.argv[1]

def run():
    os.system(CMD)
'''
    assert "SS002" in rule_ids(src)


def test_multi_module_flow_with_import_alias():
    files = {
        "app/__init__.py": "",
        "app/util.py": '''
import os

def execute(command):
    os.system(command)
''',
        "app/views.py": '''
from flask import Flask, request
from app import util as u
from app.util import execute

app = Flask(__name__)

@app.route("/a")
def a():
    u.execute(request.args["c"])
    return "ok"

@app.route("/b")
def b():
    execute(request.args["d"])
    return "ok"
''',
    }
    res = scan_project(files)
    sinks = [f for f in res.findings if f.rule_id == "SS002"]
    assert len(sinks) == 1  # one vulnerable line, reached from two callers
    assert sinks[0].location.file == "app/util.py"
    assert len(sinks[0].traces) == 2  # both sources are listed


def test_relative_import_resolution():
    files = {
        "pkg/__init__.py": "",
        "pkg/helpers.py": "import os\n\ndef sh(c):\n    os.system(c)\n",
        "pkg/main.py": "import sys\nfrom .helpers import sh\n\nsh(sys.argv[1])\n",
    }
    assert any(f.rule_id == "SS002" for f in scan_project(files).findings)


def test_function_with_same_name_in_other_module_not_confused():
    files = {
        "a.py": "import os\n\ndef run(c):\n    os.system(c)\n",
        "b.py": "def run(c):\n    return c\n",
        "main.py": "import sys\nfrom b import run\n\nrun(sys.argv[1])\n",
    }
    res = scan_project(files)
    assert not [f for f in res.findings if f.rule_id == "SS002"]


def test_audit_mode_reports_unvalidated_parameter_flow():
    src = '''
import os

def public_api(cmd):
    os.system(cmd)
'''
    assert "SS002" not in rule_ids(src)
    assert "SS002" in rule_ids(src, audit=True)
