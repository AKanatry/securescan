"""Calls through variables that hold functions: aliases, functools.partial, returned closures and named lambdas."""

from __future__ import annotations

from tests.engine.helpers import FLASK_HEAD, findings, rule_ids, scan, scan_project


class TestAliases:
    def test_alias_of_a_sink(self):
        src = FLASK_HEAD + """
import os

@app.route("/x")
def view():
    run = os.system
    run(request.args["c"])
    return "ok"
"""
        assert "SS002" in rule_ids(src)

    def test_alias_of_a_project_function(self):
        src = FLASK_HEAD + """
import os

def execute(cmd):
    os.system(cmd)

@app.route("/x")
def view():
    go = execute
    go(request.args["c"])
    return "ok"
"""
        f = findings(src, "SS002")
        assert len(f) == 1 and f[0].location.line == 7  # reported where the vulnerable call is

    def test_chained_aliases(self):
        src = FLASK_HEAD + """
import os

@app.route("/x")
def view():
    a = os.system
    b = a
    b(request.args["c"])
    return "ok"
"""
        assert "SS002" in rule_ids(src)

    def test_module_level_alias(self):
        src = FLASK_HEAD + """
import os

RUN = os.system

@app.route("/x")
def view():
    RUN(request.args["c"])
    return "ok"
"""
        assert "SS002" in rule_ids(src)

    def test_bound_method_alias_keeps_the_receiver(self):
        src = FLASK_HEAD + """
import os

class Runner:
    def __init__(self):
        self.prefix = "echo "

    def go(self, arg):
        os.system(self.prefix + arg)

@app.route("/x")
def view():
    r = Runner()
    call = r.go
    call(request.args["c"])
    return "ok"
"""
        assert "SS002" in rule_ids(src)

    def test_alias_across_modules(self):
        res = scan_project({
            "util.py": """
                import os
                def execute(cmd):
                    os.system(cmd)
            """,
            "app.py": FLASK_HEAD + """
from util import execute

@app.route("/x")
def view():
    go = execute
    go(request.args["c"])
    return "ok"
""",
        })
        assert "SS002" in {f.rule_id for f in res.findings}

    def test_sanitised_input_stays_clean_through_an_alias(self):
        src = FLASK_HEAD + """
import os, shlex

@app.route("/x")
def view():
    run = os.system
    run("echo " + shlex.quote(request.args["c"]))
    return "ok"
"""
        assert "SS002" not in rule_ids(src)

    def test_rebound_alias_is_not_followed(self):
        # `run` is bound twice, so it is not known to be os.system at the call
        src = FLASK_HEAD + """
import os

@app.route("/x")
def view():
    run = os.system
    run = print
    run(request.args["c"])
    return "ok"
"""
        assert "SS002" not in rule_ids(src)

    def test_alias_of_a_parameter_is_not_resolved(self):
        src = FLASK_HEAD + """
@app.route("/x")
def view():
    return apply(print)

def apply(callback):
    cb = callback
    cb(request.args["c"])
    return "ok"
"""
        assert not rule_ids(src) & {"SS002"}


class TestPartial:
    def test_partial_binding_shell_true(self):
        src = FLASK_HEAD + """
import functools, subprocess

@app.route("/x")
def view():
    sh = functools.partial(subprocess.run, shell=True)
    sh("ping " + request.args["h"])
    return "ok"
"""
        assert "SS002" in rule_ids(src)

    def test_partial_binding_a_tainted_leading_argument(self):
        src = FLASK_HEAD + """
import functools, os

def execute(cmd, suffix):
    os.system(cmd + suffix)

@app.route("/x")
def view():
    go = functools.partial(execute, request.args["c"])
    go(" --safe")
    return "ok"
"""
        assert "SS002" in rule_ids(src)

    def test_partial_with_constant_arguments_is_clean(self):
        src = FLASK_HEAD + """
import functools, os

def execute(cmd, suffix):
    os.system(cmd + suffix)

@app.route("/x")
def view():
    go = functools.partial(execute, "ls")
    go(" -l")
    return "ok"
"""
        assert "SS002" not in rule_ids(src)

    def test_partial_keyword_binding_maps_to_the_right_parameter(self):
        src = FLASK_HEAD + """
import functools, os

def execute(cmd, label=""):
    os.system(cmd)

@app.route("/x")
def view():
    go = functools.partial(execute, label=request.args["l"])
    go("ls")
    return "ok"
"""
        assert "SS002" not in rule_ids(src)  # the tainted value lands in `label`, which never reaches the sink


class TestClosures:
    def test_returned_closure_carries_the_argument_to_the_inner_sink(self):
        src = FLASK_HEAD + """
import os

def make_runner(prefix):
    def run(arg):
        os.system(prefix + arg)
    return run

@app.route("/x")
def view():
    runner = make_runner("ls ")
    runner(request.args["d"])
    return "ok"
"""
        f = findings(src, "SS002")
        assert len(f) == 1 and f[0].location.line == 8

    def test_factory_returning_different_functions_is_not_guessed(self):
        src = FLASK_HEAD + """
import os

def make(kind):
    def a(x):
        os.system(x)
    def b(x):
        print(x)
    return a if kind else b

@app.route("/x")
def view():
    runner = make(request.args["k"])
    runner("ls")
    return "ok"
"""
        assert "SS002" not in rule_ids(src)


class TestLambdas:
    def test_named_lambda_with_a_sink(self):
        src = FLASK_HEAD + """
import os

@app.route("/x")
def view():
    run = lambda c: os.system(c)
    run(request.args["c"])
    return "ok"
"""
        f = findings(src, "SS002")
        assert len(f) == 1 and f[0].location.line == 8

    def test_named_lambda_returning_tainted_data(self):
        src = FLASK_HEAD + """
import os

@app.route("/x")
def view():
    build = lambda c: "run " + c
    os.system(build(request.args["c"]))
    return "ok"
"""
        assert "SS002" in rule_ids(src)

    def test_module_level_lambda(self):
        src = FLASK_HEAD + """
import os

run = lambda c: os.system(c)

@app.route("/x")
def view():
    run(request.args["c"])
    return "ok"
"""
        assert "SS002" in rule_ids(src)

    def test_lambda_that_sanitises(self):
        src = FLASK_HEAD + """
import os, shlex

@app.route("/x")
def view():
    run = lambda c: os.system("echo " + shlex.quote(c))
    run(request.args["c"])
    return "ok"
"""
        assert "SS002" not in rule_ids(src)

    def test_lambda_does_not_become_a_finding_without_a_tainted_caller(self):
        src = """
import os

run = lambda c: os.system(c)
run("ls")
"""
        assert "SS002" not in {f.rule_id for f in scan(src).findings}
