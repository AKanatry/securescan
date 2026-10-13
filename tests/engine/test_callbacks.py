"""Functions handed to threads, pools and map(): data flows into them as if they were called directly."""

from __future__ import annotations

import pytest

from tests.engine.helpers import FLASK_HEAD, rule_ids

WORKER = """
import os
from concurrent.futures import ThreadPoolExecutor
import threading, shlex
pool = ThreadPoolExecutor()

def work(host):
    os.system("ping " + host)
"""


def view(body: str) -> str:
    return FLASK_HEAD + WORKER + f"\n@app.route('/a')\ndef a():\n{body}\n    return 'ok'\n"


@pytest.mark.parametrize("call", [
    'threading.Thread(target=work, args=(request.args["h"],)).start()',
    'threading.Thread(target=work, kwargs={"host": request.args["h"]}).start()',
    'threading.Timer(1.0, work, args=[request.args["h"]]).start()',
    'pool.submit(work, request.args["h"])',
    'pool.submit(work, host=request.args["h"])',
    'list(pool.map(work, request.args.getlist("h")))',
    'list(map(work, request.args.getlist("h")))',
    'loop.run_in_executor(None, work, request.args["h"])',
    'pool.apply_async(work, (request.args["h"],))',
])
def test_tainted_argument_reaches_the_sink_in_the_callee(call):
    assert "SS002" in rule_ids(view("    " + call))


@pytest.mark.parametrize("call", [
    'threading.Thread(target=work, args=("localhost",)).start()',
    'pool.submit(work, shlex.quote(request.args["h"]))',
    'pool.submit(work, "fixed")',
    'list(map(work, ["a", "b"]))',
])
def test_constant_or_sanitised_argument_is_clean(call):
    assert "SS002" not in rule_ids(view("    " + call))


class TestLambdas:
    def test_lambda_run_by_a_pool_sees_the_captured_variable(self):
        assert "SS002" in rule_ids(view('    h = request.args["h"]\n    pool.submit(lambda: os.system("ping " + h))'))

    def test_lambda_receives_the_arguments_of_the_api(self):
        assert "SS002" in rule_ids(view('    list(map(lambda c: os.system(c), request.args.getlist("c")))'))

    def test_lambda_that_ignores_its_argument_is_clean(self):
        assert "SS002" not in rule_ids(view('    list(map(lambda c: os.system("ls"), request.args.getlist("c")))'))

    def test_lambda_parameter_shadows_a_tainted_variable(self):
        src = view('    c = request.args["c"]\n    pool.submit(lambda c: os.system(c), "ls")')
        assert "SS002" not in rule_ids(src)

    def test_lambda_registered_with_an_unknown_api_still_sees_captured_taint(self):
        src = view('    h = request.args["h"]\n    button.on_click(lambda: os.system("ping " + h))')
        assert "SS002" in rule_ids(src)

    def test_lambda_parameters_are_not_tainted_by_an_unknown_api(self):
        src = view('    button.on_click(lambda e: os.system(e))')
        assert "SS002" not in rule_ids(src)

    def test_keyword_and_default_binding(self):
        src = view('    pool.submit(lambda *a, **k: os.system(k["cmd"]), cmd=request.args["c"])')
        assert "SS002" in rule_ids(src)


def test_result_of_a_resolved_callable_is_propagated():
    src = FLASK_HEAD + """
import os
from concurrent.futures import ThreadPoolExecutor
pool = ThreadPoolExecutor()

def build(x):
    return "run " + x

@app.route("/a")
def a():
    out = list(map(build, request.args.getlist("c")))
    os.system(out[0])
    return "ok"
"""
    assert "SS002" in rule_ids(src)
