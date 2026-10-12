"""Regression tests for gaps found by the held-out evaluation (benchmarks/holdout)."""

from __future__ import annotations

import pytest

from tests.engine.helpers import FLASK_HEAD, findings, rule_ids, scan


class TestNoReturnCalls:
    def test_abort_ends_the_path_so_the_guard_holds(self):
        src = FLASK_HEAD + """
import os
from flask import abort

@app.route("/a")
def a():
    n = request.args["n"]
    if not n.isalnum():
        abort(400)
    os.system("echo " + n)
    return "ok"
"""
        assert "SS002" not in rule_ids(src)

    def test_without_abort_the_unguarded_path_continues(self):
        src = FLASK_HEAD + """
import os

@app.route("/a")
def a():
    n = request.args["n"]
    if not n.isalnum():
        print("bad")
    os.system("echo " + n)
    return "ok"
"""
        assert "SS002" in rule_ids(src)

    def test_sys_exit_in_a_cli(self):
        src = "import os, sys\nv = input()\nif not v.isdigit():\n    sys.exit(2)\nos.system('sleep ' + v)\n"
        assert "SS002" not in rule_ids(src)


class TestOpenRedirectIdioms:
    BASE = FLASK_HEAD + "from flask import redirect\n\n@app.route('/go')\ndef go():\n    t = request.args.get('next', '/')\n"

    def test_relative_path_check(self):
        safe = self.BASE + "    if not t.startswith('/') or t.startswith('//'):\n        t = '/'\n    return redirect(t)\n"
        assert "SS009" not in rule_ids(safe)

    def test_only_one_of_the_two_checks_is_not_enough(self):
        only_slash = self.BASE + "    if not t.startswith('/'):\n        t = '/'\n    return redirect(t)\n"
        assert "SS009" in rule_ids(only_slash)  # "//evil.example" starts with "/"

    def test_django_url_validator(self):
        src = """
from django.http import HttpResponseRedirect
from django.utils.http import url_has_allowed_host_and_scheme

def go(request):
    t = request.GET.get("next", "/")
    if url_has_allowed_host_and_scheme(t, allowed_hosts={"example.org"}):
        return HttpResponseRedirect(t)
    return HttpResponseRedirect("/")
"""
        assert "SS009" not in rule_ids(src)


class TestRegexSubSanitizer:
    @pytest.mark.parametrize("pattern", [r"[^a-z0-9]", r"\W+", r"[^\w]", r"[^A-Za-z0-9_-]"])
    def test_stripping_everything_but_safe_characters(self, pattern):
        src = f"import os, re, sys\nname = re.sub(r'{pattern}', '', sys.argv[1])\nos.system('useradd ' + name)\n"
        assert "SS002" not in rule_ids(src)

    @pytest.mark.parametrize("pattern,repl", [(r"[^a-z0-9.]", ""), (r"a", ""), (r"[^a-z]", "x y"), (r"\s+", " ")])
    def test_other_substitutions_do_not_sanitise(self, pattern, repl):
        src = f"import os, re, sys\nname = re.sub(r'{pattern}', '{repl}', sys.argv[1])\nos.system('useradd ' + name)\n"
        assert "SS002" in rule_ids(src)


class TestGuardConjunctions:
    def test_and_condition_negated_requires_every_child_to_guard(self):
        both = FLASK_HEAD + """
import os
from flask import abort

@app.route("/a")
def a():
    n = request.args["n"]
    if not (n.isalnum() and len(n) < 20):
        abort(400)
    os.system("echo " + n)
    return "ok"
"""
        assert "SS002" not in rule_ids(both)
        # `A or B`: the early exit only fires when BOTH checks fail, so one failing check lets n through unguarded
        weak = both.replace("if not (n.isalnum() and len(n) < 20):", "if not n.isalnum() and len(n) > 20:")
        assert "SS002" in rule_ids(weak)


class TestCsrfLocation:
    def test_finding_points_at_the_decorator(self):
        src = "from django.views.decorators.csrf import csrf_exempt\n\n@csrf_exempt\ndef view(request):\n    pass\n"
        f = findings(src, "SS035")[0]
        assert f.location.line == 3


class TestMoreSinksAndSecrets:
    def test_zip_write_is_a_path_sink(self):
        src = FLASK_HEAD + """
import io, zipfile

@app.route("/z")
def z():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.write("/srv/" + request.args["n"])
    return "ok"
"""
        assert "SS004" in rule_ids(src)

    @pytest.mark.parametrize("code", [
        'if user == "admin" and pw == "admin123":\n    pass',
        'import hmac\nsig = hmac.new(b"my-static-signing-key", b"msg", "sha256")',
        'import jwt\njwt.encode({"a": 1}, "static-jwt-secret-value", algorithm="HS256")',
        'whsec = "whsec_9f8e7d6c5b4a39281706f5e4d3c2b1a0"',
    ])
    def test_hardcoded_key_variants(self, code):
        assert "SS040" in rule_ids(code) or "SS042" in rule_ids(code), code

    def test_key_from_environment_is_fine(self):
        assert not rule_ids('import hmac, os\nsig = hmac.new(os.environ["KEY"].encode(), b"m", "sha256")\n')

    def test_one_secret_per_line(self):
        res = scan('app.secret_key = "super-secret-session-key-do-not-share"\n')
        assert sum(f.rule_id == "SS040" for f in res.findings) == 1


class TestGlobalStateAndClosures:
    def test_taint_stashed_in_a_global_reaches_another_handler(self):
        src = FLASK_HEAD + """
import os
_last = None

@app.route("/s", methods=["POST"])
def stash():
    global _last
    _last = request.form["cmd"]
    return "ok"

@app.route("/r")
def run():
    os.system(_last or "true")
    return "ok"
"""
        assert "SS002" in rule_ids(src)

    def test_closure_captured_variable_in_a_thread_target(self):
        src = FLASK_HEAD + """
import os, threading

@app.route("/t")
def t():
    host = request.args["host"]

    def work():
        os.system("nslookup " + host)

    threading.Thread(target=work).start()
    return "ok"
"""
        assert "SS002" in rule_ids(src)

    def test_closure_over_a_constant_is_safe(self):
        src = FLASK_HEAD + """
import os, threading

@app.route("/t")
def t():
    host = "localhost"

    def work():
        os.system("nslookup " + host)

    threading.Thread(target=work).start()
    return "ok"
"""
        assert "SS002" not in rule_ids(src)
