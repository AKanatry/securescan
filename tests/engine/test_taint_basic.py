"""Taint analysis: sources, sinks, propagation, sanitizers."""

from __future__ import annotations

import pytest

from securescan.model import Severity
from tests.engine.helpers import flask, rule_ids


def route(body: str) -> str:
    inner = "\n".join("    " + line if line.strip() else line for line in body.strip("\n").splitlines())
    return flask('@app.route("/x")\ndef view():\n' + inner + "\n")


class TestSourcesAndSinks:
    def test_sql_injection_percent_format(self):
        src = route('''
            import sqlite3
            name = request.args.get("n")
            cur = sqlite3.connect("d").cursor()
            cur.execute("SELECT * FROM t WHERE n = '%s'" % name)
            return "ok"
        ''')
        assert "SS001" in rule_ids(src)

    def test_sql_injection_fstring(self):
        src = route('''
            import sqlite3
            conn = sqlite3.connect("d")
            conn.execute(f"DELETE FROM t WHERE id = {request.args['id']}")
            return "ok"
        ''')
        assert "SS001" in rule_ids(src)

    def test_parameterized_query_is_safe(self):
        src = route('''
            import sqlite3
            name = request.args.get("n")
            cur = sqlite3.connect("d").cursor()
            cur.execute("SELECT * FROM t WHERE n = ?", (name,))
            return "ok"
        ''')
        assert "SS001" not in rule_ids(src)

    def test_command_injection_os_system(self):
        assert "SS002" in rule_ids(route('import os\nos.system("ls " + request.args["d"])\nreturn "x"'))

    def test_subprocess_shell_true_tainted(self):
        src = route('import subprocess\nsubprocess.call(request.args["c"], shell=True)\nreturn "x"')
        assert "SS002" in rule_ids(src)

    def test_subprocess_list_form_not_command_injection(self):
        src = route('import subprocess\nsubprocess.call(["ls", request.args["d"]])\nreturn "x"')
        assert "SS002" not in rule_ids(src)

    def test_eval_code_injection(self):
        assert "SS003" in rule_ids(route('return str(eval(request.args["e"]))'))

    def test_path_traversal_open(self):
        src = route('p = "/srv/files/" + request.args["f"]\nreturn open(p).read()')
        assert "SS004" in rule_ids(src)

    def test_ssrf_requests(self):
        src = route('import requests\nreturn requests.get(request.args["u"]).text')
        assert "SS005" in rule_ids(src)

    def test_xss_html_return(self):
        assert "SS006" in rule_ids(route('return "<p>" + request.args["q"] + "</p>"'))

    def test_ssti_render_template_string(self):
        src = route('from flask import render_template_string\nreturn render_template_string(request.args["t"])')
        assert "SS007" in rule_ids(src)

    def test_pickle_deserialization(self):
        assert "SS008" in rule_ids(route('import pickle\nreturn str(pickle.loads(request.data))'))

    def test_yaml_load_tainted(self):
        assert "SS008" in rule_ids(route('import yaml\nreturn str(yaml.load(request.data))'))

    def test_yaml_safe_load_ok(self):
        assert "SS008" not in rule_ids(route('import yaml\nreturn str(yaml.safe_load(request.data))'))

    def test_open_redirect(self):
        src = route('from flask import redirect\nreturn redirect(request.args["next"])')
        assert "SS009" in rule_ids(src)

    def test_unrelated_constant_is_clean(self):
        assert not rule_ids(route('import os\nos.system("ls /tmp")\nreturn "ok"')) - {"SS026"}


class TestPropagation:
    def test_through_assignment_chain_and_fstring(self):
        src = route('''
            import os
            a = request.args.get("a")
            b = a
            c = f"echo {b}"
            os.system(c)
            return "x"
        ''')
        assert "SS002" in rule_ids(src)

    def test_through_container(self):
        src = route('''
            import os
            items = []
            items.append(request.args["a"])
            os.system(items[0])
            return "x"
        ''')
        assert "SS002" in rule_ids(src)

    def test_through_dict_and_get(self):
        src = route('''
            import os
            d = {"k": request.args["a"]}
            os.system(d.get("k"))
            return "x"
        ''')
        assert "SS002" in rule_ids(src)

    def test_through_tuple_unpacking_elementwise(self):
        src = route('''
            import os
            safe, bad = "ls", request.args["a"]
            os.system(safe)
            return "x"
        ''')
        assert "SS002" not in rule_ids(src)
        src2 = route('''
            import os
            safe, bad = "ls", request.args["a"]
            os.system(bad)
            return "x"
        ''')
        assert "SS002" in rule_ids(src2)

    def test_through_loop(self):
        src = route('''
            import os
            for part in request.args.getlist("p"):
                os.system(part)
            return "x"
        ''')
        assert "SS002" in rule_ids(src)

    def test_through_comprehension(self):
        src = route('''
            import os
            cmds = [p.strip() for p in request.args.getlist("p")]
            os.system(cmds[0])
            return "x"
        ''')
        assert "SS002" in rule_ids(src)

    def test_through_str_methods_and_format(self):
        src = route('''
            import os
            os.system("echo {}".format(request.args["a"].upper()))
            return "x"
        ''')
        assert "SS002" in rule_ids(src)

    def test_reassignment_kills_taint(self):
        src = route('''
            import os
            x = request.args["a"]
            x = "constant"
            os.system(x)
            return "x"
        ''')
        assert "SS002" not in rule_ids(src)

    def test_branch_join_keeps_taint(self):
        src = route('''
            import os
            x = "safe"
            if request.args.get("m"):
                x = request.args["a"]
            os.system(x)
            return "x"
        ''')
        assert "SS002" in rule_ids(src)

    def test_try_except_flow(self):
        src = route('''
            import os
            try:
                x = request.args["a"]
                y = int("1")
            except Exception:
                x = "ok"
            os.system(x)
            return "x"
        ''')
        assert "SS002" in rule_ids(src)

    def test_while_loop_fixpoint(self):
        src = route('''
            import os
            cur = "a"
            nxt = request.args["a"]
            for _ in range(3):
                cur, nxt = nxt, "b"
            os.system(cur)
            return "x"
        ''')
        assert "SS002" in rule_ids(src)

    def test_walrus_and_ifexp(self):
        src = route('''
            import os
            if (v := request.args.get("a")):
                os.system(v)
            return "x"
        ''')
        assert "SS002" in rule_ids(src)

    def test_attribute_field_flow(self):
        src = route('''
            import os
            class Box: pass
            b = Box()
            b.cmd = request.args["a"]
            os.system(b.cmd)
            return "x"
        ''')
        assert "SS002" in rule_ids(src)

    def test_env_and_cli_sources_are_lower_severity(self):
        from tests.engine.helpers import scan

        res = scan('import os, sys\nos.system(sys.argv[1])\n')
        f = [x for x in res.findings if x.rule_id == "SS002"]
        assert f and f[0].severity == Severity.HIGH  # critical lowered one level for local sources
        assert "source:cli" in f[0].tags


class TestSanitizers:
    @pytest.mark.parametrize("expr,rule", [
        ("int(request.args['a'])", "SS002"),
        ("shlex.quote(request.args['a'])", "SS002"),
        ("float(request.args['a'])", "SS002"),
    ])
    def test_cast_and_quote_sanitize_command_injection(self, expr, rule):
        src = route(f'import os, shlex\nos.system("echo " + str({expr}))\nreturn "x"')
        assert rule not in rule_ids(src)

    def test_html_escape_sanitizes_xss(self):
        src = route('import html\nreturn "<p>" + html.escape(request.args["q"]) + "</p>"')
        assert "SS006" not in rule_ids(src)

    def test_escape_does_not_sanitize_other_classes(self):
        src = route('import html, os\nos.system(html.escape(request.args["q"]))\nreturn "x"')
        assert "SS002" in rule_ids(src)

    def test_basename_sanitizes_path_traversal(self):
        src = route('import os\nreturn open("/srv/" + os.path.basename(request.args["f"])).read()')
        assert "SS004" not in rule_ids(src)

    def test_get_with_type_int(self):
        src = route('import os\nos.system("sleep " + str(request.args.get("n", type=int)))\nreturn "x"')
        assert "SS002" not in rule_ids(src)

    def test_jsonify_response_not_xss(self):
        src = route('from flask import jsonify\nreturn jsonify({"q": request.args["q"]})')
        assert "SS006" not in rule_ids(src)

    def test_dict_return_not_xss(self):
        assert "SS006" not in rule_ids(route('return {"q": request.args["q"]}'))


class TestGuards:
    def test_isdigit_guard_early_return(self):
        src = route('''
            import os
            n = request.args["n"]
            if not n.isdigit():
                return "bad"
            os.system("sleep " + n)
            return "x"
        ''')
        assert "SS002" not in rule_ids(src)

    def test_isdigit_guard_positive_branch(self):
        src = route('''
            import os
            n = request.args["n"]
            if n.isalnum():
                os.system("echo " + n)
            else:
                os.system("echo " + n)
            return "x"
        ''')
        findings = rule_ids(src)
        assert "SS002" in findings  # the else branch is still unguarded

    def test_allowlist_membership(self):
        src = route('''
            import os
            ALLOWED = ("a", "b")
            v = request.args["v"]
            if v in ALLOWED:
                os.system("run " + v)
            return "x"
        ''')
        assert "SS002" not in rule_ids(src)

    def test_regex_fullmatch_guard(self):
        src = route('''
            import os, re
            v = request.args["v"]
            if not re.fullmatch(r"[A-Za-z0-9_]+", v):
                return "bad"
            os.system("run " + v)
            return "x"
        ''')
        assert "SS002" not in rule_ids(src)

    def test_weak_regex_does_not_guard(self):
        src = route('''
            import os, re
            v = request.args["v"]
            if not re.match(r"[a-z]+", v):
                return "bad"
            os.system("run " + v)
            return "x"
        ''')
        assert "SS002" in rule_ids(src)

    def test_realpath_startswith_guard(self):
        src = route('''
            import os
            p = os.path.realpath("/srv/" + request.args["f"])
            if not p.startswith("/srv/"):
                return "no"
            return open(p).read()
        ''')
        assert "SS004" not in rule_ids(src)

    def test_assert_guard(self):
        src = route('''
            import os
            v = request.args["v"]
            assert v.isalnum()
            os.system("echo " + v)
            return "x"
        ''')
        assert "SS002" not in rule_ids(src)

    def test_guard_on_other_variable_does_not_help(self):
        src = route('''
            import os
            a = request.args["a"]
            b = request.args["b"]
            if a.isdigit():
                os.system("echo " + b)
            return "x"
        ''')
        assert "SS002" in rule_ids(src)
