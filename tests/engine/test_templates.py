"""Template analysis: which context variables a template writes unescaped, and the data flow into them."""

from __future__ import annotations

import textwrap

import pytest

from securescan import Config, Scanner
from securescan.analysis.templates import TemplateIndex, parse_template
from tests.engine.helpers import FLASK_HEAD, scan_project


def outputs(text: str, *, plain: bool = False):
    info = parse_template("t.html", textwrap.dedent(text))
    assert info is not None
    return [o for o in info.outputs if plain or not o.plain]


def xss(files: dict[str, str], **cfg):
    res = scan_project(files, **cfg)
    return [f for f in res.findings if f.rule_id == "SS006"]


class TestLexer:
    def test_safe_filter_names_the_context_variable(self):
        (o,) = outputs("<p>{{ comment.body|safe }}</p>")
        assert o.roots == ("comment",) and o.reason == "|safe" and o.line == 1

    def test_escaped_output_is_not_listed(self):
        assert outputs("{{ body }} {{ body|e }} {{ body|escape }}") == []

    def test_literals_and_neutralising_filters_are_ignored(self):
        assert outputs("""{{ "<b>"|safe }} {{ data|tojson|safe }} {{ n|int|safe }} {{ x|striptags|safe }}""") == []

    def test_autoescape_off_region(self):
        found = outputs("""
            {{ a }}
            {% autoescape off %}
            {{ b }} {{ c|escape }}
            {% endautoescape %}
            {{ d }}
        """)
        assert [(o.roots, o.reason) for o in found] == [(("b",), "autoescape off")]

    def test_jinja_autoescape_false_and_nesting(self):
        found = outputs("""
            {% autoescape false %}{% autoescape true %}{{ x }}{% endautoescape %}{{ y }}{% endautoescape %}
        """)
        assert [o.roots for o in found] == [("y",)]

    def test_loop_variable_is_attributed_to_the_iterable(self):
        (o,) = outputs("{% for c in comments %}{{ c.text|safe }}{% endfor %}")
        assert o.roots == ("comments",)

    def test_set_and_with_aliases(self):
        found = outputs("""
            {% set h = page.html %}{{ h|safe }}
            {% with t=title %}{{ t|safe }}{% endwith %}
        """)
        assert [o.roots for o in found] == [("page",), ("title",)]

    def test_macro_parameters_are_not_context_variables(self):
        assert outputs("{% macro field(label) %}{{ label|safe }}{% endmacro %}") == []

    def test_comments_and_raw_blocks_are_skipped(self):
        assert outputs("""
            {# {{ a|safe }} #}
            {% raw %}{{ b|safe }}{% endraw %}
            {% verbatim %}{{ c|safe }}{% endverbatim %}
            {% comment %}{{ d|safe }}{% endcomment %}
        """) == []

    def test_line_and_column(self):
        (o,) = outputs("<p>\n  <i>{{ x|safe }}</i>\n</p>")
        assert (o.line, o.col) == (2, 5)

    def test_filter_argument_with_a_pipe_inside_a_string(self):
        (o,) = outputs("""{{ value|default("a|b")|safe }}""")
        assert o.roots == ("value",)

    def test_no_template_syntax(self):
        assert parse_template("static.html", "<p>hello</p>") is None

    def test_plain_outputs_are_kept_for_engines_that_do_not_escape(self):
        assert [o.roots for o in outputs("{{ a }}", plain=True)] == [("a",)]


class TestIndex:
    def test_resolution_prefers_the_closest_directory(self):
        index = TemplateIndex()
        for path in ("shop/templates/index.html", "blog/templates/index.html"):
            index.add(parse_template(path, "{{ x|safe }}"))  # type: ignore[arg-type]
        assert [t.path for t in index.resolve("index.html", "blog/views.py")] == ["blog/templates/index.html"]

    def test_include_cycles_terminate(self):
        index = TemplateIndex()
        index.add(parse_template("a.html", '{% include "b.html" %}{{ x|safe }}'))  # type: ignore[arg-type]
        index.add(parse_template("b.html", '{% include "a.html" %}{{ y|safe }}'))  # type: ignore[arg-type]
        found = index.outputs(index.by_path["a.html"], include_plain=False)
        assert sorted(o.roots[0] for o in found) == ["x", "y"]


VIEW = FLASK_HEAD + """
from flask import render_template

@app.route("/p")
def view():
    return render_template("page.html", body=request.args["b"], title="static")
"""


class TestFlowIntoTemplates:
    def test_tainted_value_reaching_a_safe_filter(self):
        f = xss({"app.py": VIEW, "templates/page.html": "<h1>{{ title }}</h1>{{ body|safe }}"})
        assert len(f) == 1
        assert (f[0].location.file, f[0].location.line) == ("templates/page.html", 1)
        assert [s.kind for s in f[0].traces[0].steps] == ["source", "call", "sink"]
        assert "body" in f[0].traces[0].steps[1].message

    def test_escaped_in_the_template_is_clean(self):
        assert xss({"app.py": VIEW, "templates/page.html": "{{ body }} {{ body|e }}"}) == []

    def test_a_constant_argument_is_not_tainted(self):
        # `title` is unsafe in the template, but the view passes a literal for it
        assert xss({"app.py": VIEW, "templates/page.html": "{{ title|safe }}"}) == []

    def test_a_different_variable_is_unaffected(self):
        assert xss({"app.py": VIEW, "templates/page.html": "{{ unrelated|safe }}"}) == []

    def test_sanitised_before_rendering(self):
        src = FLASK_HEAD + """
import bleach
from flask import render_template

@app.route("/p")
def view():
    return render_template("page.html", body=bleach.clean(request.args["b"]))
"""
        assert xss({"app.py": src, "templates/page.html": "{{ body|safe }}"}) == []

    def test_dict_context_and_kwargs_spread(self):
        src = FLASK_HEAD + """
from flask import render_template

@app.route("/p")
def view():
    ctx = {"body": request.args["b"], "title": "t"}
    return render_template("page.html", **ctx)
"""
        assert len(xss({"app.py": src, "templates/page.html": "{{ body|safe }}"})) == 1

    def test_context_that_cannot_be_taken_apart_is_reported_with_lower_confidence(self):
        src = FLASK_HEAD + """
from flask import render_template

def build():
    return {"title": "t"}

@app.route("/p")
def view():
    ctx = build()
    ctx.update(body=request.args["b"])
    return render_template("page.html", **ctx)
"""
        (f,) = xss({"app.py": src, "templates/page.html": "{{ title|safe }}"})
        assert f.confidence.name == "MEDIUM"

    def test_loop_over_tainted_list(self):
        src = FLASK_HEAD + """
from flask import render_template

@app.route("/p")
def view():
    items = [{"text": request.args["t"]}]
    return render_template("page.html", comments=items)
"""
        tpl = "{% for c in comments %}{{ c.text|safe }}{% endfor %}"
        assert len(xss({"app.py": src, "templates/page.html": tpl})) == 1

    def test_included_template_shares_the_context(self):
        files = {
            "app.py": VIEW,
            "templates/page.html": '<h1>{{ title }}</h1>{% include "part.html" %}',
            "templates/part.html": "<aside>{{ body|safe }}</aside>",
        }
        (f,) = xss(files)
        assert f.location.file == "templates/part.html"

    def test_flow_through_a_helper_function(self):
        src = FLASK_HEAD + """
from flask import render_template

def wrap(content):
    return render_template("wrap.html", content=content)

@app.route("/p")
def view():
    return wrap(request.args["c"])
"""
        (f,) = xss({"app.py": src, "templates/wrap.html": "{{ content|safe }}"})
        assert "interprocedural" in f.tags
        assert f.location.file == "templates/wrap.html"

    def test_helper_called_only_with_constants_is_clean(self):
        src = FLASK_HEAD + """
from flask import render_template

def wrap(content):
    return render_template("wrap.html", content=content)

@app.route("/p")
def view():
    return wrap("<b>fixed</b>")
"""
        assert xss({"app.py": src, "templates/wrap.html": "{{ content|safe }}"}) == []

    def test_unknown_template_name_is_ignored(self):
        assert xss({"app.py": VIEW, "templates/other.html": "{{ body|safe }}"}) == []

    def test_template_name_that_is_not_a_literal_is_ignored(self):
        src = VIEW.replace('"page.html"', "request.args['t']")
        assert xss({"app.py": src, "templates/page.html": "{{ body|safe }}"}) == []


class TestDjango:
    def test_render_with_a_dict_context(self):
        src = """
from django.shortcuts import render

def view(request):
    return render(request, "note.html", {"note": request.POST["note"], "owner": "staff"})
"""
        tpl = "{% autoescape off %}{{ note }}{{ owner }}{% endautoescape %}"
        found = xss({"views.py": src, "templates/note.html": tpl})
        assert len(found) == 1 and found[0].location.line == 1

    def test_locals_as_context(self):
        src = """
from django.shortcuts import render

def view(request):
    note = request.POST["note"]
    owner = "staff"
    return render(request, "note.html", locals())
"""
        found = xss({"views.py": src, "templates/note.html": "{{ note|safe }} {{ owner|safe }}"})
        assert [f.snippet for f in found] and len(found) == 1

    def test_get_template_render(self):
        src = """
from django.template.loader import get_template

def view(request):
    return get_template("n.html").render({"x": request.GET["x"]})
"""
        assert len(xss({"views.py": src, "templates/n.html": "{{ x|safe }}"})) == 1


class TestJinjaEnvironment:
    ENV = """
from flask import Flask, request
from jinja2 import Environment, FileSystemLoader

app = Flask(__name__)
env = Environment(loader=FileSystemLoader("templates"){extra})

@app.route("/r")
def report():
    return env.get_template("r.html").render(title=request.args["t"])
"""

    def test_environment_without_autoescape_writes_plain_output_raw(self):
        found = xss({"app.py": self.ENV.format(extra=""), "templates/r.html": "<h2>{{ title }}</h2>"})
        assert len(found) == 1 and found[0].location.file == "templates/r.html"

    def test_explicit_autoescape_off(self):
        found = xss({"app.py": self.ENV.format(extra=", autoescape=False"), "templates/r.html": "{{ title }}"})
        assert len(found) == 1

    def test_autoescape_on_is_clean(self):
        files = {"app.py": self.ENV.format(extra=", autoescape=True"), "templates/r.html": "{{ title }}"}
        assert xss(files) == []

    def test_select_autoescape_is_clean(self):
        files = {"app.py": self.ENV.format(extra=", autoescape=select_autoescape()"), "templates/r.html": "{{ title }}"}
        assert xss(files) == []

    def test_explicit_escape_filter_protects_even_without_autoescape(self):
        assert xss({"app.py": self.ENV.format(extra=""), "templates/r.html": "{{ title|e }}"}) == []

    def test_environment_creation_is_a_pattern_finding(self):
        res = scan_project({"app.py": self.ENV.format(extra="")})
        assert {f.rule_id for f in res.findings} >= {"SS043"}
        res = scan_project({"app.py": self.ENV.format(extra=", autoescape=True")})
        assert "SS043" not in {f.rule_id for f in res.findings}


class TestStarlette:
    def test_template_response(self):
        src = """
from fastapi import FastAPI, Request
from fastapi.templating import Jinja2Templates

app = FastAPI()
templates = Jinja2Templates(directory="templates")

@app.get("/")
def index(request: Request, q: str):
    return templates.TemplateResponse(request, "index.html", {"q": q})
"""
        assert len(xss({"main.py": src, "templates/index.html": "{{ q|safe }}"})) == 1


class TestPolicy:
    def test_template_findings_can_be_suppressed_in_the_template(self):
        tpl = "{# securescan: ignore[SS006] #}\n{{ body|safe }}\n"
        res = scan_project({"app.py": VIEW, "templates/page.html": tpl})
        assert [f for f in res.findings if f.rule_id == "SS006"] == [] and res.suppressed == 1

    def test_same_line_suppression(self):
        tpl = "{{ body|safe }} {# securescan: ignore #}\n"
        res = scan_project({"app.py": VIEW, "templates/page.html": tpl})
        assert res.suppressed == 1

    def test_audit_mode_lists_unescaped_outputs_without_a_flow(self):
        files = {"templates/page.html": "{{ anything|safe }}"}
        assert [f.rule_id for f in scan_project(files).findings] == []
        found = scan_project(files, audit=True).findings
        assert [f.rule_id for f in found] == ["SS044"] and found[0].confidence.name == "LOW"

    def test_templates_are_counted_separately(self):
        res = scan_project({"app.py": VIEW, "templates/page.html": "{{ body|safe }}", "static/readme.html": "<p>x</p>"})
        assert res.stats.templates_scanned == 1 and res.stats.files_scanned == 1


def test_templates_on_disk_are_discovered(tmp_path):
    (tmp_path / "templates").mkdir()
    (tmp_path / "app.py").write_text(textwrap.dedent(VIEW), encoding="utf-8")
    (tmp_path / "templates" / "page.html").write_text("{{ body|safe }}", encoding="utf-8")
    res = Scanner(Config()).scan_paths([tmp_path])
    assert [f.location.file for f in res.findings if f.rule_id == "SS006"] == ["templates/page.html"]


@pytest.mark.parametrize("name", ["a.html", "a.HTM", "a.jinja", "a.jinja2", "a.j2"])
def test_template_suffixes(name):
    from securescan.analysis.templates import is_template_name

    assert is_template_name(name)
