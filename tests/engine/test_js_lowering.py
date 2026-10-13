"""The JavaScript / TypeScript front end lowers source into the Python AST subset the analysis understands."""

from __future__ import annotations

import ast
import textwrap

import pytest

from securescan.frontends import (
    FrontendError,
    available,
    default_export,
    dialect_of,
    is_js_file,
    js_module_name,
    parse_js,
)

pytestmark = pytest.mark.skipif(not available(), reason="tree-sitter grammars are not installed")


def lower(src: str, name: str = "m.js") -> str:
    return ast.unparse(parse_js(name, textwrap.dedent(src)))


def test_file_kinds_and_module_names():
    assert is_js_file("a/b.ts") and is_js_file("a/b.mjs") and is_js_file("c.tsx")
    assert not is_js_file("a/b.py") and not is_js_file("a/b.json")
    assert dialect_of("a.ts") == "typescript" and dialect_of("a.tsx") == "tsx" and dialect_of("a.js") == "javascript"
    assert js_module_name("src/api/index.js") == ("src.api", True)
    assert js_module_name("src/api/users.ts") == ("src.api.users", False)


def test_require_and_import_become_imports():
    out = lower("""
        const fs = require('fs');
        const { exec, spawn: sp } = require('node:child_process');
        const express = require('express').Router;
        import axios from 'axios';
        import * as path from 'path';
        import { a, b as c } from './lib/util.js';
        const users = require('../controllers/users');
    """)
    assert "import fs as fs" in out
    assert "from child_process import exec, spawn as sp" in out
    assert "from express import Router as express" in out
    assert "import axios as axios" in out
    assert "import path as path" in out
    assert "from .lib.util import a, b as c" in out
    assert "from ..controllers import users as users" in out


def test_template_literals_become_f_strings():
    assert "f'ls {d}/x'" in lower("run(`ls ${d}/x`);")


def test_destructuring_becomes_assignments():
    out = lower("const { a, b: c = 1 } = req.query; const [x, ...rest] = list;")
    assert "a = req.query.a" in out
    assert "c = req.query.b or 1" in out
    assert "x = list[0]" in out


def test_function_expressions_are_hoisted_and_named_after_their_target():
    out = lower("""
        exports.list = function (req, res) {};
        module.exports.get = (req, res) => {};
        const helper = (a) => a;
        const table = { run(req) {}, stop: (req) => req };
    """)
    for name in ("def list(req, res)", "def get(req, res)", "def helper(a)", "def run(req)", "def stop(req)"):
        assert name in out
    assert "exports.list = list" in out
    assert "helper = helper" not in out


def test_a_hoisted_name_never_shadows_a_declaration_of_the_module():
    out = lower("""
        function list() {}
        exports.list = function (req) {};
    """)
    assert out.count("def list(") == 1
    assert "_fn_" in out


def test_constructor_function_becomes_a_class_with_fields_for_captured_locals():
    out = lower("""
        function Handler(db) {
          const dao = new Dao(db);
          const unused = 1;
          this.show = (req, res) => { dao.find(req.params.id, (err, rows) => res.json(rows)); };
        }
        Handler.prototype.stop = function () { return this.stopped; };
        module.exports = Handler;
    """)
    assert "class Handler:" in out
    assert "self.dao = Dao(db)" in out
    assert "def show(self, req, res)" in out
    assert "self.dao.find(req.params.id" in out
    assert "def stop(self)" in out
    assert "unused = 1" in out and "self.unused" not in out


def test_a_shadowing_declaration_inside_a_method_is_not_rewritten():
    out = lower("""
        function Handler(db) {
          this.run = (req) => { const db = req.body.db; return db; };
          this.use = () => db.query();
        }
    """)
    assert "db = req.body.db" in out and "self.db = req.body.db" not in out
    assert "self.db.query()" in out


def test_default_export_is_recorded_for_require():
    tree = parse_js("h.js", "class A {}\nexport default A;\n")
    assert default_export(tree) == "A"
    assert default_export(parse_js("h.js", "function B(){}\nmodule.exports = B;\n")) == "B"
    assert default_export(parse_js("h.js", "module.exports = { a: 1 };\n")) is None


def test_typescript_annotations_survive_as_names_for_type_resolution():
    out = lower("function f(a: Pool, b: jwt.JwtPayload, c: Repo<User>, d: Pool | undefined, e?: Svc) {}", "m.ts")
    assert "def f(a: Pool, b: jwt.JwtPayload, c: Repo, d: Pool, e: Svc)" in out


def test_parameter_properties_become_fields():
    out = lower("class S { constructor(private readonly db: Pool, secret: string) {} }", "m.ts")
    assert "self.db = db" in out and "self.secret" not in out


def test_dom_sink_assignments_are_also_emitted_as_calls():
    out = lower("el.innerHTML = x; window.location = y; ctx.body = z;")
    assert "el.__set_innerHTML(x)" in out
    assert "__redirect(y)" in out
    assert "ctx.__set_body(z)" in out


def test_mongo_where_is_emitted_as_a_call():
    assert "__where(" in lower("coll.find({ $where: `this.a == ${x}` });")


def test_unknown_syntax_keeps_its_values_flowing():
    out = lower("const v = a?.b ?? tag`x${y}`; label: for (;;) { break label; }")
    assert "y" in out


def test_syntax_errors_do_not_stop_the_front_end():
    out = lower("const a = 1;\nfunction broken( {{{\nconst b = 2;\n")
    assert "a = 1" in out


def test_deep_nesting_is_reported_not_crashing():
    deep = "x = " + "(" * 4000 + "1" + ")" * 4000 + ";"
    try:
        parse_js("deep.js", deep)
    except FrontendError as exc:
        assert "nested" in str(exc) or "analyse" in str(exc)


@pytest.mark.parametrize("name", ["lib/jquery.min.js", "vendor/raphael-min.js", "dist/app.bundle.js", "types/index.d.ts",
                                  "static/vendor.chunk.js", "x.min.mjs"])
def test_generated_and_declaration_files_are_not_analysed(name):
    assert not is_js_file(name)


def test_ordinary_names_that_contain_min_are_analysed():
    assert is_js_file("src/admin.js") and is_js_file("src/minutes.ts") and is_js_file("src/term-min-max.js")
