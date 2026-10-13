"""JavaScript / TypeScript: route handlers, sinks, sanitizers, guards and cross-file flows."""

from __future__ import annotations

import pytest

from tests.engine.helpers import scan, scan_project


def ids(src: str, filename: str = "app.js") -> set[str]:
    return {f.rule_id for f in scan(src, filename).findings}


def express(body: str, imports: str = "") -> str:
    return (
        "const express = require('express');\n"
        "const { exec, execSync } = require('child_process');\n"
        "const fs = require('fs');\n"
        "const path = require('path');\n"
        f"{imports}\n"
        "const app = express();\n"
        f"app.get('/x', (req, res) => {{\n{body}\n}});\n"
    )


# ---------------------------------------------------------------------------------------------- sinks
@pytest.mark.parametrize(("body", "rule"), [
    ("exec('ls ' + req.query.dir);", "SS002"),
    ("execSync(`ping -c1 ${req.query.host}`);", "SS002"),
    ("fs.readFile('./files/' + req.params.name, () => {});", "SS004"),
    ("res.send('<p>' + req.query.name + '</p>');", "SS006"),
    ("eval(req.body.code);", "SS003"),
    ("res.redirect(req.query.next);", "SS009"),
    ("const q = 'SELECT * FROM t WHERE id = ' + req.params.id; db.query(q);", "SS001"),
])
def test_untrusted_request_data_reaches_the_sink(body, rule):
    assert rule in ids(express(body, "const db = require('mysql').createPool({});"))


@pytest.mark.parametrize("body", [
    "exec('ls ' + parseInt(req.query.n, 10));",
    "res.json({ name: req.query.name });",
    "res.send({ name: req.query.name });",
    "res.send('<p>' + require('escape-html')(req.query.name) + '</p>');",
    "fs.readFile('./files/' + path.basename(req.params.name), () => {});",
    "res.redirect('/home');",
    "db.query('SELECT * FROM t WHERE id = ?', [req.params.id]);",
])
def test_safe_look_alikes_are_quiet(body):
    assert ids(express(body, "const db = require('mysql').createPool({});")) == set()


def test_the_handler_parameter_names_do_not_matter():
    src = "const app = require('express')();\napp.get('/x', (request, response) => { eval(request.query.c); });\n"
    assert "SS003" in ids(src)


# ---------------------------------------------------------------------------------------------- frameworks
def test_fastify_handler_whose_parameter_is_called_request():
    src = """
    import Fastify from 'fastify';
    import pg from 'pg';
    const pool = new pg.Pool();
    const app = Fastify();
    app.get('/u/:id', async (request, reply) => {
      const { id } = request.params;
      const { rows } = await pool.query(`SELECT * FROM u WHERE id = ${id}`);
      return rows;
    });
    app.get('/hi', async (request, reply) => {
      reply.type('text/html').send(`<p>${request.query.name}</p>`);
    });
    """
    assert {"SS001", "SS006"} <= ids(src, "app.mjs")


def test_koa_and_fastify_in_one_module_keep_their_own_types():
    src = """
    import Fastify from 'fastify';
    import Router from '@koa/router';
    const fastify = Fastify();
    const router = new Router();
    router.get('/go', async (ctx) => { ctx.redirect(ctx.query.next); });
    router.get('/page', async (ctx) => { ctx.body = `<p>${ctx.query.q}</p>`; });
    fastify.get('/go', async (request, reply) => { reply.redirect(request.query.next); });
    """
    found = scan(src, "both.mjs").findings
    assert sum(f.rule_id == "SS009" for f in found) == 2
    assert "SS006" in {f.rule_id for f in found}


def test_nest_controller_decorated_parameters_are_the_input():
    src = """
    import { Controller, Get, Query } from '@nestjs/common';
    import { exec } from 'child_process';
    @Controller('x')
    export class X {
      @Get('run') run(@Query('cmd') cmd: string) { exec(cmd); }
      @Get('idle') idle() { exec('uptime'); }
    }
    """
    found = scan(src, "x.controller.ts").findings
    assert [f.rule_id for f in found] == ["SS002"]


def test_a_function_that_is_not_registered_as_a_route_is_not_a_source():
    src = "const { exec } = require('child_process');\nfunction run(req) { exec('echo ' + req.query.a); }\n"
    assert ids(src) == set()


def test_client_libraries_are_not_routes():
    src = """
    const axios = require('axios');
    const { exec } = require('child_process');
    axios.get('/api', (req, res) => { exec(req.query.c); });
    """
    assert ids(src) == set()


# ---------------------------------------------------------------------------------------------- cross-file
def test_controller_exports_are_found_through_the_router():
    files = {
        "controllers/users.js": "const { exec } = require('child_process');\n"
                                "exports.lookup = function (req, res) { exec('host ' + req.query.d); };\n"
                                "exports.fine = (req, res) => { res.send('ok'); };\n",
        "routes.js": "const express = require('express');\nconst users = require('./controllers/users');\n"
                     "const router = express.Router();\nrouter.get('/l', users.lookup);\nrouter.get('/f', users.fine);\n",
    }
    found = scan_project(files).findings
    assert [(f.rule_id, f.location.file) for f in found] == [("SS002", "controllers/users.js")]


def test_constructor_function_handlers_are_methods_of_the_exported_class():
    files = {
        "handlers/memo.js": """
            const { exec } = require('child_process');
            function MemoHandler(db) {
              const dao = db;
              this.add = (req, res) => { dao.save(req.body.text); exec('echo ' + req.body.text); };
              this.list = (req, res) => { res.json([]); };
            }
            module.exports = MemoHandler;
        """,
        "index.js": """
            const MemoHandler = require('./handlers/memo');
            module.exports = (app, db) => {
              const memos = new MemoHandler(db);
              app.post('/memos', memos.add);
              app.get('/memos', memos.list);
            };
        """,
    }
    found = scan_project(files).findings
    assert [f.rule_id for f in found] == ["SS002"]


def test_prototype_methods_become_methods():
    src = """
    const express = require('express');
    const { exec } = require('child_process');
    function Tool() { this.name = 'tool'; }
    Tool.prototype.run = function (req, res) { exec('tool ' + req.query.arg); };
    const tool = new Tool();
    express().get('/t', tool.run);
    """
    assert "SS002" in ids(src)


def test_typescript_service_through_a_typed_parameter_in_a_closure():
    src = """
    import { Router, Request, Response } from 'express';
    import { Pool } from 'pg';
    class Repo { constructor(private readonly db: Pool) {}
      find(name: string) { return this.db.query("SELECT * FROM t WHERE n = '" + name + "'"); } }
    export function routes(repo: Repo) {
      const r = Router();
      r.get('/f', async (req: Request, res: Response) => { res.json(await repo.find(String(req.query.n))); });
      return r;
    }
    """
    assert "SS001" in ids(src, "repo.ts")


# ---------------------------------------------------------------------------------------------- guards
@pytest.mark.parametrize("guard", [
    "if (!/^[a-z0-9.-]+$/i.test(host)) { return res.sendStatus(400); }",
    "if (!['a.example', 'b.example'].includes(host)) { return res.sendStatus(400); }",
    "if (['a.example', 'b.example'].indexOf(host) === -1) { return res.sendStatus(400); }",
    "if (!new Set(['a.example']).has(host)) { return res.sendStatus(400); }",
])
def test_validation_guards_make_the_value_safe(guard):
    body = f"const host = String(req.query.host);\n{guard}\nexec('ping ' + host);"
    assert ids(express(body)) == set()


def test_a_guard_that_proves_nothing_does_not_hide_the_flaw():
    body = "const host = String(req.query.host);\nif (host.length > 100) { return res.sendStatus(400); }\nexec('ping ' + host);"
    assert "SS002" in ids(express(body))


@pytest.mark.parametrize("regex", ["/[a-z]+/", "/^[a-z]+/", "/[a-z]+$/"])
def test_a_regex_without_both_anchors_is_not_a_proof(regex):
    body = f"const host = String(req.query.host);\nif (!{regex}.test(host)) {{ return res.sendStatus(400); }}\nexec('ping ' + host);"
    assert "SS002" in ids(express(body))


def test_a_charset_with_dots_is_no_proof_against_traversal():
    body = ("const name = String(req.query.name);\nif (!/^[a-z0-9.]+$/.test(name)) { return res.sendStatus(400); }\n"
            "fs.readFile('./files/' + name, () => {});")
    assert "SS004" in ids(express(body))


def test_a_guard_directly_on_the_request_field():
    body = "if (!['a.txt', 'b.txt'].includes(req.query.name)) { return res.sendStatus(404); }\nfs.readFile('/srv/' + req.query.name, () => {});"
    assert ids(express(body)) == set()


@pytest.mark.parametrize("branches", [
    "if (req.query.strict) { if (!['a.txt'].includes(req.query.name)) { return res.sendStatus(404); } }",
    "if (!req.query.strict) { } else { if (!['a.txt'].includes(req.query.name)) { return res.sendStatus(404); } }",
])
def test_a_guard_on_one_path_only_does_not_clear_the_field_after_the_join(branches):
    # whichever of the two paths reaches the join first, the unguarded one must win
    body = branches + "\nfs.readFile('/srv/' + req.query.name, () => {});"
    assert "SS004" in ids(express(body))


def test_resolved_path_containment():
    safe = ("const base = path.resolve(__dirname, 'uploads');\nconst target = path.resolve(base, req.query.name);\n"
            "if (!target.startsWith(base + path.sep)) { return res.sendStatus(403); }\nfs.readFile(target, () => {});")
    unsafe = "const target = path.resolve('/srv', req.query.name);\nfs.readFile(target, () => {});"
    assert ids(express(safe)) == set()
    assert "SS004" in ids(express(unsafe))


def test_relative_redirect_checks():
    safe = "const next = String(req.query.next);\nif (next.charAt(0) === '/' && next.charAt(1) !== '/') { res.redirect(next); }"
    half = "const next = String(req.query.next);\nif (next.charAt(0) === '/') { res.redirect(next); }"
    assert ids(express(safe)) == set()
    assert "SS009" in ids(express(half))


def test_a_ternary_branch_sees_its_condition():
    safe = "const col = ['a', 'b'].indexOf(req.query.s) >= 0 ? req.query.s : 'a';\nexec('sort -k ' + col);"
    unsafe = "const col = ['a', 'b'].indexOf(req.query.s) >= 0 ? 'a' : req.query.s;\nexec('sort -k ' + col);"
    assert ids(express(safe)) == set()
    assert "SS002" in ids(express(unsafe))


def test_url_host_allow_list():
    body = ("const target = new URL(req.query.url);\nif (!new Set(['api.example']).has(target.hostname)) { return res.sendStatus(400); }\n"
            "axios.get(target.toString());")
    assert ids(express(body, "const axios = require('axios');")) == set()


# ---------------------------------------------------------------------------------------------- closures
def test_a_callback_that_captures_a_parameter_forwards_the_sink_to_the_callers():
    src = """
    const express = require('express');
    const { exec } = require('child_process');
    const db = require('mysql').createPool({});
    function archive(user, done) {
      db.query('SELECT 1', (err, rows) => { exec('tar czf out.tgz ' + user); done(); });
    }
    express().get('/a', (req, res) => { archive(req.query.user, () => res.end()); });
    """
    assert "SS002" in ids(src)


def test_a_sanitised_capture_stays_quiet():
    src = """
    const express = require('express');
    const { exec } = require('child_process');
    function archive(user, done) {
      const id = parseInt(user, 10);
      setImmediate(() => { exec('tar czf out.tgz ' + id); done(); });
    }
    express().get('/a', (req, res) => { archive(req.query.user, () => res.end()); });
    """
    assert ids(src) == set()


# ---------------------------------------------------------------------------------------------- browser
@pytest.mark.parametrize(("code", "rule"), [
    ("document.getElementById('a').innerHTML = new URLSearchParams(location.search).get('n');", "SS006"),
    ("$('#t').html(location.hash.slice(1));", "SS006"),
    ("document.write(document.referrer);", "SS006"),
    ("window.location = new URLSearchParams(location.search).get('next');", "SS009"),
    ("setTimeout('f(' + location.hash.slice(1) + ')', 10);", "SS003"),
])
def test_dom_sinks(code, rule):
    assert rule in ids(code)


@pytest.mark.parametrize("code", [
    "document.getElementById('a').textContent = new URLSearchParams(location.search).get('n');",
    "$('#t').text(location.hash.slice(1));",
    "window.location = '/home';",
])
def test_safe_dom_assignments(code):
    assert ids(code) == set()


# ---------------------------------------------------------------------------------------------- misc
def test_python_functions_named_like_javascript_sinks_are_not_sinks():
    py = "from flask import Flask, request\napp = Flask(__name__)\ndef fetch(url):\n    return len(url)\n\n" \
         "@app.route('/a')\ndef a():\n    fetch(request.args['u'])\n    return 'ok'\n"
    assert {f.rule_id for f in scan(py, "app.py").findings} == set()


def test_javascript_rules_do_not_leak_into_python_method_names():
    py = "from flask import Flask, request\nfrom django.db.models import Q\napp = Flask(__name__)\n\n" \
         "@app.route('/a')\ndef a():\n    return str(list(User.objects.filter(name=request.args['n'])))\n"
    assert "SS006" not in {f.rule_id for f in scan(py, "app.py").findings}


def test_line_comment_suppression():
    body = "exec('ls ' + req.query.dir); // securescan: ignore[SS002]"
    assert ids(express(body)) == set()


def test_a_syntax_error_costs_only_that_construct():
    src = express("exec('ls ' + req.query.dir);") + "\nfunction broken( {{{\n"
    assert "SS002" in ids(src)


def test_test_files_are_marked_as_such():
    src = "const { exec } = require('child_process');\nconst password = 'hunter2hunter2hunter2';\n"
    prod = scan(src, "src/db.js").findings
    spec = scan(src, "src/db.spec.js").findings
    assert prod and not any("test-code" in f.tags for f in prod)
    assert spec and all("test-code" in f.tags for f in spec)


def test_mongo_where_clause_runs_as_server_side_javascript():
    body = "const q = { $where: `this.name == '${req.query.n}'` };\ncoll.find(q);"
    assert "SS003" in ids(express(body, "const coll = null;"))


def test_xml_parser_with_entity_substitution_is_xxe():
    src = "const libxml = require('libxmljs2');\nconst opts = { noent: true };\nlibxml.parseXml('<a/>', opts);\n"
    assert "SS010" in ids(src)


def test_shell_wrapper_around_spawn():
    shell = "const { spawn } = require('child_process');\nrequire('express')().get('/a', (req, res) => { spawn('sh', ['-c', 'x ' + req.query.a]); });\n"
    plain = "const { spawn } = require('child_process');\nrequire('express')().get('/a', (req, res) => { spawn('convert', [req.query.a]); });\n"
    assert "SS002" in ids(shell)
    assert ids(plain) == set()


@pytest.mark.parametrize("code", [
    "fetch('/api', { credentials: 'same-origin' });",
    "fetch('/api', { credentials: 'include' });",
    "const LABELS = { secret: 'Secrets', token: 'Token' };",
])
def test_option_values_and_labels_are_not_credentials(code):
    assert "SS040" not in ids(code)


@pytest.mark.parametrize("code", [
    "const users = [{ name: 'admin', password: 'letmein' }];",
    "const cfg = { secret: 'super-secret-session-key-do-not-share' };",
])
def test_real_looking_credentials_are_found(code):
    assert "SS040" in ids(code)


@pytest.mark.parametrize("guard", [
    "if (name.includes('/') || name.includes('..')) { return res.sendStatus(400); }",
    "if (name.indexOf('..') !== -1) { return res.sendStatus(400); }",
    "if (!(name.indexOf('/') === -1)) { return res.sendStatus(400); }",
])
def test_a_value_without_slashes_or_dots_cannot_climb_out_of_a_directory(guard):
    body = f"const name = String(req.params.name);\n{guard}\nfs.readFile('./files/' + name, () => {{}});"
    assert ids(express(body)) == set()


def test_a_slash_check_in_the_wrong_direction_is_no_guard():
    body = "const name = String(req.params.name);\nif (name.includes('..')) { fs.readFile('./files/' + name, () => {}); }"
    assert "SS004" in ids(express(body))


# ---------------------------------------------------------------------------------------------- found by the blind evaluation
FACTORY_FILES = {
    "routes/login.js": "const { exec } = require('child_process');\n"
                       "exports.login = function () { return (req, res) => { exec('who ' + req.body.user); }; };\n"
                       "exports.noop = function () { return (req, res) => { res.end(); }; };\n",
}


@pytest.mark.parametrize("registration", [
    "app.post('/login', login.login());",
    "app.post('/login', wrap(login.login()));",
    "app.post('/login', limiter(), wrap(login.noop()), login.login());",
])
def test_handler_factories_and_wrappers_are_followed(registration):
    files = {**FACTORY_FILES, "server.js": "const express = require('express');\nconst login = require('./routes/login');\n"
                                            "const wrap = (h) => (req, res, next) => Promise.resolve(h(req, res, next)).catch(next);\n"
                                            f"const limiter = () => (req, res, next) => next();\nconst app = express();\n{registration}\n"}
    found = scan_project(files).findings
    assert [(f.rule_id, f.location.file) for f in found] == [("SS002", "routes/login.js")]


@pytest.mark.parametrize("expr", ["req.session.count", "req.user.name", "req.app.locals.title", "req.session.returnTo"])
def test_attributes_the_server_fills_in_are_not_request_input(expr):
    assert ids(express(f"res.send('<p>' + {expr} + '</p>');")) == set()


def test_request_data_is_still_input_next_to_server_state():
    assert "SS006" in ids(express("res.send('<p>' + req.user.name + req.query.q + '</p>');"))


@pytest.mark.parametrize(("target", "flagged"), [
    ("'/products/' + req.params.id", False),
    ("`/auth/${req.params.p}`", False),
    ("'/' + req.params.id", True),
    ("req.params.id", True),
    (r"'/\\' + req.params.id", True),
])
def test_a_redirect_with_a_fixed_path_prefix_stays_on_the_site(target, flagged):
    assert ("SS009" in ids(express(f"res.redirect({target});"))) is flagged


def test_a_function_shaped_like_a_handler_is_a_less_confident_entry_point():
    src = ("const { exec } = require('child_process');\n"
           "exports.run = function (req, res) { exec('ls ' + req.query.dir); res.end(); };\n"
           "exports.helper = function (req, other) { exec('ls ' + req.query.dir); };\n")
    found = scan(src, "lib.js").findings
    assert [(f.rule_id, f.confidence.name) for f in found] == [("SS002", "MEDIUM")]


def test_a_registered_route_keeps_its_full_confidence():
    found = scan(express("exec('ls ' + req.query.dir);"), "app.js").findings
    assert [(f.rule_id, f.confidence.name) for f in found] == [("SS002", "HIGH")]


def test_an_allow_list_built_from_a_constant_table():
    table = "const DOCS = { intro: 'intro.md', guide: 'guide.md' };\n"
    guarded = table + "app.get('/d/:f', (req, res) => { if (!Object.values(DOCS).includes(req.params.f)) { return res.sendStatus(404); }" \
                      " fs.readFile('./docs/' + req.params.f, () => {}); });"
    open_ = "app.get('/d/:f', (req, res) => { fs.readFile('./docs/' + req.params.f, () => {}); });"
    head = "const express = require('express');\nconst fs = require('fs');\nconst app = express();\n"
    assert ids(head + guarded) == set()
    assert "SS004" in ids(head + open_)


# ---------------------------------------------------------------------------------------------- more frameworks
def test_nextjs_pages_api_default_export_is_an_endpoint():
    files = {"pages/api/run.ts": "import { exec } from 'child_process';\nimport type { NextApiRequest, NextApiResponse } from 'next';\n"
                                 "export default function handler(req: NextApiRequest, res: NextApiResponse) {\n"
                                 "  exec('ls ' + req.query.dir);\n  res.status(200).end();\n}\n",
             "lib/util.ts": "import { exec } from 'child_process';\nexport function helper(req: any, name: string) { exec('ls ' + req.query.dir); }\n"}
    found = scan_project(files).findings
    assert [(f.rule_id, f.location.file, f.confidence.name) for f in found] == [("SS002", "pages/api/run.ts", "HIGH")]


def test_nextjs_app_router_route_handlers():
    src = ("import { NextResponse } from 'next/server';\nimport { exec } from 'child_process';\n"
           "export async function POST(request: Request) {\n  const body = await request.json();\n  exec('convert ' + body.file);\n"
           "  return NextResponse.json({ ok: true });\n}\n"
           "export async function GET(request: Request) {\n  const url = new URL(request.url);\n"
           "  return NextResponse.redirect(url.searchParams.get('next'));\n}\n")
    found = {f.rule_id for f in scan_project({"app/api/run/route.ts": src}).findings}
    assert found == {"SS002", "SS009"}
    safe = ("import { NextResponse } from 'next/server';\nexport async function GET(request: Request) {\n"
            "  const url = new URL(request.url);\n  return NextResponse.redirect(new URL('/done', url.origin));\n}\n")
    assert scan_project({"app/api/done/route.ts": safe}).findings == []


def test_aws_lambda_handlers_take_the_event_as_input():
    src = "const { exec } = require('child_process');\nexports.handler = async (event) => {\n  exec('echo ' + event.queryStringParameters.name);\n  return { statusCode: 200 };\n};\n"
    assert "SS002" in ids(src, "index.js")
    plain = "const { exec } = require('child_process');\nexports.other = async (event) => { exec('echo ' + event.name); };\n"
    assert ids(plain, "index.js") == set()


@pytest.mark.parametrize("route", [
    "server.route({ method: 'GET', path: '/x', handler: (request, h) => { exec('ls ' + request.query.d); return 'ok'; } });",
    "server.route([{ method: 'POST', path: '/x', options: { handler: async function (request, h) { exec('ls ' + request.payload.d); return h.response(); } } }]);",
])
def test_hapi_route_configuration_registers_handlers(route):
    src = f"const Hapi = require('@hapi/hapi');\nconst {{ exec }} = require('child_process');\nconst server = Hapi.server({{ port: 3000 }});\n{route}\n"
    assert "SS002" in ids(src)


def test_hapi_server_state_is_not_input_and_redirects_are_sinks():
    src = ("const Hapi = require('@hapi/hapi');\nconst server = Hapi.server({});\n"
           "server.route({ method: 'GET', path: '/a', handler: (request, h) => h.redirect(request.query.next) });\n"
           "server.route({ method: 'GET', path: '/b', handler: (request, h) => h.redirect('/x/' + request.auth.credentials.name) });\n")
    found = scan(src, "server.js").findings
    assert [(f.rule_id, f.location.line) for f in found] == [("SS009", 3)]


# ---------------------------------------------------------------------------------------------- XPath, LDAP, prototype pollution
NEW_IMPORTS = ("const xpath = require('xpath');\nconst ldap = require('ldapjs');\nconst _ = require('lodash');\n"
               "const ldapEscape = require('ldap-escape');")


@pytest.mark.parametrize(("body", "rule"), [
    ("xpath.select(\"//user[name='\" + req.query.n + \"']\", doc);", "SS012"),
    ("const client = ldap.createClient({ url: 'ldap://x' });\nclient.search('dc=x', { filter: '(uid=' + req.query.u + ')' }, () => {});", "SS013"),
    ("const client = ldap.createClient({ url: 'ldap://x' });\nclient.bind('uid=' + req.body.user + ',dc=x', 'pw', () => {});", "SS013"),
    ("const tgt = {}; tgt[req.body.a][req.body.b] = 1;", "SS014"),
    ("_.set({}, req.body.path, 1);", "SS014"),
])
def test_xpath_ldap_and_prototype_pollution_sinks(body, rule):
    assert rule in ids(express(body, NEW_IMPORTS))


@pytest.mark.parametrize("body", [
    "xpath.select('//user[name=$n]', doc, false);",
    "const client = ldap.createClient({ url: 'ldap://x' });\nclient.search('dc=x', { filter: '(uid=' + ldapEscape.filter`${req.query.u}` + ')' }, () => {});",
    "const tgt = {}; tgt.a.b = req.body.v; tgt['x']['y'] = req.body.v;",
    "const counts = {}; counts[req.body.k] = 1;",
    "_.set({}, 'a.b', req.body.v);",
])
def test_look_alikes_for_the_new_injection_classes_are_quiet(body):
    assert ids(express(body, NEW_IMPORTS)) == set()


# ---------------------------------------------------------------------------------------------- EJS / Handlebars templates
ROUTE = ("const express = require('express');\nconst app = express();\n"
         "app.get('/p', (req, res) => { res.render('profile', { name: req.query.name, bio: req.query.bio, id: parseInt(req.query.id) }); });\n")


def render_findings(template_name: str, template: str):
    files = {"app.js": ROUTE, f"views/{template_name}": template}
    return [(f.rule_id, f.location.file, f.location.line) for f in scan_project(files).findings]


def test_ejs_raw_output_of_a_request_value_is_xss_at_the_template_line():
    found = render_findings("profile.ejs", "<h1><%= name %></h1>\n<div><%- bio %></div>\n<p><%- name %></p>\n<i><%- id %></i>\n")
    assert sorted(found) == [("SS006", "views/profile.ejs", 2), ("SS006", "views/profile.ejs", 3)]


@pytest.mark.parametrize("template", [
    "<div><%= bio %></div>",
    "<div><%- escapeHtml(bio) %></div>",
    "<div><%- JSON.stringify(bio) %></div>",
    "<div><%- 'static' %></div>",
    "<div><%- title %></div>",
    "<% const x = 'safe'; %><div><%- x %></div>",
])
def test_ejs_escaped_neutralised_and_unrelated_outputs_are_quiet(template):
    assert render_findings("profile.ejs", template) == []


def test_ejs_loop_variables_and_includes_follow_the_context():
    files = {"app.js": ("const express = require('express');\nconst app = express();\n"
                        "app.get('/p', (req, res) => { res.render('list', { items: req.body.items }); });\n"),
             "views/list.ejs": "<ul><% items.forEach(function (item) { %><li><%- item.title %></li><% }) %></ul>\n<%- include('footer') %>\n",
             "views/footer.ejs": "<footer><%- items.length %> <%- items[0] %></footer>\n"}
    found = {(f.location.file, f.location.line) for f in scan_project(files).findings if f.rule_id == "SS006"}
    assert found == {("views/list.ejs", 1), ("views/footer.ejs", 1)}


def test_handlebars_triple_stash_and_blocks():
    template = "<p>{{name}}</p>\n<p>{{{bio}}}</p>\n{{#each items}}<li>{{{this.title}}}</li>{{/each}}\n{{{ id }}}\n"
    assert render_findings("profile.hbs", template) == [("SS006", "views/profile.hbs", 2)]


def test_prototype_pollution_needs_both_keys_from_the_attacker():
    both = "const t = {}; t[req.body.a][req.body.b] = 1;"
    one = "const t = {}; t[req.body.a]['fixed'] = 1;"
    helper = ("const express = require('express');\nconst app = express();\nconst store = {};\n"
              "function put(a, b) { store[a][b] = 1; }\napp.get('/y', (req, res) => { put(req.query.k, 'fixed'); });\n")
    assert "SS014" in ids(express(both))
    assert "SS014" not in ids(express(one))
    assert "SS014" not in ids(express("const t = {}; const k = 'fixed'; t[req.body.a][k] = 1;"))
    assert "SS014" not in ids(helper)


def test_ejs_include_of_a_variable_template_is_not_an_output():
    files = {"app.js": ROUTE.replace("'profile'", "'wrap'").replace("bio: req.query.bio", "bio: req.query.bio, part: req.query.part"),
             "views/wrap.ejs": "<main><%- include(part) %></main>\n"}
    assert scan_project(files).findings == []
