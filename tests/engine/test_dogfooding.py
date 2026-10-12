"""Regression tests for precision issues found by scanning SecureScan with SecureScan."""

from __future__ import annotations

from tests.engine.helpers import FLASK_HEAD, rule_ids


def test_compile_alone_is_not_code_injection_but_exec_of_it_is():
    assert "SS003" not in rule_ids("import sys\ncode = compile(sys.argv[1], 'x', 'exec')\n")
    assert "SS003" in rule_ids("import sys\nexec(compile(sys.argv[1], 'x', 'exec'))\n")


def test_cli_and_env_input_does_not_trigger_location_type_classes():
    assert "SS004" not in rule_ids("import sys\nopen(sys.argv[1]).read()\n")
    assert "SS004" not in rule_ids("import os\nopen(os.environ['CFG']).read()\n")
    assert "SS005" not in rule_ids("import os, requests\nrequests.get(os.environ['URL'])\n")
    # ...but command injection from the CLI is still reported, and audit mode restores everything
    assert "SS002" in rule_ids("import os, sys\nos.system(sys.argv[1])\n")
    assert "SS004" in rule_ids("import sys\nopen(sys.argv[1]).read()\n", audit=True)


def test_remote_input_still_reaches_path_sinks():
    src = FLASK_HEAD + "@app.route('/f')\ndef f():\n    return open(request.args['p']).read()\n"
    assert "SS004" in rule_ids(src)


def test_database_results_are_not_the_query_parameters():
    src = FLASK_HEAD + """
import shutil
from sqlalchemy import select

@app.route("/d/<pid>")
def d(pid, db, Scan):
    ids = list(db.scalars(select(Scan.id).where(Scan.project_id == pid)))
    for sid in ids:
        shutil.rmtree("/data/" + sid)
    return "ok"
"""
    assert "SS004" not in rule_ids(src)


def test_sqlalchemy_builder_chain_parameters_are_bound():
    src = FLASK_HEAD + """
from sqlalchemy import select

@app.route("/u")
def u(db, User):
    stmt = select(User).where(User.name == request.args["n"]).order_by(User.id).limit(5)
    return str(db.execute(stmt).all())
"""
    assert "SS001" not in rule_ids(src)


def test_text_with_interpolation_is_still_sql_injection():
    src = FLASK_HEAD + """
from sqlalchemy import text

@app.route("/u")
def u(db):
    return str(db.execute(text("SELECT * FROM u WHERE n = '" + request.args["n"] + "'")).all())
"""
    assert "SS001" in rule_ids(src)


GUARDED_PARENTS = FLASK_HEAD + """
from pathlib import Path
ROOT = Path("/srv/files").resolve()

@app.route("/f")
def f():
    candidate = (ROOT / request.args["p"]).resolve()
    if ROOT not in candidate.parents:
        return "no", 403
    return open(candidate).read()
"""


def test_resolve_plus_parents_containment_guard():
    assert "SS004" not in rule_ids(GUARDED_PARENTS)
    unguarded = GUARDED_PARENTS.replace('    if ROOT not in candidate.parents:\n        return "no", 403\n', "")
    assert "SS004" in rule_ids(unguarded)


GUARDED_RELATIVE = FLASK_HEAD + """
from pathlib import Path
ROOT = Path("/srv/files").resolve()

@app.route("/f")
def f():
    target = (ROOT / request.args["p"]).resolve()
    try:
        target.relative_to(ROOT)
    except ValueError:
        return "no", 403
    return open(target).read()
"""


def test_relative_to_try_except_guard():
    assert "SS004" not in rule_ids(GUARDED_RELATIVE)
    assert "SS004" in rule_ids(GUARDED_RELATIVE.replace("target.relative_to(ROOT)", "pass"))


def test_fastapi_dependency_parameters_are_not_user_input():
    src = """
import os
from fastapi import Depends, FastAPI
from typing import Annotated
app = FastAPI()

def get_ctx():
    return object()

@app.get("/a")
def a(name: str, ctx=Depends(get_ctx)):
    os.system(name)          # `name` comes from the query string: vulnerable
    os.system(ctx.cmd)       # `ctx` is injected by the framework: not attacker data
    return {}

@app.get("/b")
def b(ctx: Annotated[object, Depends(get_ctx)]):
    os.system(ctx.cmd)
    return {}
"""
    from tests.engine.helpers import scan

    lines = sorted(f.location.line for f in scan(src).findings if f.rule_id == "SS002")
    assert lines == [12]  # only the query-string value


def test_statement_type_propagates_through_builder_chains():
    src = FLASK_HEAD + """
from sqlalchemy import select, text

@app.route("/u")
def u(db, User):
    q = select(User)
    q = q.where(User.name == request.args["n"])
    q = q.order_by(request.args["o"])
    return str(db.execute(q).all())
"""
    assert "SS001" not in rule_ids(src)


def test_orm_get_returns_a_row_not_the_primary_key():
    src = FLASK_HEAD + """
import shutil

@app.route("/s/<sid>")
def s(sid, db, Scan):
    row = db.get(Scan, sid)
    shutil.rmtree("/data/" + row.id)
    return "ok"
"""
    assert "SS004" not in rule_ids(src)


def test_dict_get_with_a_default_still_propagates_the_default():
    src = "import os, sys\nCFG = {}\nos.system(CFG.get('k', sys.argv[1]))\n"
    assert "SS002" in rule_ids(src)
