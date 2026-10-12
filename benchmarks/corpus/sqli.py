"""Benchmark corpus: SQL injection (CWE-89).

Lines ending in ``# VULN: SSxxx`` are true positives; every other line is expected to be clean.
"""
import sqlite3

import pandas as pd
import psycopg2
from django.db import connection
from django.http import HttpResponse
from flask import Flask, jsonify, request
from sqlalchemy import select, text

from app.models import User, session

app = Flask(__name__)
ALLOWED_SORT = {"name": "name", "date": "created_at"}
TABLES = ("users", "orders")


def get_db():
    return sqlite3.connect("app.db")


# ------------------------------------------------------------------ vulnerable
@app.route("/v1")
def v_percent_format():
    name = request.args.get("name")
    cur = get_db().cursor()
    cur.execute("SELECT * FROM users WHERE name = '%s'" % name)  # VULN: SS001
    return jsonify(cur.fetchall())


@app.route("/v2")
def v_fstring():
    uid = request.args["id"]
    conn = sqlite3.connect("app.db")
    conn.execute(f"DELETE FROM users WHERE id = {uid}")  # VULN: SS001
    return "deleted"


@app.route("/v3")
def v_concat():
    q = "SELECT * FROM items WHERE title LIKE '%" + request.form["q"] + "%'"
    cur = sqlite3.connect("app.db").cursor()
    cur.execute(q)  # VULN: SS001
    return jsonify(cur.fetchall())


@app.route("/v4")
def v_format_method():
    cur = sqlite3.connect("app.db").cursor()
    cur.execute("SELECT * FROM t WHERE a = '{}' AND b = '{}'".format(request.args["a"], "x"))  # VULN: SS001
    return "ok"


def build_query(term):
    return "SELECT * FROM products WHERE name = '" + term + "'"


@app.route("/v5")
def v_helper_builds_query():
    cur = get_db().cursor()
    cur.execute(build_query(request.args["term"]))  # VULN: SS001
    return "ok"


def run_query(cur, where):
    cur.execute("SELECT * FROM logs WHERE " + where)  # VULN: SS001
    return cur.fetchall()


@app.route("/v6")
def v_helper_executes():
    return jsonify(run_query(get_db().cursor(), request.args["w"]))


@app.route("/v7")
def v_sqlalchemy_text_fstring():
    rows = session.execute(text(f"SELECT * FROM users WHERE email = '{request.args['email']}'"))  # VULN: SS001
    return jsonify([tuple(r) for r in rows])


def v_django_raw(request):
    name = request.GET["name"]
    users = User.objects.raw("SELECT * FROM auth_user WHERE username = '%s'" % name)  # VULN: SS001
    return HttpResponse(str(list(users)))


def v_django_cursor(request):
    with connection.cursor() as cursor:
        cursor.execute("SELECT * FROM t WHERE x = " + request.GET["x"])  # VULN: SS001
        return HttpResponse(str(cursor.fetchall()))


@app.route("/v9")
def v_executemany_fstring():
    cur = get_db().cursor()
    cur.executemany(f"INSERT INTO t VALUES ({request.args['v']})", [])  # VULN: SS001
    return "ok"


class Repo:
    def __init__(self, table):
        self.table = table
        self.conn = sqlite3.connect("app.db")

    def find(self):
        return self.conn.execute("SELECT * FROM " + self.table).fetchall()  # VULN: SS001


@app.route("/v10")
def v_class_field():
    return jsonify(Repo(request.args["t"]).find())


@app.route("/v11", methods=["POST"])
def v_json_body():
    data = request.get_json()
    cur = get_db().cursor()
    cur.execute("UPDATE users SET bio = '" + data["bio"] + "' WHERE id = 1")  # VULN: SS001
    return "ok"


@app.route("/v12")
def v_cookie():
    token = request.cookies.get("session")
    cur = get_db().cursor()
    cur.execute("SELECT * FROM sessions WHERE token = '%s'" % token)  # VULN: SS001
    return "ok"


@app.route("/v13/<name>")
def v_path_param(name):
    cur = get_db().cursor()
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  # VULN: SS001
    return "ok"


@app.route("/v14")
def v_order_by():
    cur = get_db().cursor()
    cur.execute("SELECT * FROM users ORDER BY " + request.args.get("sort", "id"))  # VULN: SS001
    return "ok"


@app.route("/v15")
def v_psycopg2():
    conn = psycopg2.connect("dbname=x")
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM t WHERE c = '%s'" % request.args["c"])  # VULN: SS001
    return "ok"


@app.route("/v16")
def v_pandas():
    df = pd.read_sql("SELECT * FROM t WHERE id = " + request.args["id"], get_db())  # VULN: SS001
    return df.to_json()


@app.route("/v17")
def v_loop_built_query():
    conditions = []
    for key, value in request.args.items():
        conditions.append(f"{key} = '{value}'")
    cur = get_db().cursor()
    cur.execute("SELECT * FROM t WHERE " + " AND ".join(conditions))  # VULN: SS001
    return "ok"


@app.route("/v18")
def v_tuple_unpack_then_use():
    a, b = request.args["a"], "static"
    cur = get_db().cursor()
    cur.execute("SELECT * FROM t WHERE a = '" + a + "' AND b = '" + b + "'")  # VULN: SS001
    return "ok"


# ------------------------------------------------------------------ safe
@app.route("/s1")
def s_qmark_params():
    cur = get_db().cursor()
    cur.execute("SELECT * FROM users WHERE name = ?", (request.args.get("name"),))
    return jsonify(cur.fetchall())


@app.route("/s2")
def s_named_params():
    cur = get_db().cursor()
    cur.execute("SELECT * FROM users WHERE name = :n", {"n": request.args.get("name")})
    return jsonify(cur.fetchall())


@app.route("/s3")
def s_psycopg2_params():
    conn = psycopg2.connect("dbname=x")
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM t WHERE c = %s", (request.args["c"],))
    return "ok"


@app.route("/s4")
def s_int_cast():
    uid = int(request.args["id"])
    cur = get_db().cursor()
    cur.execute("DELETE FROM users WHERE id = " + str(uid))
    return "ok"


@app.route("/s5")
def s_allowlist_mapping():
    col = ALLOWED_SORT.get(request.args.get("sort"), "name")
    cur = get_db().cursor()
    cur.execute("SELECT * FROM users ORDER BY " + col)
    return "ok"


@app.route("/s6")
def s_membership_guard():
    table = request.args["t"]
    if table not in TABLES:
        return "bad", 400
    cur = get_db().cursor()
    cur.execute("SELECT * FROM " + table)
    return "ok"


@app.route("/s7")
def s_isdigit_guard():
    uid = request.args["id"]
    if not uid.isdigit():
        return "bad", 400
    cur = get_db().cursor()
    cur.execute(f"SELECT * FROM users WHERE id = {uid}")
    return "ok"


@app.route("/s8")
def s_sqlalchemy_orm():
    stmt = select(User).where(User.name == request.args["name"])
    return jsonify([u.name for u in session.execute(stmt)])


@app.route("/s9")
def s_sqlalchemy_text_bound():
    rows = session.execute(text("SELECT * FROM users WHERE email = :e"), {"e": request.args["email"]})
    return jsonify([tuple(r) for r in rows])


def s_django_orm(request):
    users = User.objects.filter(username=request.GET["name"])
    return HttpResponse(str(list(users)))


@app.route("/s10")
def s_placeholders_join():
    ids = [int(i) for i in request.args.getlist("id")]
    marks = ",".join("?" * len(ids))
    cur = get_db().cursor()
    cur.execute(f"SELECT * FROM t WHERE id IN ({marks})", ids)
    return "ok"


@app.route("/s11")
def s_constant_query():
    cur = get_db().cursor()
    cur.execute("SELECT count(*) FROM users")
    return str(cur.fetchone())


@app.route("/s12")
def s_constant_table_fstring():
    table = "users"
    cur = get_db().cursor()
    cur.execute(f"SELECT count(*) FROM {table}")
    return str(cur.fetchone())


@app.route("/s13")
def s_reassigned_before_use():
    name = request.args["name"]
    name = "admin"
    cur = get_db().cursor()
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")
    return "ok"


@app.route("/s14")
def s_regex_guard():
    import re

    code = request.args["code"]
    if not re.fullmatch(r"[A-Z0-9]{6}", code):
        return "bad", 400
    cur = get_db().cursor()
    cur.execute("SELECT * FROM coupons WHERE code = '" + code + "'")
    return "ok"


@app.route("/s15")
def s_database_value_not_source():
    cur = get_db().cursor()
    cur.execute("SELECT name FROM users LIMIT 1")
    name = cur.fetchone()[0]
    cur.execute("SELECT * FROM audit WHERE who = ?", (name,))
    return "ok"
