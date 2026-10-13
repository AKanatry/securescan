"""Holdout: constructs that are hard for any static taint analysis. Labeled honestly - misses here are expected."""
import functools
import os
import re
import shlex
import sqlite3
import subprocess
import threading

from flask import Flask, request

app = Flask(__name__)
HANDLERS = {}
_last_command = None


def register(name):
    def deco(fn):
        HANDLERS[name] = fn
        return fn
    return deco


@register("echo")
def echo_handler(arg):
    os.system("echo " + arg)  # VULN: SS002


@app.route("/dispatch")
def dispatch():
    handler = HANDLERS.get(request.args["op"])
    return str(handler(request.args["arg"]))


@app.route("/getattr")
def dynamic_attr():
    name = request.args["fn"]
    return str(getattr(os, name)(request.args["x"]))


def make_runner(prefix):
    def run(arg):
        os.system(prefix + arg)  # VULN: SS002
    return run


@app.route("/closure")
def closure_runner():
    runner = make_runner("ls ")
    runner(request.args["d"])
    return "ok"


@app.route("/partial")
def partial_runner():
    sh = functools.partial(subprocess.run, shell=True)
    sh("ping -c1 " + request.args["h"])  # VULN: SS002
    return "ok"


@app.route("/stash", methods=["POST"])
def stash():
    global _last_command
    _last_command = request.form["cmd"]
    return "stored"


@app.route("/run-stashed")
def run_stashed():
    os.system(_last_command or "true")  # VULN: SS002
    return "ok"


@app.route("/thread")
def threaded():
    host = request.args["host"]

    def work():
        os.system("nslookup " + host)  # VULN: SS002

    threading.Thread(target=work).start()
    return "started"


@app.route("/sanitised-by-helper")
def helper_sanitised():
    name = clean_name(request.args["name"])
    os.system("useradd " + name)
    return "ok"


def clean_name(value):
    if not re.fullmatch(r"[a-z][a-z0-9_]{2,15}", value):
        raise ValueError("bad name")
    return value


@app.route("/sanitised-by-regex-sub")
def regex_sub():
    name = re.sub(r"[^a-z0-9]", "", request.args["name"])
    os.system("useradd " + name)
    return "ok"


@app.route("/quote")
def quoted():
    os.system("grep " + shlex.quote(request.args["pat"]) + " /var/log/app.log")
    return "ok"


@app.route("/join")
def joined():
    parts = [request.args["a"], request.args["b"]]
    os.system(" ".join(parts))  # VULN: SS002
    return "ok"


@app.route("/format-map")
def format_map():
    ctx = {"who": request.args["who"]}
    os.system("echo {who}".format(**ctx))  # VULN: SS002
    return "ok"


@app.route("/db-roundtrip", methods=["POST"])
def second_order():
    conn = sqlite3.connect("db")
    conn.execute("INSERT INTO notes(body) VALUES (?)", (request.form["body"],))
    body = conn.execute("SELECT body FROM notes ORDER BY id DESC LIMIT 1").fetchone()[0]
    os.system("echo " + body)  # VULN: SS002
    return "ok"


@app.route("/list-arg")
def list_arg():
    subprocess.run(["grep", "-r", request.args["pat"], "/var/log"])
    return "ok"


@app.route("/int-in-fstring")
def int_cast():
    n = int(request.args["n"])
    os.system(f"head -n {n} /var/log/app.log")
    return "ok"


@app.route("/ternary")
def ternary():
    v = request.args.get("v")
    cmd = "echo " + v if v else "true"
    os.system(cmd)  # VULN: SS002
    return "ok"


@app.route("/try-finally")
def try_finally():
    cmd = request.args["c"]
    try:
        pass
    finally:
        os.system(cmd)  # VULN: SS002
    return "ok"


@app.route("/with")
def with_stmt():
    with open("/tmp/x", "w") as fh:
        fh.write("x")
    os.system("cat " + request.args["f"])  # VULN: SS002
    return "ok"


@app.route("/lambda")
def lam():
    run = lambda c: os.system(c)  # VULN: SS002
    run(request.args["c"])
    return "ok"
