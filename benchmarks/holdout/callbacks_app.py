"""Holdout: functions handed to threads, pools and map(). Written after the callback support existed (regression coverage)."""
import os
import shlex
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor

from flask import Flask, request

app = Flask(__name__)
pool = ThreadPoolExecutor(max_workers=2)


def ping(host):
    os.system("ping -c1 " + host)  # VULN: SS002


def archive(path):
    subprocess.run("tar czf out.tgz " + path, shell=True)  # VULN: SS002


def noop(value):
    return value.strip()


@app.route("/ping", methods=["POST"])
def start_ping():
    threading.Thread(target=ping, args=(request.form["host"],)).start()
    return "started"


@app.route("/archive", methods=["POST"])
def start_archive():
    pool.submit(archive, request.form["path"])
    return "queued"


@app.route("/bulk", methods=["POST"])
def bulk():
    list(pool.map(ping, request.form.getlist("hosts")))
    return "queued"


@app.route("/deferred", methods=["POST"])
def deferred():
    target = request.form["target"]
    pool.submit(lambda: os.system("nslookup " + target))  # VULN: SS002
    return "queued"


@app.route("/ping-quoted", methods=["POST"])
def start_ping_quoted():
    pool.submit(ping, shlex.quote(request.form["host"]))
    return "queued"


@app.route("/ping-fixed")
def ping_fixed():
    threading.Thread(target=ping, args=("localhost",)).start()
    return "started"


@app.route("/echo")
def echo():
    return ",".join(map(noop, request.args.getlist("v")))  # VULN: SS006 (the callee's result is the input, stripped)


@app.route("/count")
def count():
    return str(len(list(map(noop, request.args.getlist("v")))))


@app.route("/shadow", methods=["POST"])
def shadow():
    cmd = request.form["cmd"]
    pool.submit(lambda cmd: os.system(cmd), "uptime")
    return "queued: " + str(len(cmd))
