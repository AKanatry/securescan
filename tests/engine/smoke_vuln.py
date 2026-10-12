import hashlib
import os
import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/user")
def user():
    name = request.args.get("name")
    conn = sqlite3.connect("db.sqlite")
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE name = '%s'" % name)
    return "ok"


@app.route("/ping")
def ping():
    host = request.args["host"]
    os.system("ping -c1 " + host)
    return "<h1>" + host + "</h1>"


def helper(x):
    subprocess.run("ls " + x, shell=True)


@app.route("/h")
def h():
    helper(request.form["d"])
    digest = hashlib.md5(b"x").hexdigest()
    return digest
