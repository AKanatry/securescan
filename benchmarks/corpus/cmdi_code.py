"""Benchmark corpus: command injection (CWE-78) and code injection (CWE-94)."""
import ast
import os
import shlex
import subprocess
import sys

from flask import Flask, jsonify, request

app = Flask(__name__)
ALLOWED_HOSTS = {"localhost", "example.org"}
ACTIONS = {"start": "systemctl start app", "stop": "systemctl stop app"}


# ------------------------------------------------------------------ vulnerable
@app.route("/c1")
def v_os_system_concat():
    host = request.args.get("host")
    os.system("ping -c 1 " + host)  # VULN: SS002
    return "ok"


@app.route("/c2")
def v_os_popen_fstring():
    return os.popen(f"nslookup {request.args['d']}").read()  # VULN: SS002


@app.route("/c3")
def v_subprocess_shell_true():
    subprocess.run("tar czf out.tgz " + request.form["dir"], shell=True)  # VULN: SS002
    return "ok"


@app.route("/c4")
def v_check_output_shell():
    cmd = "git log --author=" + request.args["a"]
    return subprocess.check_output(cmd, shell=True)  # VULN: SS002


@app.route("/c5")
def v_popen_format():
    p = subprocess.Popen("convert {} out.png".format(request.args["f"]), shell=True)  # VULN: SS002
    return str(p.pid)


@app.route("/c6")
def v_getoutput():
    return subprocess.getoutput("whois " + request.args["q"])  # VULN: SS002


def run_shell(command):
    os.system(command)  # VULN: SS002


@app.route("/c7")
def v_via_helper():
    run_shell("backup " + request.args["name"])
    return "ok"


def make_cmd(user_input):
    return f"echo {user_input} >> log.txt"


@app.route("/c8")
def v_helper_builds_command():
    os.system(make_cmd(request.args["m"]))  # VULN: SS002
    return "ok"


class Task:
    def __init__(self, arg):
        self.arg = arg

    def run(self):
        os.system("task " + self.arg)  # VULN: SS002


@app.route("/c9")
def v_class_instance():
    Task(request.args["t"]).run()
    return "ok"


@app.route("/c10")
def v_env_source():
    os.system("cat " + os.environ["LOGFILE"])  # VULN: SS002


@app.route("/c11")
def v_eval_param():
    return str(eval(request.args["expr"]))  # VULN: SS003


@app.route("/c12")
def v_exec_body():
    exec(request.get_data(as_text=True))  # VULN: SS003
    return "ok"


@app.route("/c13")
def v_eval_in_fstring():
    value = eval(f"{request.args['a']} + 1")  # VULN: SS003
    return str(value)


@app.route("/c14")
def v_dynamic_import():
    import importlib

    mod = importlib.import_module(request.args["m"])  # VULN: SS003
    return mod.__name__


def v_cli_argv():
    os.system("rm -rf " + sys.argv[1])  # VULN: SS002


@app.route("/c15")
def v_compile_then_exec():
    code = compile(request.form["src"], "<s>", "exec")
    exec(code)  # VULN: SS003
    return "ok"


@app.route("/cs0")
def s_compile_only():
    code = compile(request.form["src"], "<s>", "exec")  # syntax check, never executed
    return str(len(code.co_code))


# ------------------------------------------------------------------ safe
@app.route("/cs1")
def s_list_form():
    subprocess.run(["ping", "-c", "1", request.args["host"]])
    return "ok"


@app.route("/cs2")
def s_shlex_quote():
    subprocess.run("ping -c 1 " + shlex.quote(request.args["host"]), shell=True)
    return "ok"


@app.route("/cs3")
def s_allowlist():
    host = request.args["host"]
    if host not in ALLOWED_HOSTS:
        return "forbidden", 403
    os.system("ping -c 1 " + host)
    return "ok"


@app.route("/cs4")
def s_dispatch_table():
    cmd = ACTIONS.get(request.args.get("action"))
    if cmd:
        os.system(cmd)
    return "ok"


@app.route("/cs5")
def s_int_cast():
    n = int(request.args["n"])
    os.system("sleep %d" % n)
    return "ok"


@app.route("/cs6")
def s_literal_eval():
    return jsonify(ast.literal_eval(request.args["v"]))


@app.route("/cs7")
def s_constant_command():
    os.system("uptime")
    return "ok"


@app.route("/cs8")
def s_isalnum_guard():
    name = request.args["name"]
    if not name.isalnum():
        return "bad", 400
    os.system("useradd " + name)
    return "ok"


@app.route("/cs9")
def s_reassigned():
    cmd = request.args["c"]
    cmd = "date"
    os.system(cmd)
    return "ok"


def s_helper_ignores_input(value):
    return "static"


@app.route("/cs10")
def s_helper_discards_input():
    os.system(s_helper_ignores_input(request.args["x"]))
    return "ok"


def s_run_fixed(argv):
    subprocess.run(argv)


@app.route("/cs11")
def s_list_via_helper():
    s_run_fixed(["ls", "-l", "/tmp"])
    return "ok"


@app.route("/cs12")
def s_regex_guard():
    import re

    ref = request.args["ref"]
    if not re.match(r"^[A-Za-z0-9_\-]+$", ref):
        return "bad", 400
    os.system("git checkout " + ref)
    return "ok"
