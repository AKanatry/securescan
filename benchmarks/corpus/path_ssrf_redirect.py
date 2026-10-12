"""Benchmark corpus: path traversal (CWE-22), SSRF (CWE-918), open redirect (CWE-601)."""
import os
import re
import shutil
from pathlib import Path
from urllib.parse import urlparse

import httpx
import requests
from flask import Flask, redirect, request, send_file, send_from_directory, url_for
from werkzeug.utils import secure_filename

app = Flask(__name__)
BASE_DIR = "/srv/files"
UPLOAD_DIR = Path("/srv/uploads")
ALLOWED_HOSTS = {"api.example.com", "cdn.example.com"}
SAFE_REDIRECTS = ("/home", "/profile")


# ------------------------------------------------------------------ path traversal: vulnerable
@app.route("/p1")
def v_open_concat():
    with open(BASE_DIR + "/" + request.args["name"]) as fh:  # VULN: SS004
        return fh.read()


@app.route("/p2")
def v_open_join():
    path = os.path.join(BASE_DIR, request.args["name"])
    return open(path).read()  # VULN: SS004


@app.route("/p3")
def v_send_file():
    return send_file(request.args["f"])  # VULN: SS004


@app.route("/p4/<path:filename>")
def v_path_param(filename):
    return open(f"{BASE_DIR}/{filename}", "rb").read()  # VULN: SS004


@app.route("/p5")
def v_pathlib_read():
    return (UPLOAD_DIR / request.args["name"]).read_text()  # VULN: SS004


@app.route("/p6", methods=["POST"])
def v_save_upload_original_name():
    f = request.files["file"]
    f.save(os.path.join(str(UPLOAD_DIR), f.filename))  # VULN: SS004
    return "ok"


@app.route("/p7")
def v_remove():
    os.remove(os.path.join(BASE_DIR, request.args["f"]))  # VULN: SS004
    return "ok"


@app.route("/p8")
def v_shutil():
    shutil.copy(request.args["src"], "/tmp/out")  # VULN: SS004
    return "ok"


def read_user_file(name):
    return open("/data/" + name).read()  # VULN: SS004


@app.route("/p9")
def v_via_helper():
    return read_user_file(request.args["name"])


@app.route("/p10")
def v_realpath_without_check():
    p = os.path.realpath(os.path.join(BASE_DIR, request.args["f"]))
    return open(p).read()  # VULN: SS004


@app.route("/p11")
def v_weak_startswith_without_realpath():
    p = os.path.join(BASE_DIR, request.args["f"])
    if not p.startswith(BASE_DIR):
        return "no", 403
    return open(p).read()  # VULN: SS004


# ------------------------------------------------------------------ path traversal: safe
@app.route("/ps1")
def s_basename():
    return open(os.path.join(BASE_DIR, os.path.basename(request.args["name"]))).read()


@app.route("/ps2", methods=["POST"])
def s_secure_filename():
    f = request.files["file"]
    f.save(os.path.join(str(UPLOAD_DIR), secure_filename(f.filename)))
    return "ok"


@app.route("/ps3")
def s_realpath_prefix_check():
    p = os.path.realpath(os.path.join(BASE_DIR, request.args["f"]))
    if not p.startswith(BASE_DIR + os.sep):
        return "no", 403
    return open(p).read()


@app.route("/ps4")
def s_allowlist():
    name = request.args["name"]
    if name not in ("a.txt", "b.txt"):
        return "no", 404
    return open(os.path.join(BASE_DIR, name)).read()


@app.route("/ps5")
def s_send_from_directory():
    return send_from_directory(BASE_DIR, request.args["f"])


@app.route("/ps6")
def s_constant_path():
    return open("/etc/hostname").read()


@app.route("/ps7")
def s_dotdot_rejected():
    name = request.args["name"]
    if ".." in name or name.startswith("/"):
        return "no", 400
    return open(os.path.join(BASE_DIR, name)).read()


@app.route("/ps8")
def s_numeric_id():
    return open(f"{BASE_DIR}/{int(request.args['id'])}.txt").read()


@app.route("/ps9")
def s_regex_guard():
    name = request.args["name"]
    if not re.fullmatch(r"[A-Za-z0-9_]+", name):
        return "no", 400
    return open(f"{BASE_DIR}/{name}.txt").read()


# ------------------------------------------------------------------ SSRF: vulnerable
@app.route("/f1")
def v_requests_get():
    return requests.get(request.args["url"]).text  # VULN: SS005


@app.route("/f2")
def v_requests_post_json():
    r = requests.post(request.json["callback"], json={"ok": True})  # VULN: SS005
    return str(r.status_code)


@app.route("/f3")
def v_httpx():
    return httpx.get(request.args["u"]).text  # VULN: SS005


@app.route("/f4")
def v_urlopen():
    import urllib.request

    return urllib.request.urlopen(request.args["u"]).read()  # VULN: SS005


@app.route("/f5")
def v_fstring_host():
    return requests.get(f"http://{request.args['host']}/status").text  # VULN: SS005


@app.route("/f6")
def v_session():
    s = requests.Session()
    return s.get(request.args["u"]).text  # VULN: SS005


def fetch(url):
    return requests.get(url, timeout=5)  # VULN: SS005


@app.route("/f7")
def v_via_helper():
    return fetch(request.args["u"]).text


@app.route("/f8")
def v_requests_request_kw():
    return requests.request("GET", request.args["u"]).text  # VULN: SS005


# ------------------------------------------------------------------ SSRF: safe
@app.route("/fs1")
def s_host_allowlist():
    url = request.args["u"]
    if urlparse(url).hostname not in ALLOWED_HOSTS:
        return "forbidden", 403
    return requests.get(url).text


@app.route("/fs2")
def s_fixed_base_and_encoded_path():
    from urllib.parse import quote

    return requests.get("https://api.example.com/items/" + quote(request.args["id"])).text


@app.route("/fs3")
def s_fixed_url_tainted_params():
    return requests.get("https://api.example.com/search", params={"q": request.args["q"]}).text


@app.route("/fs4")
def s_numeric_id_in_path():
    return requests.get(f"https://api.example.com/users/{int(request.args['id'])}").text


# ------------------------------------------------------------------ open redirect
@app.route("/r1")
def v_redirect_param():
    return redirect(request.args["next"])  # VULN: SS009


@app.route("/r2")
def v_redirect_concat():
    return redirect("https://" + request.args["host"] + "/login")  # VULN: SS009


@app.route("/r3")
def v_redirect_referrer():
    return redirect(request.referrer)  # VULN: SS009


@app.route("/rs1")
def s_redirect_url_for():
    return redirect(url_for("index"))


@app.route("/rs2")
def s_redirect_allowlist():
    target = request.args.get("next", "/home")
    if target not in SAFE_REDIRECTS:
        target = "/home"
    return redirect(target)


@app.route("/rs3")
def s_redirect_constant():
    return redirect("/dashboard")
