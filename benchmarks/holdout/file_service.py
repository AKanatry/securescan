"""Holdout: a file-management API (Flask, pathlib, zipfile, templates, xml)."""
import io
import mimetypes
import os
import shutil
import zipfile
from pathlib import Path
from xml.etree import ElementTree

from flask import Flask, abort, jsonify, render_template_string, request, send_file, send_from_directory
from jinja2 import Environment, FileSystemLoader, Template
from werkzeug.utils import secure_filename

app = Flask(__name__)
ROOT = Path("/srv/storage").resolve()
ENV = Environment(loader=FileSystemLoader("templates"), autoescape=True)


def safe_join(base: Path, name: str) -> Path:
    candidate = (base / name).resolve()
    if base not in candidate.parents and candidate != base:
        abort(403)
    return candidate


@app.route("/files/<path:name>")
def get_file(name):
    return send_file(ROOT / name)  # VULN: SS004


@app.route("/files2/<path:name>")
def get_file_checked(name):
    return send_file(safe_join(ROOT, name))


@app.route("/files3/<name>")
def get_file_flask_helper(name):
    return send_from_directory(str(ROOT), name)


@app.route("/delete", methods=["POST"])
def delete():
    target = ROOT / request.form["path"]
    if target.is_dir():
        shutil.rmtree(target)  # VULN: SS004
    else:
        target.unlink()  # VULN: SS004
    return jsonify(ok=True)


@app.route("/rename", methods=["POST"])
def rename():
    src = safe_join(ROOT, request.form["src"])
    dst = safe_join(ROOT, request.form["dst"])
    src.rename(dst)
    return jsonify(ok=True)


@app.route("/upload", methods=["POST"])
def upload():
    f = request.files["file"]
    name = secure_filename(f.filename)
    f.save(str(ROOT / name))
    return jsonify(saved=name)


@app.route("/upload-raw", methods=["POST"])
def upload_raw():
    f = request.files["file"]
    f.save(os.path.join(str(ROOT), f.filename))  # VULN: SS004
    return jsonify(saved=f.filename)


@app.route("/zip", methods=["POST"])
def make_zip():
    names = request.json["files"]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for n in names:
            zf.write(ROOT / n, arcname=n)  # VULN: SS004
    buf.seek(0)
    return send_file(buf, mimetype="application/zip")


@app.route("/greet")
def greet():
    return render_template_string("Hello " + request.args.get("name", "world"))  # VULN: SS007


@app.route("/greet2")
def greet_safe():
    return render_template_string("Hello {{ name }}", name=request.args.get("name", "world"))


@app.route("/page")
def page():
    tpl = Template(request.args["tpl"])  # VULN: SS007
    return tpl.render()


@app.route("/xml", methods=["POST"])
def parse_xml():
    tree = ElementTree.fromstring(request.data)  # VULN: SS010
    return jsonify(tag=tree.tag)


@app.route("/mime")
def mime():
    guess, _ = mimetypes.guess_type(request.args.get("name", ""))
    return jsonify(type=guess)
