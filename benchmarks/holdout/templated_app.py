"""Holdout: views that hand data to templates (Flask, Jinja2 Environment, Django).

Written after the template analysis, so this file documents behaviour and guards regressions; it is not a blind test.
"""
import bleach
from django.shortcuts import render as dj_render
from flask import Flask, render_template, request
from jinja2 import Environment, FileSystemLoader
from markupsafe import escape

app = Flask(__name__)
SITE_BANNER = "<b>Spring sale</b>"
unsafe_env = Environment(loader=FileSystemLoader("templates"))  # VULN: SS043
safe_env = Environment(loader=FileSystemLoader("templates"), autoescape=True)


@app.route("/profile", methods=["POST"])
def profile():
    return render_template("ta_profile.html", bio=request.form["bio"], name=request.form["name"])


@app.route("/profile-clean", methods=["POST"])
def profile_clean():
    cleaned = bleach.clean(request.form["bio"], tags=["b", "i"])
    return render_template("ta_profile.html", bio=cleaned, name="anonymous")


@app.route("/profile-escaped", methods=["POST"])
def profile_escaped():
    return render_template("ta_profile.html", bio=escape(request.form["bio"]), name="anonymous")


@app.route("/banner")
def banner():
    return render_template("ta_banner.html", banner=SITE_BANNER, who=request.args.get("who", ""))


@app.route("/comments", methods=["POST"])
def comments():
    items = [{"text": request.form["text"]}]
    return render_template("ta_comments.html", comments=items)


@app.route("/widget")
def widget():
    return render_template("ta_page.html", html=request.args["h"], title="widget")


def wrap(content):
    return render_template("ta_wrap.html", content=content)


@app.route("/wrapped")
def wrapped():
    return wrap(request.args["c"])


@app.route("/report")
def report():
    return unsafe_env.get_template("ta_report.html").render(title=request.args["t"])


@app.route("/report-safe")
def report_safe():
    return safe_env.get_template("ta_report.html").render(title=request.args["t"])


@app.route("/data")
def data():
    return render_template("ta_data.html", payload=request.args["p"])


def note_view(request):
    return dj_render(request, "ta_note.html", {"note": request.POST["note"], "owner": "staff"})


def context_view(request):
    note = request.POST["note"]
    return dj_render(request, "ta_note.html", locals())
