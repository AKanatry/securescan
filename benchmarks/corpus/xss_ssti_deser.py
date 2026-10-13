"""Benchmark corpus: XSS (CWE-79), SSTI (CWE-1336), deserialization (CWE-502), XML (CWE-611), ReDoS."""
import html
import json
import pickle
import re
import xml.etree.ElementTree as ET

import jinja2
import yaml
from flask import Flask, Markup, jsonify, render_template, render_template_string, request
from markupsafe import escape

app = Flask(__name__)


# ------------------------------------------------------------------ XSS: vulnerable
@app.route("/x1")
def v_reflect_concat():
    return "<h1>Hello " + request.args.get("name", "") + "</h1>"  # VULN: SS006


@app.route("/x2")
def v_reflect_fstring():
    q = request.args["q"]
    return f"<p>Results for {q}</p>"  # VULN: SS006


@app.route("/x3")
def v_markup():
    return render_template("page.html", content=Markup(request.args["c"]))  # VULN: SS006


@app.route("/x4/<name>")
def v_path_param(name):
    return "<b>%s</b>" % name  # VULN: SS006


@app.route("/x5")
def v_format_method():
    return "<div>{}</div>".format(request.form["comment"])  # VULN: SS006


@app.route("/x6")
def v_through_helper():
    return wrap(request.args["t"])  # VULN: SS006


def wrap(text):
    return "<span>" + text + "</span>"


@app.route("/x7")
def v_error_message_echo():
    return "Unknown user: " + request.args["u"], 404  # VULN: SS006


# ------------------------------------------------------------------ XSS: safe
@app.route("/xs1")
def s_escape_html():
    return "<h1>Hello " + html.escape(request.args.get("name", "")) + "</h1>"


@app.route("/xs2")
def s_markupsafe_escape():
    return f"<p>{escape(request.args['q'])}</p>"


@app.route("/xs3")
def s_render_template():
    return render_template("page.html", name=request.args["name"])


@app.route("/xs4")
def s_jsonify():
    return jsonify({"name": request.args["name"]})


@app.route("/xs5")
def s_dict_return():
    return {"name": request.args["name"]}


@app.route("/xs6")
def s_int_cast():
    return "<p>Page " + str(int(request.args["page"])) + "</p>"


@app.route("/xs7")
def s_constant_markup():
    return Markup("<b>static</b>")


@app.route("/xs8")
def s_plain_text_constant():
    return "pong"


# ------------------------------------------------------------------ SSTI
@app.route("/t1")
def v_render_template_string():
    return render_template_string(request.args["tpl"])  # VULN: SS007


@app.route("/t2")
def v_template_concat():
    return render_template_string("<h1>" + request.args["x"] + "</h1>")  # VULN: SS007


@app.route("/t3")
def v_jinja_template():
    return jinja2.Template(request.form["t"]).render()  # VULN: SS007


@app.route("/t4")
def v_env_from_string():
    env = jinja2.Environment()  # VULN: SS043
    return env.from_string(request.args["t"]).render()  # VULN: SS007


@app.route("/ts1")
def s_template_variable():
    return render_template_string("<h1>{{ name }}</h1>", name=request.args["name"])


@app.route("/ts2")
def s_constant_template():
    return render_template_string("<h1>Hello</h1>")


# ------------------------------------------------------------------ deserialization
@app.route("/d1", methods=["POST"])
def v_pickle_loads():
    return str(pickle.loads(request.data))  # VULN: SS008


@app.route("/d2", methods=["POST"])
def v_yaml_load():
    return jsonify(yaml.load(request.data))  # VULN: SS008


@app.route("/d3", methods=["POST"])
def v_yaml_unsafe_loader():
    return jsonify(yaml.load(request.data, Loader=yaml.Loader))  # VULN: SS008


@app.route("/d4", methods=["POST"])
def v_pickle_load_file():
    return str(pickle.load(request.files["f"]))  # VULN: SS008


@app.route("/d5", methods=["POST"])
def v_base64_then_pickle():
    import base64

    return str(pickle.loads(base64.b64decode(request.cookies["state"])))  # VULN: SS008


@app.route("/ds1", methods=["POST"])
def s_yaml_safe_load():
    return jsonify(yaml.safe_load(request.data))


@app.route("/ds2", methods=["POST"])
def s_yaml_safe_loader():
    return jsonify(yaml.load(request.data, Loader=yaml.SafeLoader))


@app.route("/ds3", methods=["POST"])
def s_json_loads():
    return jsonify(json.loads(request.data))


@app.route("/ds4")
def s_pickle_of_trusted_constant():
    return str(pickle.loads(b"\x80\x04N."))


# ------------------------------------------------------------------ XML / ReDoS
@app.route("/e1", methods=["POST"])
def v_xml_fromstring():
    return ET.fromstring(request.data).tag  # VULN: SS010


@app.route("/es1", methods=["POST"])
def s_xml_constant():
    return ET.fromstring("<a/>").tag


@app.route("/g1")
def v_regex_from_input():
    return str(bool(re.match(request.args["pattern"], "aaaa")))  # VULN: SS011


@app.route("/gs1")
def s_regex_escaped():
    return str(bool(re.match(re.escape(request.args["pattern"]), "aaaa")))


@app.route("/gs2")
def s_regex_fixed_pattern_tainted_subject():
    return str(bool(re.match(r"^\d+$", request.args["v"])))
