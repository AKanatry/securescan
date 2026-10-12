"""Framework-specific entry points: Flask, Django, FastAPI, DRF, class-based views."""

from __future__ import annotations

from tests.engine.helpers import rule_ids


def test_flask_path_parameter_is_source():
    src = '''
from flask import Flask
import os
app = Flask(__name__)

@app.route("/run/<cmd>")
def run(cmd):
    os.system(cmd)
    return "ok"
'''
    assert "SS002" in rule_ids(src)


def test_flask_int_converter_is_sanitized():
    src = '''
from flask import Flask
import os
app = Flask(__name__)

@app.route("/run/<int:n>")
def run(n):
    os.system("sleep " + str(n))
    return "ok"
'''
    assert "SS002" not in rule_ids(src)


def test_flask_methodview_get_param():
    src = '''
from flask.views import MethodView
import os

class Api(MethodView):
    def get(self, name):
        os.system("echo " + name)
        return "ok"
'''
    assert "SS002" in rule_ids(src)


def test_django_view_request_get():
    src = '''
from django.http import HttpResponse
import subprocess

def view(request):
    host = request.GET.get("host")
    subprocess.run("ping " + host, shell=True)
    return HttpResponse("ok")
'''
    assert "SS002" in rule_ids(src)


def test_django_raw_sql_with_user_input():
    src = '''
from django.http import HttpResponse
from myapp.models import User

def view(request):
    name = request.POST["name"]
    users = User.objects.raw("SELECT * FROM u WHERE name = '%s'" % name)
    return HttpResponse(str(list(users)))
'''
    assert "SS001" in rule_ids(src)


def test_django_orm_filter_is_safe():
    src = '''
from django.http import HttpResponse
from myapp.models import User

def view(request):
    name = request.POST["name"]
    users = User.objects.filter(name=name)
    return HttpResponse(str(list(users)))
'''
    assert "SS001" not in rule_ids(src)


def test_django_httpresponse_xss():
    src = '''
from django.http import HttpResponse

def view(request):
    return HttpResponse("<p>" + request.GET["q"] + "</p>")
'''
    assert "SS006" in rule_ids(src)


def test_django_mark_safe_xss():
    src = '''
from django.utils.safestring import mark_safe

def view(request):
    return mark_safe(request.GET["q"])
'''
    assert "SS006" in rule_ids(src)


def test_django_class_based_view():
    src = '''
from django.views import View
import os

class V(View):
    def post(self, request, slug):
        os.system("echo " + slug)
'''
    assert "SS002" in rule_ids(src)


def test_fastapi_query_param_sink():
    src = '''
from fastapi import FastAPI
import os
app = FastAPI()

@app.get("/run")
def run(cmd: str):
    os.system(cmd)
    return {"ok": True}
'''
    assert "SS002" in rule_ids(src)


def test_fastapi_typed_int_param_safe():
    src = '''
from fastapi import FastAPI
import os
app = FastAPI()

@app.get("/run")
def run(n: int):
    os.system("sleep " + str(n))
    return {"ok": True}
'''
    assert "SS002" not in rule_ids(src)


def test_fastapi_request_object_attributes():
    src = '''
from fastapi import FastAPI, Request
import os
app = FastAPI()

@app.post("/run")
async def run(request: Request):
    body = await request.json()
    os.system(body["cmd"])
    return {"ok": True}
'''
    assert "SS002" in rule_ids(src)


def test_fastapi_ssrf():
    src = '''
from fastapi import FastAPI
import httpx
app = FastAPI()

@app.get("/fetch")
async def fetch(url: str):
    async with httpx.AsyncClient() as c:
        r = await c.get(url)
    return {"len": len(r.text)}
'''
    assert "SS005" in rule_ids(src)


def test_drf_api_view():
    src = '''
from rest_framework.decorators import api_view
from rest_framework.response import Response
import os

@api_view(["POST"])
def run(request):
    os.system(request.data["cmd"])
    return Response({})
'''
    assert "SS002" in rule_ids(src)


def test_tornado_get_argument():
    src = '''
import tornado.web
import os

class H(tornado.web.RequestHandler):
    def get(self):
        os.system(self.get_argument("c"))
'''
    assert "SS002" in rule_ids(src)


def test_sqlalchemy_text_fstring():
    src = '''
from flask import Flask, request
from sqlalchemy import text
app = Flask(__name__)

@app.route("/u")
def u():
    from app.db import session
    session.execute(text(f"SELECT * FROM u WHERE n = '{request.args['n']}'"))
    return "ok"
'''
    assert "SS001" in rule_ids(src)


def test_sqlalchemy_bound_param_is_safe():
    src = '''
from flask import Flask, request
from sqlalchemy import text
app = Flask(__name__)

@app.route("/u")
def u():
    from app.db import session
    session.execute(text("SELECT * FROM u WHERE n = :n"), {"n": request.args["n"]})
    return "ok"
'''
    assert "SS001" not in rule_ids(src)
