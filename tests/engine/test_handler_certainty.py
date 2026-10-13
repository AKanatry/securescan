"""A function with a ``Request`` parameter is not necessarily a route; and a validator that rejects ``//`` and ``/\\``."""

from __future__ import annotations

from tests.engine.helpers import rule_ids

STARLETTE = """
import os
from starlette.requests import Request
from starlette.responses import RedirectResponse
"""


class TestAnnotationOnlyHandlers:
    def test_a_helper_that_takes_a_request_does_not_make_its_other_parameters_http_input(self):
        src = STARLETTE + """
def build_target(base, request: Request):
    return os.system("ping " + base)

def configured(settings, request: Request):
    return build_target(settings.host, request)
"""
        assert "SS002" not in rule_ids(src)

    def test_the_request_object_is_still_the_source_in_an_undecorated_handler(self):
        src = STARLETTE + """
async def endpoint(request: Request):
    os.system("ping " + request.query_params["host"])
"""
        assert "SS002" in rule_ids(src)

    def test_a_decorated_route_keeps_all_its_parameters_as_http_input(self):
        src = """
import os
from fastapi import FastAPI, Request

app = FastAPI()

@app.get("/p")
def p(host: str, request: Request):
    os.system("ping " + host)
"""
        assert "SS002" in rule_ids(src)

    def test_a_route_registered_without_a_decorator_is_still_found_through_the_request(self):
        src = STARLETTE + """
from starlette.routing import Route

async def lookup(request: Request):
    host = request.path_params["host"]
    os.system("ping " + host)

routes = [Route("/lookup/{host}", lookup)]
"""
        assert "SS002" in rule_ids(src)

    def test_a_tainted_value_that_reaches_the_helper_from_a_real_route_is_reported(self):
        src = """
import os
from fastapi import FastAPI, Request

app = FastAPI()

def run(host, request: Request):
    os.system("ping " + host)

@app.get("/p")
def p(host: str, request: Request):
    run(host, request)
"""
        assert "SS002" in rule_ids(src)


class TestSlashPrefixGuards:
    PRELUDE = """
from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse

app = FastAPI()
"""

    def test_a_validator_that_rejects_both_double_slash_spellings_makes_a_path_safe(self):
        src = self.PRELUDE + '''
def safe_path(value: str) -> str:
    if not value.startswith("/") or value.startswith(("//", "/\\\\")):
        return "/"
    return value

@app.get("/go")
def go(next: str):
    return RedirectResponse(safe_path(next))
'''
        assert "SS009" not in rule_ids(src)

    def test_inline_form_of_the_same_check(self):
        src = self.PRELUDE + '''
@app.get("/go")
def go(next: str):
    if not next.startswith("/") or next.startswith(("//", "/\\\\")):
        next = "/"
    return RedirectResponse(next)
'''
        assert "SS009" not in rule_ids(src)

    def test_a_prefix_list_that_is_not_only_slashes_proves_nothing(self):
        src = self.PRELUDE + '''
@app.get("/go")
def go(next: str):
    if not next.startswith("/") or next.startswith(("//", "http")):
        next = "/"
    return RedirectResponse(next)
'''
        assert "SS009" in rule_ids(src)

    def test_no_check_at_all(self):
        src = self.PRELUDE + '''
@app.get("/go")
def go(next: str):
    return RedirectResponse(next)
'''
        assert "SS009" in rule_ids(src)
