"""Holdout: a small webhook / integration service (FastAPI + requests + subprocess)."""
import hashlib
import hmac
import ipaddress
import json
import logging
import socket
import subprocess
from typing import Optional
from urllib.parse import urlparse

import requests
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel

log = logging.getLogger(__name__)
app = FastAPI()

BLOCKED_NETS = [ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("169.254.0.0/16")]
ALLOWED_EVENTS = {"push", "release", "ping"}


class Subscription(BaseModel):
    callback_url: str
    secret: str
    events: list[str] = []


class Deploy(BaseModel):
    repo: str
    ref: str = "main"
    environment: str = "staging"


def get_settings():
    return {"workdir": "/srv/deploy", "token": "dev"}


def host_is_public(url: str) -> bool:
    host = urlparse(url).hostname
    if not host:
        return False
    addr = ipaddress.ip_address(socket.gethostbyname(host))
    return not any(addr in net for net in BLOCKED_NETS)


# ---------------------------------------------------------------- SSRF
@app.post("/subscriptions")
def create_subscription(sub: Subscription):
    resp = requests.post(sub.callback_url, json={"hello": "world"}, timeout=5)  # VULN: SS005
    return {"status": resp.status_code}


@app.post("/subscriptions/verified")
def create_verified_subscription(sub: Subscription):
    if not host_is_public(sub.callback_url):
        raise HTTPException(400, "private address")
    # validated through a helper the engine cannot see through: a realistic false-positive risk
    resp = requests.post(sub.callback_url, json={"hello": "world"}, timeout=5)  # VULN: SS005
    return {"status": resp.status_code}


@app.get("/preview")
def preview(url: str):
    return {"body": requests.get(url, timeout=5).text[:200]}  # VULN: SS005


@app.get("/status/{service}")
def service_status(service: str):
    if service not in {"api", "worker", "scheduler"}:
        raise HTTPException(404)
    return requests.get(f"http://{service}.internal/health", timeout=2).json()


@app.get("/avatar")
def avatar(user_id: int):
    return requests.get(f"https://cdn.example.com/avatars/{user_id}.png", timeout=5).content


# ---------------------------------------------------------------- command execution
@app.post("/deploy")
def deploy(req: Deploy, settings=Depends(get_settings)):
    cmd = f"git -C {settings['workdir']}/{req.repo} checkout {req.ref}"
    subprocess.run(cmd, shell=True, check=True)  # VULN: SS002
    return {"deployed": req.repo}


@app.post("/deploy/safe")
def deploy_safe(req: Deploy, settings=Depends(get_settings)):
    subprocess.run(["git", "-C", f"{settings['workdir']}/{req.repo}", "checkout", req.ref], check=True)
    return {"deployed": req.repo}


@app.post("/hooks/notify")
async def notify(request: Request):
    payload = await request.json()
    message = payload.get("message", "")
    subprocess.Popen("notify-send '%s'" % message, shell=True)  # VULN: SS002
    return {"ok": True}


@app.post("/cache/purge")
def purge(environment: str):
    allowed = {"staging": "stg", "production": "prd"}
    suffix = allowed.get(environment)
    if suffix is None:
        raise HTTPException(400)
    subprocess.run(f"purge-cache --env {suffix}", shell=True)
    return {"purged": suffix}


# ---------------------------------------------------------------- signature + secrets
@app.post("/hooks/github")
async def github(request: Request, x_hub_signature_256: Optional[str] = Header(None)):
    body = await request.body()
    expected = "sha256=" + hmac.new(b"whsec_9f8e7d6c5b4a39281706f5e4d3c2b1a0", body, hashlib.sha256).hexdigest()  # VULN: SS042
    if not hmac.compare_digest(expected, x_hub_signature_256 or ""):
        raise HTTPException(401)
    event = json.loads(body).get("event")
    if event not in ALLOWED_EVENTS:
        log.warning("ignored event %s", event)
    return {"ok": True}


def checksum(path: str) -> str:
    h = hashlib.sha1()  # VULN: SS020
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()
