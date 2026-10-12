"""Holdout: an authentication / session service (Flask, JWT, crypto helpers, cookies, TLS)."""
import base64
import hashlib
import os
import secrets
import ssl
import time

import jwt
import requests
from Crypto.Cipher import AES
from flask import Flask, jsonify, make_response, redirect, request, session, url_for

app = Flask(__name__)
app.secret_key = "super-secret-session-key-do-not-share-9a8b7c"  # VULN: SS040
JWT_ALGOS = ["HS256"]


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()  # VULN: SS020


def hash_password_strong(password: str) -> str:
    salt = os.urandom(16)
    return base64.b64encode(salt + hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)).decode()


def issue_token(user_id: int) -> str:
    return jwt.encode({"sub": user_id, "exp": time.time() + 3600}, app.secret_key, algorithm="HS256")


def read_token_unverified(token: str) -> dict:
    return jwt.decode(token, options={"verify_signature": False})  # VULN: SS029


def read_token(token: str) -> dict:
    return jwt.decode(token, app.secret_key, algorithms=JWT_ALGOS)


def encrypt_blob(key: bytes, data: bytes) -> bytes:
    return AES.new(key, AES.MODE_ECB).encrypt(data.ljust(16))  # VULN: SS021


def encrypt_blob_gcm(key: bytes, data: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_GCM)
    ct, tag = cipher.encrypt_and_digest(data)
    return cipher.nonce + tag + ct


def reset_code() -> str:
    return secrets.token_urlsafe(16)


@app.route("/login", methods=["POST"])
def login():
    user = request.form["user"]
    pw = request.form["password"]
    if user == "admin" and pw == "admin123":  # VULN: SS040
        session["uid"] = 1
        resp = make_response(redirect(url_for("home")))
        resp.set_cookie("remember", "1")  # VULN: SS034
        return resp
    return jsonify(error="bad credentials"), 401


@app.route("/logout")
def logout():
    resp = make_response(redirect(request.args.get("next", "/")))  # VULN: SS009
    resp.set_cookie("remember", "", expires=0, secure=True, httponly=True)
    return resp


@app.route("/oauth/callback")
def oauth_callback():
    code = request.args["code"]
    r = requests.post("https://idp.example.com/token", data={"code": code}, verify=False)  # VULN: SS023
    return jsonify(r.json())


@app.route("/home")
def home():
    return "welcome"


def build_ssl_context():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False  # VULN: SS023
    return ctx


def build_ssl_context_strict():
    return ssl.create_default_context()


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)  # VULN: SS024 SS033
