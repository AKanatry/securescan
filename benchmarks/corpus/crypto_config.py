"""Benchmark corpus: cryptography, TLS and configuration rules (pattern-based)."""
import hashlib
import hmac
import os
import random
import secrets
import ssl
import subprocess
import tarfile
import tempfile
import zipfile

import jwt
import requests
import yaml
from Crypto.Cipher import AES, DES
from flask import Flask, make_response

app = Flask(__name__)


# ------------------------------------------------------------------ weak hashes
def v_md5_password(password):
    return hashlib.md5(password.encode()).hexdigest()  # VULN: SS020


def v_sha1_token(data):
    return hashlib.sha1(data).hexdigest()  # VULN: SS020


def v_hashlib_new_md5(data):
    return hashlib.new("md5", data).hexdigest()  # VULN: SS020


def s_sha256(data):
    return hashlib.sha256(data).hexdigest()


def s_md5_not_for_security(data):
    return hashlib.md5(data, usedforsecurity=False).hexdigest()


def s_pbkdf2(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)


def s_hmac_compare(a, b):
    return hmac.compare_digest(a, b)


# ------------------------------------------------------------------ ciphers
def v_des():
    return DES.new(b"8bytekey", DES.MODE_ECB)  # VULN: SS021


def v_aes_ecb(key):
    return AES.new(key, AES.MODE_ECB)  # VULN: SS021


def s_aes_gcm(key):
    return AES.new(key, AES.MODE_GCM)


# ------------------------------------------------------------------ randomness
def v_token_from_random():
    token = "".join(random.choice("abcdef0123456789") for _ in range(32))  # VULN: SS022
    return token


def v_reset_code():
    reset_code = random.randint(100000, 999999)  # VULN: SS022
    return reset_code


def v_password_generator():
    return "".join(random.sample("abcdefghijklmnop", 12))  # VULN: SS022


def s_secrets_token():
    token = secrets.token_hex(16)
    return token


def s_random_for_sampling():
    jitter = random.uniform(0.1, 0.5)
    return jitter


def s_random_shuffle_deck(deck):
    random.shuffle(deck)
    return deck


# ------------------------------------------------------------------ TLS
def v_verify_false():
    return requests.get("https://internal.example.com", verify=False)  # VULN: SS023


def v_unverified_context():
    return ssl._create_unverified_context()  # VULN: SS023


def v_check_hostname_off():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False  # VULN: SS023
    return ctx


def v_cert_none():
    ctx = ssl.create_default_context()
    ctx.verify_mode = ssl.CERT_NONE  # VULN: SS023
    return ctx


def v_old_protocol():
    return ssl.SSLContext(ssl.PROTOCOL_TLSv1)  # VULN: SS030


def s_default_context():
    return ssl.create_default_context()


def s_requests_verified():
    return requests.get("https://api.example.com", timeout=5)


def s_requests_custom_ca():
    return requests.get("https://api.example.com", verify="/etc/ssl/ca.pem", timeout=5)


# ------------------------------------------------------------------ misconfiguration
def v_flask_debug():
    app.run(debug=True)  # VULN: SS024


def v_bind_all():
    app.run(host="0.0.0.0", port=8080)  # VULN: SS033


def s_flask_prod():
    app.run(host="127.0.0.1", port=8080)


def v_set_cookie():
    resp = make_response("ok")
    resp.set_cookie("session", "abc")  # VULN: SS034
    return resp


def s_set_cookie_hardened():
    resp = make_response("ok")
    resp.set_cookie("session", "abc", secure=True, httponly=True, samesite="Lax")
    return resp


def v_chmod_world_writable(path):
    os.chmod(path, 0o777)  # VULN: SS032


def s_chmod_private(path):
    os.chmod(path, 0o600)


def v_mktemp():
    return tempfile.mktemp()  # VULN: SS028


def s_mkstemp():
    return tempfile.mkstemp()


# ------------------------------------------------------------------ misc API misuse
def v_yaml_load_default(stream):
    return yaml.load(stream)  # VULN: SS025


def v_yaml_load_full_loader(stream):
    return yaml.load(stream, Loader=yaml.UnsafeLoader)  # VULN: SS025


def s_yaml_safe(stream):
    return yaml.safe_load(stream)


def v_jwt_no_verify(token):
    return jwt.decode(token, options={"verify_signature": False})  # VULN: SS029


def v_jwt_verify_false(token, key):
    return jwt.decode(token, key, verify=False)  # VULN: SS029


def s_jwt_verified(token, key):
    return jwt.decode(token, key, algorithms=["HS256"])


def v_tar_extractall(path):
    with tarfile.open(path) as tar:
        tar.extractall("/tmp/out")  # VULN: SS031


def s_tar_extract_filtered(path):
    with tarfile.open(path) as tar:
        tar.extractall("/tmp/out", filter="data")


def s_zip_extractall(path):
    with zipfile.ZipFile(path) as zf:
        zf.extractall("/tmp/out")


def v_shell_true_dynamic(name):
    subprocess.run("ls " + name, shell=True)  # AUDIT: SS026 SS002


def s_shell_true_constant():
    subprocess.run("ls -l /tmp", shell=True)


def s_list_command(name):
    subprocess.run(["ls", name])
