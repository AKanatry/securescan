"""Pattern detectors and secret scanning."""

from __future__ import annotations

import pytest

from tests.engine.helpers import findings, rule_ids, scan

AUDIT_ONLY = {"SS026", "SS027"}  # hygiene rules that only run in --audit mode


@pytest.mark.parametrize("code,rule", [
    ("import hashlib\nhashlib.md5(b'x')", "SS020"),
    ("import hashlib\nhashlib.sha1(b'x').hexdigest()", "SS020"),
    ("import hashlib\nhashlib.new('md5', b'x')", "SS020"),
    ("from Crypto.Cipher import DES\nDES.new(b'12345678')", "SS021"),
    ("from Crypto.Cipher import AES\nAES.new(b'k'*16, AES.MODE_ECB)", "SS021"),
    ("import requests\nrequests.get('https://x', verify=False)", "SS023"),
    ("import ssl\nctx = ssl.create_default_context()\nctx.check_hostname = False", "SS023"),
    ("import ssl\nctx = ssl._create_unverified_context()", "SS023"),
    ("from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)", "SS024"),
    ("import yaml\nyaml.load(open('x'))", "SS025"),
    ("import yaml\nyaml.load(open('x'), Loader=yaml.Loader)", "SS025"),
    ("import subprocess\nimport cfg\nsubprocess.run('ls ' + cfg.base, shell=True)", "SS026"),
    ("import tempfile\ntempfile.mktemp()", "SS028"),
    ("import jwt\njwt.decode(t, key, verify=False)", "SS029"),
    ("import jwt\njwt.decode(t, key, options={'verify_signature': False})", "SS029"),
    ("import ssl\nssl.PROTOCOL_TLSv1", "SS030"),
    ("import tarfile\nt = tarfile.open('a.tar')\nt.extractall('/tmp/x')", "SS031"),
    ("import os\nos.chmod('f', 0o777)", "SS032"),
    ("from flask import Flask\napp = Flask(__name__)\napp.run(host='0.0.0.0')", "SS033"),
    ("def f(resp):\n    resp.set_cookie('sid', 'x')", "SS034"),
    ("WTF_CSRF_ENABLED = False", "SS035"),
    ("ALLOWED_HOSTS = ['*']", "SS036"),
    ("import random\ntoken = ''.join(random.choice('abc') for _ in range(8))", "SS022"),
    ("import random\napi_key = random.randint(0, 99999)", "SS022"),
])
def test_pattern_rule_fires(code, rule):
    assert rule in rule_ids(code, audit=rule in AUDIT_ONLY), code


@pytest.mark.parametrize("code,rule", [
    ("import hashlib\nhashlib.sha256(b'x')", "SS020"),
    ("import hashlib\nhashlib.md5(b'x', usedforsecurity=False)", "SS020"),
    ("from Crypto.Cipher import AES\nAES.new(b'k'*16, AES.MODE_GCM)", "SS021"),
    ("import requests\nrequests.get('https://x')", "SS023"),
    ("import yaml\nyaml.load(open('x'), Loader=yaml.SafeLoader)", "SS025"),
    ("import yaml\nyaml.safe_load(open('x'))", "SS025"),
    ("import subprocess\nsubprocess.run('ls -l', shell=True)", "SS026"),
    ("import subprocess\nsubprocess.run(['ls', '-l'])", "SS026"),
    ("import tempfile\ntempfile.mkstemp()", "SS028"),
    ("import tarfile\nt = tarfile.open('a.tar')\nt.extractall('/tmp/x', filter='data')", "SS031"),
    ("import os\nos.chmod('f', 0o600)", "SS032"),
    ("import random\nx = random.randint(0, 5)", "SS022"),
    ("import secrets\ntoken = secrets.token_hex(16)", "SS022"),
    ("def f(resp):\n    resp.set_cookie('sid', 'x', secure=True, httponly=True)", "SS034"),
])
def test_pattern_rule_quiet_on_safe_code(code, rule):
    assert rule not in rule_ids(code), code


def test_weak_hash_on_password_is_high_severity():
    f = findings("import hashlib\ndef hash_password(p):\n    return hashlib.md5(p.encode()).hexdigest()", "SS020")[0]
    assert f.severity.label == "high"


def test_sql_string_building_pattern_without_known_source():
    src = '''
class Repo:
    def get(self, cur):
        cur.execute("SELECT * FROM users WHERE id = " + self.settings.user_id)
'''
    assert "SS027" not in rule_ids(src)  # hygiene rule: audit mode only
    assert "SS027" in rule_ids(src, audit=True)


def test_sql_building_with_constants_only_is_quiet():
    src = '''
TABLE = "users"
def get(cur):
    cur.execute(f"SELECT * FROM {TABLE} WHERE id = {int(5)}")
'''
    assert "SS027" not in rule_ids(src, audit=True)


def test_taint_finding_subsumes_pattern_finding_on_same_line():
    src = '''
import sys, sqlite3
cur = sqlite3.connect("x").cursor()
cur.execute("SELECT * FROM t WHERE a = " + sys.argv[1])
'''
    ids = rule_ids(src)
    assert "SS001" in ids and "SS027" not in ids


# ---------------------------------------------------------------- secrets
def test_aws_key_detected_and_masked():
    src = 'KEY = "AKIAIOSFODNN7EXAMPLE"\n'
    f = findings(src, "SS042")[0]
    assert "AKIAIOSFODNN7EXAMPLE" not in f.snippet and "AKIA" in f.snippet


def test_github_token_detected():
    assert "SS042" in rule_ids('t = "ghp_' + "a1B2c3D4" * 5 + '"\n')


def test_private_key_detected():
    body = "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgHcTz6sE2I2yPB"
    multi = "K = '''-----BEGIN RSA PRIVATE KEY-----" + chr(10) + body + chr(10) + "-----END RSA PRIVATE KEY-----'''" + chr(10)
    assert "SS041" in rule_ids(multi)
    escaped = 'K = "-----BEGIN PRIVATE KEY-----' + chr(92) + "n" + body + chr(92) + 'n-----END PRIVATE KEY-----"'
    assert "SS041" in rule_ids(escaped)


def test_private_key_marker_without_a_key_body_is_not_reported():
    code = "import re" + chr(10) + 'PEM = re.compile("-----BEGIN RSA PRIVATE KEY-----")' + chr(10) + 'HEADER = "-----BEGIN PRIVATE KEY-----"' + chr(10)
    assert "SS041" not in rule_ids(code)


@pytest.mark.parametrize("code", [
    'password = "Sup3r$ecretValue!"',
    'DB_PASSWORD = "hunter2hunter2"',
    'api_key = "k8d9F2sLq0Zx7VbN"',
    'conn(password="Tr0ub4dor&3")',
    'cfg = {"secret_key": "9f8a7b6c5d4e3f2a1b"}',
    'if password == "letmein123":\n    pass',
    'DATABASE_URL = "postgres://admin:S3cr3tPw@db.internal/app"',
])
def test_hardcoded_credentials_detected(code):
    assert "SS040" in rule_ids(code), code


@pytest.mark.parametrize("code", [
    'password = os.environ["PASSWORD"]',
    'password = ""',
    'password = "changeme"',
    'password = "<your-password>"',
    'token_url = "https://example.com/oauth/token"',
    'password_field = "password"',
    'secret_name = "my-secret"',
    'sort_key = "name"',
    'DATABASE_URL = "postgres://user:password@localhost/db"',
    'api_key = None',
])
def test_not_credentials(code):
    assert "SS040" not in rule_ids("import os\n" + code), code


# ---------------------------------------------------------------- suppression / config
def test_inline_suppression_by_rule():
    src = "import os, sys\nos.system(sys.argv[1])  # securescan: ignore[SS002]\n"
    res = scan(src)
    assert not [f for f in res.findings if f.rule_id == "SS002"] and res.suppressed == 1


def test_inline_suppression_wrong_rule_does_not_apply():
    src = "import os, sys\nos.system(sys.argv[1])  # securescan: ignore[SS001]\n"
    assert "SS002" in rule_ids(src)


def test_nosec_comment_and_standalone_comment():
    assert "SS002" not in rule_ids("import os, sys\nos.system(sys.argv[1])  # nosec\n")
    assert "SS002" not in rule_ids("import os, sys\n# securescan: ignore\nos.system(sys.argv[1])\n")


def test_disable_rule_and_min_severity():
    src = "import hashlib\nhashlib.md5(b'x')\n"
    assert "SS020" not in rule_ids(src, disable_rules={"weak-hash"})
    from securescan.model import Severity

    assert "SS020" not in rule_ids(src, min_severity=Severity.HIGH)


def test_syntax_error_becomes_diagnostic_not_crash():
    res = scan("def broken(:\n    pass\n")
    assert res.findings == [] and any("syntax error" in d.message for d in res.diagnostics)


def test_python2_code_does_not_crash():
    res = scan("print 'hello'\nexec 'x'\n")
    assert res.stats.files_skipped == 1


def test_baseline_roundtrip(tmp_path):
    from securescan import Config, Scanner
    from securescan.suppress import write_baseline

    p = tmp_path / "a.py"
    p.write_text("import os, sys\nos.system(sys.argv[1])\n")
    first = Scanner().scan_paths([p])
    assert first.findings
    base = tmp_path / "base.json"
    write_baseline(base, first.findings)
    second = Scanner(Config(baseline=str(base))).scan_paths([p])
    assert not second.findings and second.suppressed == len(first.findings)


def test_fingerprint_stable_across_line_shifts():
    a = scan("import os, sys\nos.system(sys.argv[1])\n").findings[0].fingerprint
    b = scan("import os, sys\n\n\n# note\nos.system(sys.argv[1])\n").findings[0].fingerprint
    assert a == b
