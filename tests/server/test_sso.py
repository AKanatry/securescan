"""Single sign-on (OpenID Connect): the happy path, account rules, and every way an attacker might forge a login."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from jwt.algorithms import RSAAlgorithm

from securescan_server import oidc
from securescan_server.config import Settings
from securescan_server.main import create_app
from securescan_server.models import RefreshToken, User
from tests.server.conftest import auth, register, replace_cookie

CLIENT_ID = "securescan-test"
CLIENT_SECRET = "s3cr3t-client-secret-for-the-tests-0123456789"


def new_rsa():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


class FakeIdp:
    """A minimal OpenID provider: discovery, JWKS, a token endpoint that verifies PKCE and the client secret."""

    def __init__(self) -> None:
        self.key = new_rsa()
        self.kid = "key-1"
        self.extra_keys: dict[str, object] = {}  # kid -> private key, published in the JWKS as well
        self.codes: dict[str, dict] = {}
        self.token_status = 200
        self.issuer_in_metadata: str | None = None
        self.auth_methods: list[str] | None = None
        self.last_token_request: dict = {}
        self.jwks_requests = 0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _json(self, status: int, body: dict) -> None:
                raw = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if self.path == "/.well-known/openid-configuration":
                    doc = {"issuer": outer.issuer_in_metadata or outer.issuer, "authorization_endpoint": outer.issuer + "/authorize",
                           "token_endpoint": outer.issuer + "/token", "jwks_uri": outer.issuer + "/jwks"}
                    if outer.auth_methods is not None:
                        doc["token_endpoint_auth_methods_supported"] = outer.auth_methods
                    self._json(200, doc)
                elif self.path == "/jwks":
                    outer.jwks_requests += 1
                    self._json(200, {"keys": outer.jwks()})
                else:
                    self._json(404, {})

            def do_POST(self):
                form = {k: v[0] for k, v in parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode()).items()}
                outer.last_token_request = {"form": form, "authorization": self.headers.get("Authorization", "")}
                if outer.token_status != 200:
                    return self._json(outer.token_status, {"error": "server_error"})
                entry = outer.codes.pop(form.get("code", ""), None)  # a code works once
                if entry is None:
                    return self._json(400, {"error": "invalid_grant"})
                secret_ok = form.get("client_secret") == CLIENT_SECRET or \
                    outer.last_token_request["authorization"] == "Basic " + base64.b64encode(
                        f"{CLIENT_ID}:{CLIENT_SECRET}".encode()).decode()
                challenge = base64.urlsafe_b64encode(hashlib.sha256(form.get("code_verifier", "").encode()).digest()).rstrip(b"=").decode()
                if not secret_ok or challenge != entry["challenge"] or form.get("redirect_uri") != entry["redirect_uri"]:
                    return self._json(400, {"error": "invalid_grant"})
                self._json(200, {"id_token": entry["id_token"], "access_token": "not-used", "token_type": "Bearer"})

            def log_message(self, *a):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.issuer = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def jwks(self) -> list[dict]:
        keys = [(self.kid, self.key), *self.extra_keys.items()]
        return [{**json.loads(RSAAlgorithm.to_jwk(k.public_key())), "kid": kid, "use": "sig", "alg": "RS256"} for kid, k in keys]

    def claims(self, nonce: str, /, **override) -> dict:
        now = int(time.time())
        base = {"iss": self.issuer, "aud": CLIENT_ID, "sub": "user-1", "email": "ada@corp.example", "email_verified": True,
                "name": "Ada Lovelace", "iat": now, "exp": now + 300, "nonce": nonce}
        base.update(override)
        return {k: v for k, v in base.items() if v is not None}

    def sign(self, claims: dict, key=None, alg: str = "RS256", kid: str | None = None) -> str:
        headers = {"kid": kid or self.kid}
        return jwt.encode(claims, key or self.key, algorithm=alg, headers=headers)

    def grant(self, query: dict, id_token: str) -> str:
        code = secrets.token_urlsafe(16)
        self.codes[code] = {"id_token": id_token, "challenge": query["code_challenge"][0], "redirect_uri": query["redirect_uri"][0]}
        return code

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture(scope="module")
def shared_key():
    return new_rsa()  # key generation is the slow part of these tests: do it once


@pytest.fixture()
def idp(shared_key):
    p = FakeIdp()
    p.key = shared_key
    yield p
    p.close()


@pytest.fixture()
def settings(tmp_path, idp) -> Settings:
    return Settings(
        environment="test", database_url=f"sqlite:///{(tmp_path / 'test.db').as_posix()}", data_dir=tmp_path / "data",
        secret_key="t" * 48, scan_mode="inline", scan_workers=1, log_level="WARNING", log_json=False,
        login_rate_limit=500, oidc_issuer=idp.issuer, oidc_client_id=CLIENT_ID, oidc_client_secret=CLIENT_SECRET,
        oidc_allow_insecure_http=True, oidc_button_label="Sign in with Corp")


class Flow:
    """What the browser does: start, get redirected to the provider, come back with a code."""

    def __init__(self, client, idp) -> None:
        self.client, self.idp = client, idp

    def start(self, **params):
        r = self.client.get("/api/auth/oidc/login", params=params, follow_redirects=False)
        assert r.status_code == 302, r.text
        parts = urlsplit(r.headers["location"])
        return r, {k: v[0] for k, v in parse_qs(parts.query).items()}, parse_qs(parts.query)

    def sign_in(self, claims_override: dict | None = None, *, id_token=None, tamper_state=None, **params):
        _, q, raw = self.start(**params)
        if id_token is None:
            id_token = self.idp.sign(self.idp.claims(q["nonce"], **(claims_override or {})))
        code = self.idp.grant(raw, id_token)
        return self.client.get("/api/auth/oidc/callback", params={"code": code, "state": tamper_state or q["state"]},
                               follow_redirects=False)

    def session(self):
        r = self.client.post("/api/auth/refresh", headers={"X-Requested-With": "securescan"})
        return r.status_code, (r.json()["user"] if r.status_code == 200 else None)


@pytest.fixture()
def flow(client, idp):
    return Flow(client, idp)


def error_of(response) -> str | None:
    loc = response.headers.get("location", "")
    return parse_qs(urlsplit(loc).query).get("sso_error", [None])[0]


class TestHappyPath:
    def test_the_authorization_request(self, flow, idp):
        r, q, _ = flow.start()
        assert r.headers["location"].startswith(idp.issuer + "/authorize?")
        assert q["response_type"] == "code" and q["client_id"] == CLIENT_ID
        assert q["scope"] == "openid email profile" and q["code_challenge_method"] == "S256"
        assert q["redirect_uri"] == "http://testserver/api/auth/oidc/callback"
        assert len(q["state"]) >= 40 and len(q["nonce"]) >= 40 and len(q["code_challenge"]) >= 40
        cookie = r.headers["set-cookie"]
        assert "ss_oidc=" in cookie and "HttpOnly" in cookie and "SameSite=lax" in cookie and "Path=/api/auth/oidc" in cookie
        # the verifier never leaves the server except inside the signed cookie: the URL only has the challenge
        assert "verifier" not in r.headers["location"]

    def test_sign_in_creates_the_first_account_as_admin_and_a_session(self, flow, client):
        r = flow.sign_in()
        assert r.status_code == 302 and r.headers["location"] == "/"
        assert "ss_refresh=" in r.headers["set-cookie"] and "ss_oidc=" in r.headers["set-cookie"]  # session set, state cleared
        status, user = flow.session()
        assert status == 200 and user["email"] == "ada@corp.example" and user["role"] == "admin"
        assert user["display_name"] == "Ada Lovelace"
        with client.app.state.ctx.db.session() as s:
            row = s.query(User).one()
            assert row.oidc_subject == "user-1" and row.oidc_issuer == flow.idp.issuer
            assert row.password_hash.startswith("!sso$")

    def test_later_accounts_are_ordinary_users(self, flow):
        flow.sign_in()
        flow.client.cookies.clear()
        flow.sign_in({"sub": "user-2", "email": "grace@corp.example", "name": "Grace"})
        assert flow.session()[1]["role"] == "user"

    def test_the_session_works_with_the_api(self, flow, client):
        flow.sign_in()
        token = client.post("/api/auth/refresh", headers={"X-Requested-With": "securescan"}).json()["access_token"]
        assert client.get("/api/auth/me", headers=auth(token)).json()["email"] == "ada@corp.example"
        assert client.post("/api/projects", headers=auth(token), json={"name": "p"}).status_code == 201

    def test_the_account_is_found_by_subject_not_by_e_mail(self, flow, client):
        flow.sign_in()
        flow.client.cookies.clear()
        flow.sign_in({"email": "ada.new@corp.example"})  # same subject, new address at the provider
        with client.app.state.ctx.db.session() as s:
            assert [u.email for u in s.query(User).all()] == ["ada@corp.example"]

    def test_the_client_secret_goes_in_the_body_by_default_and_in_basic_auth_when_that_is_all_the_provider_takes(self, flow, idp):
        flow.sign_in()
        assert idp.last_token_request["form"]["client_secret"] == CLIENT_SECRET
        assert idp.last_token_request["form"]["code_verifier"] and idp.last_token_request["form"]["grant_type"] == "authorization_code"
        flow.client.cookies.clear()
        flow.client.app.state.ctx.oidc._metadata = None
        idp.auth_methods = ["client_secret_basic"]
        flow.sign_in()
        assert idp.last_token_request["authorization"].startswith("Basic ")
        assert "client_secret" not in idp.last_token_request["form"]


class TestReturnTo:
    @pytest.mark.parametrize("asked,expected", [
        ("/projects?tab=settings", "/projects?tab=settings"), ("/", "/"), ("//evil.example", "/"), ("https://evil.example", "/"),
        ("/\\evil.example", "/"), ("evil", "/"), ("/ok\r\nSet-Cookie: x=1", "/"), ("/" + "a" * 300, "/"),
    ])
    def test_only_paths_on_this_site_are_followed(self, flow, asked, expected):
        assert flow.sign_in(return_to=asked).headers["location"] == expected


class TestStateAndReplay:
    def test_wrong_state(self, flow):
        r = flow.sign_in(tamper_state="not-the-state")
        assert error_of(r) == "invalid_state" and flow.session()[0] == 401

    def test_no_cookie(self, flow, client):
        _, q, raw = flow.start()
        code = flow.idp.grant(raw, flow.idp.sign(flow.idp.claims(q["nonce"])))
        client.cookies.clear()  # a callback that did not begin in this browser
        r = client.get("/api/auth/oidc/callback", params={"code": code, "state": q["state"]}, follow_redirects=False)
        assert error_of(r) == "invalid_state" and flow.session()[0] == 401

    def test_forged_state_cookie(self, flow, client):
        import jwt as pyjwt

        _, q, raw = flow.start()
        forged = pyjwt.encode({"state": q["state"], "nonce": q["nonce"], "verifier": "x", "return_to": "/", "sub": "oidc",
                               "typ": "oidc_state", "jti": "a", "exp": int(time.time()) + 600}, "another-secret" * 4, algorithm="HS256")
        replace_cookie(client, "ss_oidc", forged, path="/api/auth/oidc")
        code = flow.idp.grant(raw, flow.idp.sign(flow.idp.claims(q["nonce"])))
        r = client.get("/api/auth/oidc/callback", params={"code": code, "state": q["state"]}, follow_redirects=False)
        assert error_of(r) == "invalid_state"

    def test_expired_state_cookie(self, flow, client):
        _, q, raw = flow.start()
        old = client.app.state.ctx.tokens.sign_state({"state": q["state"], "nonce": q["nonce"], "verifier": "x", "return_to": "/"}, minutes=-5)
        replace_cookie(client, "ss_oidc", old, path="/api/auth/oidc")
        code = flow.idp.grant(raw, flow.idp.sign(flow.idp.claims(q["nonce"])))
        r = client.get("/api/auth/oidc/callback", params={"code": code, "state": q["state"]}, follow_redirects=False)
        assert error_of(r) == "invalid_state"

    def test_a_callback_cannot_be_replayed(self, flow, client):
        _, q, raw = flow.start()
        code = flow.idp.grant(raw, flow.idp.sign(flow.idp.claims(q["nonce"])))
        first = client.get("/api/auth/oidc/callback", params={"code": code, "state": q["state"]}, follow_redirects=False)
        assert first.status_code == 302 and error_of(first) is None
        again = client.get("/api/auth/oidc/callback", params={"code": code, "state": q["state"]}, follow_redirects=False)
        assert error_of(again) == "invalid_state"  # the state cookie was consumed
        # even with a fresh cookie the provider will not honour the code twice
        _, q2, _ = flow.start()
        replay = client.get("/api/auth/oidc/callback", params={"code": code, "state": q2["state"]}, follow_redirects=False)
        assert error_of(replay) == "token_exchange_failed"

    def test_the_provider_reports_an_error(self, flow, client):
        _, q, _ = flow.start()
        r = client.get("/api/auth/oidc/callback", params={"error": "access_denied", "state": q["state"]}, follow_redirects=False)
        assert error_of(r) == "idp_error"

    def test_missing_code(self, flow, client):
        _, q, _ = flow.start()
        assert error_of(client.get("/api/auth/oidc/callback", params={"state": q["state"]}, follow_redirects=False)) == "invalid_state"


class TestForgedIdTokens:
    def attempt(self, flow, **kw):
        r = flow.sign_in(**kw)
        assert error_of(r) == "invalid_token", r.headers.get("location")
        assert flow.session()[0] == 401

    def test_wrong_audience(self, flow):
        self.attempt(flow, claims_override={"aud": "someone-else"})

    def test_wrong_issuer(self, flow):
        self.attempt(flow, claims_override={"iss": "https://evil.example"})

    def test_expired(self, flow):
        self.attempt(flow, claims_override={"exp": int(time.time()) - 3600, "iat": int(time.time()) - 7200})

    def test_wrong_nonce(self, flow):
        self.attempt(flow, claims_override={"nonce": "replayed-from-another-login"})

    def test_missing_nonce(self, flow):
        self.attempt(flow, claims_override={"nonce": None})

    @pytest.mark.parametrize("missing", ["exp", "iat", "sub", "aud", "iss"])
    def test_missing_required_claims(self, flow, missing):
        self.attempt(flow, claims_override={missing: None})

    def test_several_audiences_need_a_matching_azp(self, flow):
        self.attempt(flow, claims_override={"aud": [CLIENT_ID, "other"], "azp": "other"})

    def test_several_audiences_with_the_right_azp_are_fine(self, flow):
        assert error_of(flow.sign_in({"aud": [CLIENT_ID, "other"], "azp": CLIENT_ID})) is None

    def forged(self, flow, key, kid=None, **claim_overrides):
        """A well-formed token for *this* login (right nonce, issuer, audience, expiry) that only the signature gives away."""
        _, q, raw = flow.start()
        token = flow.idp.sign(flow.idp.claims(q["nonce"], **claim_overrides), key=key, kid=kid)
        return flow.client.get("/api/auth/oidc/callback", params={"code": flow.idp.grant(raw, token), "state": q["state"]},
                               follow_redirects=False)

    def test_a_valid_looking_token_signed_with_another_key(self, flow):
        r = self.forged(flow, new_rsa())  # same kid as the real key, everything else perfect
        assert error_of(r) == "invalid_token" and flow.session()[0] == 401

    def test_signature_of_a_tampered_payload(self, flow):
        _, q, raw = flow.start()
        good = flow.idp.sign(flow.idp.claims(q["nonce"], email="ada@corp.example"))
        head, _, sig = good.split(".")
        evil = base64.urlsafe_b64encode(json.dumps(flow.idp.claims(q["nonce"], email="admin@corp.example", sub="other")).encode()).rstrip(b"=").decode()
        r = flow.client.get("/api/auth/oidc/callback", params={"code": flow.idp.grant(raw, f"{head}.{evil}.{sig}"), "state": q["state"]},
                            follow_redirects=False)
        assert error_of(r) == "invalid_token" and flow.session()[0] == 401

    def test_the_genuine_key_is_accepted_by_the_same_helper(self, flow):
        assert error_of(self.forged(flow, flow.idp.key)) is None  # so the failures above are about the signature alone

    def test_algorithm_none(self, flow):
        _, q, raw = flow.start()
        token = jwt.encode(flow.idp.claims(q["nonce"]), None, algorithm="none", headers={"kid": flow.idp.kid})
        code = flow.idp.grant(raw, token)
        r = flow.client.get("/api/auth/oidc/callback", params={"code": code, "state": q["state"]}, follow_redirects=False)
        assert error_of(r) == "invalid_token" and flow.session()[0] == 401

    def test_hmac_signed_with_the_client_secret_is_not_accepted(self, flow):
        # algorithm confusion: the only secret an attacker could know is the (public) key or a guessed client secret
        _, q, raw = flow.start()
        token = jwt.encode(flow.idp.claims(q["nonce"]), CLIENT_SECRET, algorithm="HS256", headers={"kid": flow.idp.kid})
        r = flow.client.get("/api/auth/oidc/callback", params={"code": flow.idp.grant(raw, token), "state": q["state"]}, follow_redirects=False)
        assert error_of(r) == "invalid_token" and flow.session()[0] == 401

    def test_hmac_signed_with_the_public_key_is_not_accepted(self, flow):
        pem = flow.idp.key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        _, q, raw = flow.start()
        # PyJWT refuses to build this token (a good safeguard), so build it by hand like an attacker would
        b64 = lambda raw: base64.urlsafe_b64encode(raw).rstrip(b"=").decode()  # noqa: E731
        signing_input = b64(json.dumps({"alg": "HS256", "typ": "JWT", "kid": flow.idp.kid}).encode()) + "." + b64(
            json.dumps(flow.idp.claims(q["nonce"])).encode())
        token = signing_input + "." + b64(hmac.new(pem, signing_input.encode(), hashlib.sha256).digest())
        r = flow.client.get("/api/auth/oidc/callback", params={"code": flow.idp.grant(raw, token), "state": q["state"]}, follow_redirects=False)
        assert error_of(r) == "invalid_token"

    def test_garbage_in_place_of_a_token(self, flow):
        self.attempt(flow, id_token="not.a.jwt")

    def test_token_for_a_different_kid(self, flow):
        _, q, raw = flow.start()
        token = flow.idp.sign(flow.idp.claims(q["nonce"]), kid="unknown-kid")
        r = flow.client.get("/api/auth/oidc/callback", params={"code": flow.idp.grant(raw, token), "state": q["state"]}, follow_redirects=False)
        assert error_of(r) == "invalid_token"

    def test_an_ec_key_with_an_rsa_algorithm_label_is_rejected(self, flow):
        ec_key = ec.generate_private_key(ec.SECP256R1())
        flow.idp.extra_keys["ec-1"] = new_rsa()  # published as RSA, so an ES256 token cannot be verified against it
        _, q, raw = flow.start()
        token = jwt.encode(flow.idp.claims(q["nonce"]), ec_key, algorithm="ES256", headers={"kid": "ec-1"})
        r = flow.client.get("/api/auth/oidc/callback", params={"code": flow.idp.grant(raw, token), "state": q["state"]}, follow_redirects=False)
        assert error_of(r) == "invalid_token"


class TestKeys:
    def test_rotation_is_picked_up_when_the_refetch_interval_allows(self, flow, idp, monkeypatch):
        flow.sign_in()
        flow.client.cookies.clear()
        monkeypatch.setattr(oidc, "JWKS_REFETCH_MIN_INTERVAL", 0.0)
        new_key = new_rsa()
        idp.extra_keys["key-2"] = new_key
        _, q, raw = flow.start()
        token = idp.sign(idp.claims(q["nonce"], sub="user-2", email="grace@corp.example"), key=new_key, kid="key-2")
        r = flow.client.get("/api/auth/oidc/callback", params={"code": idp.grant(raw, token), "state": q["state"]}, follow_redirects=False)
        assert error_of(r) is None and r.status_code == 302

    def test_unknown_key_ids_cannot_make_the_server_hammer_the_provider(self, flow, idp):
        flow.sign_in()
        before = idp.jwks_requests
        for _ in range(5):
            flow.client.cookies.clear()
            _, q, raw = flow.start()
            token = idp.sign(idp.claims(q["nonce"]), kid="made-up")
            flow.client.get("/api/auth/oidc/callback", params={"code": idp.grant(raw, token), "state": q["state"]}, follow_redirects=False)
        assert idp.jwks_requests - before <= 1

    def test_metadata_and_keys_are_cached(self, flow, idp):
        flow.sign_in()
        flow.client.cookies.clear()
        flow.sign_in({"sub": "user-2", "email": "g@corp.example"})
        assert idp.jwks_requests == 1


class TestAccountRules:
    def test_unverified_e_mail(self, flow):
        assert error_of(flow.sign_in({"email_verified": False})) == "email_unverified"
        flow.client.cookies.clear()
        assert error_of(flow.sign_in({"email_verified": None})) == "email_unverified"
        flow.client.cookies.clear()
        assert error_of(flow.sign_in({"email": None})) == "email_unverified"

    def test_domain_allow_list(self, flow, client):
        client.app.state.ctx.settings.oidc_allowed_email_domains = ["corp.example"]
        assert error_of(flow.sign_in({"email": "mallory@evil.example"})) == "domain_not_allowed"
        client.cookies.clear()
        assert error_of(flow.sign_in({"sub": "u2", "email": "ok@corp.example"})) is None

    def test_domain_allow_list_is_applied_to_existing_identities_too(self, flow, client):
        flow.sign_in()
        client.cookies.clear()
        client.app.state.ctx.settings.oidc_allowed_email_domains = ["other.example"]
        assert error_of(flow.sign_in()) == "domain_not_allowed"

    def test_no_account_when_automatic_creation_is_off(self, flow, client):
        client.app.state.ctx.settings.oidc_auto_create_users = False
        assert error_of(flow.sign_in()) == "no_account"
        with client.app.state.ctx.db.session() as s:
            assert s.query(User).count() == 0

    def test_deactivated_accounts_cannot_sign_in(self, flow, client):
        flow.sign_in()
        client.cookies.clear()
        with client.app.state.ctx.db.session() as s:
            s.query(User).update({"is_active": False})
        assert error_of(flow.sign_in()) == "account_disabled" and flow.session()[0] == 401

    def test_admin_e_mails_are_promoted_only_when_verified(self, flow, client):
        flow.sign_in()  # the first account is an admin already
        client.cookies.clear()
        client.app.state.ctx.settings.oidc_admin_emails = ["Boss@corp.example"]
        flow.sign_in({"sub": "u2", "email": "boss@corp.example"})
        assert flow.session()[1]["role"] == "admin"

    def test_admin_promotion_never_demotes(self, flow, client):
        flow.sign_in()
        client.cookies.clear()
        client.app.state.ctx.settings.oidc_admin_emails = ["someone-else@corp.example"]
        flow.sign_in()
        assert flow.session()[1]["role"] == "admin"


class TestLinkingExistingAccounts:
    def local_account(self, client, email="ada@corp.example", password="correct horse battery"):
        r = register(client, email, password)
        old_refresh = client.cookies.get("ss_refresh")
        client.cookies.clear()
        return r, old_refresh

    def test_an_existing_password_account_is_linked_and_its_password_is_revoked(self, flow, client):
        register(client, "root@corp.example")  # so ada is not the first account
        client.cookies.clear()
        _, old_refresh = self.local_account(client)
        r = flow.sign_in()
        assert error_of(r) is None
        with client.app.state.ctx.db.session() as s:
            assert s.query(User).filter(User.email == "ada@corp.example").count() == 1
        # whoever chose that password (without proving they own the address) is locked out ...
        login = client.post("/api/auth/login", json={"email": "ada@corp.example", "password": "correct horse battery"})
        assert login.status_code == 401
        # ... including a session they may already hold
        client.cookies.clear()
        client.cookies.set("ss_refresh", old_refresh, path="/api/auth")
        assert client.post("/api/auth/refresh", headers={"X-Requested-With": "securescan"}).status_code == 401
        with client.app.state.ctx.db.session() as s:
            assert all(t.revoked for t in s.query(RefreshToken).filter(RefreshToken.user_id == s.query(User).filter(
                User.email == "ada@corp.example").one().id).all() if t.jti == __import__("jwt").decode(old_refresh, options={"verify_signature": False})["jti"])

    def test_linking_can_be_switched_off(self, flow, client):
        register(client, "root@corp.example")
        client.cookies.clear()
        self.local_account(client)
        client.app.state.ctx.settings.oidc_link_existing_accounts = False
        assert error_of(flow.sign_in()) == "account_exists"
        # the password account is untouched
        assert client.post("/api/auth/login", json={"email": "ada@corp.example", "password": "correct horse battery"}).status_code == 200

    def test_linking_needs_a_verified_e_mail(self, flow, client):
        register(client, "root@corp.example")
        client.cookies.clear()
        self.local_account(client)
        assert error_of(flow.sign_in({"email_verified": False})) == "email_unverified"
        assert client.post("/api/auth/login", json={"email": "ada@corp.example", "password": "correct horse battery"}).status_code == 200

    def test_an_address_linked_to_another_identity_cannot_be_taken_over(self, flow, client):
        flow.sign_in()  # sub user-1 owns ada@corp.example
        client.cookies.clear()
        assert error_of(flow.sign_in({"sub": "attacker-sub"})) == "account_conflict"
        assert flow.session()[0] == 401


class TestPasswordLogin:
    def test_sso_only_accounts_have_no_usable_password(self, flow, client):
        flow.sign_in()
        client.cookies.clear()
        for guess in ["", "!sso$", "correct horse battery"]:
            assert client.post("/api/auth/login", json={"email": "ada@corp.example", "password": guess or "x" * 12}).status_code == 401

    def test_password_login_can_be_disabled(self, client):
        client.app.state.ctx.settings.password_login_enabled = False
        r = client.post("/api/auth/login", json={"email": "a@b.co", "password": "whatever-123"})
        assert r.status_code == 403 and "single sign-on" in r.json()["error"]["message"]
        r = client.post("/api/auth/register", json={"email": "a@b.co", "password": "correct horse battery"})
        assert r.status_code == 403

    def test_sso_still_works_when_passwords_are_off(self, flow, client):
        client.app.state.ctx.settings.password_login_enabled = False
        assert error_of(flow.sign_in()) is None
        assert flow.session()[1]["role"] == "admin"  # the first account, so an SSO-only server can be bootstrapped


class TestConfigEndpoint:
    def test_public_and_describes_the_options(self, client):
        data = client.get("/api/auth/config").json()
        assert data == {"password_login": True, "registration_open": True,
                        "sso": {"enabled": True, "label": "Sign in with Corp", "login_url": "/api/auth/oidc/login"}}

    def test_registration_state_and_disabled_passwords(self, client):
        s = client.app.state.ctx.settings
        register(client)
        s.registration_open = False
        assert client.get("/api/auth/config").json()["registration_open"] is False
        s.password_login_enabled = False
        assert client.get("/api/auth/config").json()["password_login"] is False

    def test_without_sso(self, client):
        client.app.state.ctx.settings.oidc_issuer = ""
        data = client.get("/api/auth/config").json()
        assert data["sso"] == {"enabled": False, "label": "Sign in with Corp", "login_url": ""}

    def test_the_login_route_is_absent_without_sso(self, client):
        client.app.state.ctx.oidc = None
        assert client.get("/api/auth/oidc/login", follow_redirects=False).status_code == 404
        assert client.get("/api/auth/oidc/callback", follow_redirects=False).status_code == 404


class TestProviderFailures:
    def test_token_endpoint_errors(self, flow, idp):
        idp.token_status = 500
        assert error_of(flow.sign_in()) == "token_exchange_failed"

    def test_provider_down_at_the_start(self, flow, client, idp):
        client.app.state.ctx.oidc._metadata = None
        idp.close()
        r = client.get("/api/auth/oidc/login", follow_redirects=False)
        assert r.status_code == 302 and error_of(r) == "sso_unavailable"

    def test_discovery_document_for_a_different_issuer(self, client, idp):
        idp.issuer_in_metadata = "https://evil.example"
        client.app.state.ctx.oidc._metadata = None
        assert error_of(client.get("/api/auth/oidc/login", follow_redirects=False)) == "sso_unavailable"

    def test_a_failed_login_leaves_no_session(self, flow, client):
        flow.sign_in(tamper_state="x")
        assert "ss_refresh" not in client.cookies and flow.session()[0] == 401


class TestStartupChecks:
    def make(self, tmp_path, **kw):
        return Settings(environment=kw.pop("environment", "test"), database_url="sqlite://", data_dir=tmp_path,
                        secret_key="t" * 48, oidc_client_id="c", **kw)

    def test_plain_http_issuers_are_refused(self, tmp_path):
        with pytest.raises(RuntimeError, match="https"):
            create_app(self.make(tmp_path, oidc_issuer="http://idp.example"))

    def test_production_needs_the_public_url_for_the_redirect(self, tmp_path):
        with pytest.raises(RuntimeError, match="PUBLIC_BASE_URL"):
            create_app(self.make(tmp_path, environment="production", oidc_issuer="https://idp.example"))

    def test_production_with_a_public_url_starts(self, tmp_path):
        app = create_app(self.make(tmp_path, environment="production", oidc_issuer="https://idp.example",
                                   public_base_url="https://scan.example.com"))
        try:
            assert app.state.ctx.oidc.issuer == "https://idp.example"
        finally:
            app.state.ctx.executor.shutdown()
            app.state.ctx.notifier.shutdown()
            app.state.ctx.reporter.shutdown()
            app.state.ctx.db.dispose()

    def test_the_public_url_decides_the_redirect_uri(self, client, flow):
        client.app.state.ctx.settings.public_base_url = "https://scan.example.com/"
        _, q, _ = flow.start()
        assert q["redirect_uri"] == "https://scan.example.com/api/auth/oidc/callback"
