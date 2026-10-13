"""OpenID Connect relying party: authorization-code flow with PKCE, ID-token validation, key and metadata caching.

What is checked, and why:

* **Mix-up**: the issuer in the discovery document must equal the configured issuer, and the ID token's ``iss`` must too.
* **Algorithm confusion**: only asymmetric algorithms are accepted (RS/PS/ES), chosen from an allow-list, and the key
  comes from the provider's JWKS - never the client secret, never ``none``.
* **Audience**: ``aud`` must contain our client id, and when it has several values ``azp`` must be our client id.
* **Replay / injection**: ``nonce`` binds the token to this login, ``state`` binds the callback to this browser, PKCE
  (S256) binds the code exchange to this server.
* **Freshness**: ``exp`` / ``iat`` with a small leeway; metadata (1 h) and keys (10 min) are cached, an unknown ``kid``
  triggers one refetch (key rotation) at most once a minute.

The provider is configured by the operator, not by users, but it is still reached carefully: ``https`` unless explicitly
relaxed, no redirects, a timeout and a response size cap. Tokens and secrets are never logged.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt
from jwt.algorithms import ECAlgorithm, RSAAlgorithm

from securescan_server.config import Settings

ALLOWED_ALGORITHMS = frozenset({"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512"})
METADATA_TTL = 3600.0
JWKS_TTL = 600.0
JWKS_REFETCH_MIN_INTERVAL = 60.0
MAX_RESPONSE_BYTES = 1_000_000
LEEWAY_SECONDS = 60


class OidcError(Exception):
    """A sign-in failure. ``code`` is safe to show to the user; ``detail`` is for the log only."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(code)
        self.code = code
        self.detail = detail


@dataclass(frozen=True, slots=True)
class AuthRequest:
    url: str
    state: str
    nonce: str
    verifier: str


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def pkce_challenge(verifier: str) -> str:
    return _b64url(hashlib.sha256(verifier.encode()).digest())


class OidcClient:
    def __init__(self, settings: Settings, http: httpx.Client | None = None) -> None:
        self.settings = settings
        self.issuer = settings.oidc_issuer.rstrip("/")
        self._http = http or httpx.Client(timeout=10.0, follow_redirects=False, headers={"User-Agent": "SecureScan"})
        self._lock = threading.Lock()
        self._metadata: tuple[float, dict[str, Any]] | None = None
        self._jwks: tuple[float, dict[str, Any]] | None = None
        self._jwks_fetched_at = 0.0

    @property
    def enabled(self) -> bool:
        return self.settings.oidc_enabled

    # ------------------------------------------------------------------------------------------ transport
    def _allowed_url(self, url: str) -> bool:
        return url.startswith("https://") or (self.settings.oidc_allow_insecure_http and url.startswith("http://"))

    def _get_json(self, url: str) -> dict[str, Any]:
        if not self._allowed_url(url):
            raise OidcError("sso_unavailable", f"refusing non-https URL {url}")
        try:
            r = self._http.get(url)
            if r.status_code != 200 or len(r.content) > MAX_RESPONSE_BYTES:
                raise OidcError("sso_unavailable", f"{url} answered HTTP {r.status_code}")
            data = r.json()
        except httpx.HTTPError as exc:
            raise OidcError("sso_unavailable", f"{url}: {type(exc).__name__}") from None
        except ValueError:
            raise OidcError("sso_unavailable", f"{url} did not return JSON") from None
        if not isinstance(data, dict):
            raise OidcError("sso_unavailable", f"{url} did not return a JSON object")
        return data

    def metadata(self) -> dict[str, Any]:
        with self._lock:
            if self._metadata and time.monotonic() - self._metadata[0] < METADATA_TTL:
                return self._metadata[1]
        doc = self._get_json(f"{self.issuer}/.well-known/openid-configuration")
        if str(doc.get("issuer", "")).rstrip("/") != self.issuer:
            raise OidcError("sso_unavailable", "the discovery document names a different issuer")
        for key in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            if not isinstance(doc.get(key), str) or not self._allowed_url(doc[key]):
                raise OidcError("sso_unavailable", f"discovery document has no usable {key}")
        with self._lock:
            self._metadata = (time.monotonic(), doc)
        return doc

    def _keys(self, force: bool = False) -> dict[str, Any]:
        now = time.monotonic()
        with self._lock:
            cached = self._jwks
            fresh = cached is not None and now - cached[0] < JWKS_TTL
            if cached and fresh and not force:
                return cached[1]
            if force and now - self._jwks_fetched_at < JWKS_REFETCH_MIN_INTERVAL and cached:
                return cached[1]  # a flood of unknown kids must not become a flood of requests to the provider
            self._jwks_fetched_at = now
        doc = self._get_json(self.metadata()["jwks_uri"])
        if not isinstance(doc.get("keys"), list):
            raise OidcError("sso_unavailable", "the JWKS has no keys")
        with self._lock:
            self._jwks = (time.monotonic(), doc)
        return doc

    # ------------------------------------------------------------------------------------------ the flow
    def start(self, redirect_uri: str) -> AuthRequest:
        meta = self.metadata()
        state, nonce, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(32), secrets.token_urlsafe(48)
        query = urlencode({
            "response_type": "code", "client_id": self.settings.oidc_client_id, "redirect_uri": redirect_uri,
            "scope": self.settings.oidc_scopes, "state": state, "nonce": nonce,
            "code_challenge": pkce_challenge(verifier), "code_challenge_method": "S256",
        })
        sep = "&" if "?" in meta["authorization_endpoint"] else "?"
        return AuthRequest(f"{meta['authorization_endpoint']}{sep}{query}", state, nonce, verifier)

    def exchange(self, code: str, redirect_uri: str, verifier: str) -> dict[str, Any]:
        meta = self.metadata()
        data = {"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri,
                "code_verifier": verifier, "client_id": self.settings.oidc_client_id}
        auth = None
        methods = meta.get("token_endpoint_auth_methods_supported")
        if self.settings.oidc_client_secret:
            if isinstance(methods, list) and "client_secret_post" not in methods and "client_secret_basic" in methods:
                auth = httpx.BasicAuth(self.settings.oidc_client_id, self.settings.oidc_client_secret)
            else:
                data["client_secret"] = self.settings.oidc_client_secret
        try:
            r = self._http.post(meta["token_endpoint"], data=data, auth=auth or httpx.USE_CLIENT_DEFAULT)
            if r.status_code != 200 or len(r.content) > MAX_RESPONSE_BYTES:
                raise OidcError("token_exchange_failed", f"token endpoint answered HTTP {r.status_code}")
            body = r.json()
        except httpx.HTTPError as exc:
            raise OidcError("token_exchange_failed", type(exc).__name__) from None
        except ValueError:
            raise OidcError("token_exchange_failed", "the token endpoint did not return JSON") from None
        if not isinstance(body, dict) or not isinstance(body.get("id_token"), str):
            raise OidcError("token_exchange_failed", "the token response has no id_token")
        return body

    def verify_id_token(self, token: str, nonce: str) -> dict[str, Any]:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError:
            raise OidcError("invalid_token", "unreadable header") from None
        alg = header.get("alg")
        if alg not in ALLOWED_ALGORITHMS:
            raise OidcError("invalid_token", f"algorithm {alg!r} is not allowed")
        key = self._signing_key(header.get("kid"), alg)
        try:
            claims = jwt.decode(
                token, key=key, algorithms=[alg], audience=self.settings.oidc_client_id, issuer=self.issuer,
                leeway=LEEWAY_SECONDS, options={"require": ["exp", "iat", "sub", "iss", "aud"]})
        except jwt.PyJWTError as exc:
            raise OidcError("invalid_token", f"{type(exc).__name__}: {exc}") from None
        if not hmac.compare_digest(str(claims.get("nonce", "")).encode(), nonce.encode()):
            raise OidcError("invalid_token", "nonce mismatch")
        aud = claims["aud"]
        if isinstance(aud, list) and len(aud) > 1 and claims.get("azp") != self.settings.oidc_client_id:
            raise OidcError("invalid_token", "azp does not name this client")
        if not isinstance(claims["sub"], str) or not claims["sub"] or len(claims["sub"]) > 255:
            raise OidcError("invalid_token", "unusable subject")
        return claims

    def _signing_key(self, kid: str | None, alg: str) -> Any:
        for force in (False, True):  # the second pass handles a key that was rotated in after we cached the set
            keys = self._keys(force=force).get("keys", [])
            candidates = [k for k in keys if isinstance(k, dict) and k.get("use", "sig") == "sig"
                          and ((kid is None and len(keys) == 1) or k.get("kid") == kid)]
            for jwk in candidates:
                try:
                    if jwk.get("kty") == "RSA" and alg.startswith(("RS", "PS")):
                        return RSAAlgorithm.from_jwk(json.dumps(jwk))
                    if jwk.get("kty") == "EC" and alg.startswith("ES"):
                        return ECAlgorithm.from_jwk(json.dumps(jwk))
                except (ValueError, jwt.PyJWTError):
                    continue
        raise OidcError("invalid_token", "no matching signing key")
