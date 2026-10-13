"""Password hashing, JWT handling and a small in-memory rate limiter."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta
from typing import Any

import jwt

from securescan_server.db import utcnow

_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2**14, 8, 1
MIN_PASSWORD_LENGTH = 10


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=32)
    b64 = base64.b64encode
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${b64(salt).decode()}${b64(digest).decode()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt_b64, hash_b64 = stored.split("$")
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(hash_b64)
        actual = hashlib.scrypt(password.encode(), salt=salt, n=int(n), r=int(r), p=int(p), dklen=len(expected))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


# A fixed hash used to equalise timing when the account does not exist (prevents user enumeration).
DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


def password_problems(password: str, email: str = "") -> list[str]:
    problems = []
    if len(password) < MIN_PASSWORD_LENGTH:
        problems.append(f"must be at least {MIN_PASSWORD_LENGTH} characters")
    if password.lower() in {"password123", "1234567890", "qwertyuiop"} or len(set(password)) < 4:
        problems.append("is too easy to guess")
    if email and password.lower() == email.lower():
        problems.append("must not equal the e-mail address")
    if len(password) > 256:
        problems.append("must be at most 256 characters")
    return problems


class TokenError(Exception):
    pass


class TokenService:
    ALGORITHM = "HS256"

    def __init__(self, secret: str, access_minutes: int, refresh_days: int) -> None:
        self.secret = secret
        self.access_ttl = timedelta(minutes=access_minutes)
        self.refresh_ttl = timedelta(days=refresh_days)

    def _encode(self, claims: dict[str, Any]) -> str:
        return jwt.encode(claims, self.secret, algorithm=self.ALGORITHM)

    def access_token(self, user_id: str, role: str) -> tuple[str, int]:
        now = utcnow()
        claims = {"sub": user_id, "role": role, "typ": "access", "iat": now, "exp": now + self.access_ttl,
                  "jti": secrets.token_hex(8)}
        return self._encode(claims), int(self.access_ttl.total_seconds())

    def refresh_token(self, user_id: str) -> tuple[str, str, datetime]:
        now = utcnow()
        jti = secrets.token_hex(16)
        exp = now + self.refresh_ttl
        return self._encode({"sub": user_id, "typ": "refresh", "iat": now, "exp": exp, "jti": jti}), jti, exp

    def sign_state(self, claims: dict[str, Any], minutes: int = 10) -> str:
        """A short-lived signed blob for a browser round trip (the OIDC state cookie)."""
        now = utcnow()
        return self._encode({**claims, "sub": "oidc", "typ": "oidc_state", "iat": now,
                             "exp": now + timedelta(minutes=minutes), "jti": secrets.token_hex(8)})

    def decode(self, token: str, expected_type: str) -> dict[str, Any]:
        try:
            claims = jwt.decode(token, self.secret, algorithms=[self.ALGORITHM],
                                options={"require": ["exp", "sub", "typ", "jti"]})
        except jwt.PyJWTError as exc:
            raise TokenError(str(exc)) from exc
        if claims.get("typ") != expected_type:
            raise TokenError("wrong token type")
        return claims


class RateLimiter:
    """Sliding-window limiter keyed by an arbitrary string. Process-local (use Redis behind several workers)."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str, limit: int, window: float) -> tuple[bool, int]:
        """Record a hit. Returns (allowed, retry_after_seconds)."""
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and now - q[0] > window:
                q.popleft()
            if len(q) >= limit:
                return False, max(1, int(window - (now - q[0])) + 1)
            q.append(now)
            if len(self._hits) > 10_000:  # opportunistic cleanup of idle keys
                for k in [k for k, v in self._hits.items() if not v or now - v[-1] > window]:
                    self._hits.pop(k, None)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()
