"""Encryption at rest for credentials the server must be able to use again (repository access tokens).

A password can be hashed because it is only ever compared; a token that is handed to ``git`` or to a Git host's API has to be
recovered, so it is encrypted with a key derived from the server's secret key (Fernet: AES-128-CBC + HMAC-SHA256, random IV,
authenticated). Consequences worth knowing: a database dump alone does not reveal the tokens, but a dump together with
``SECURESCAN_SECRET_KEY`` does, and rotating the secret key makes stored tokens unreadable (they have to be entered again).
"""

from __future__ import annotations

import base64
import re

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_INFO = b"securescan/repository-token/v1"
# what Git hosts issue: GitHub ghp_/github_pat_, GitLab glpat-, Bitbucket app passwords, deploy tokens
_TOKEN = re.compile(r"^[A-Za-z0-9_\-.=+/:@]{8,300}$")


class SecretBoxError(ValueError):
    pass


def _fernet(secret_key: str) -> Fernet:
    if not secret_key:
        raise SecretBoxError("the server has no secret key configured")
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_INFO).derive(secret_key.encode())
    return Fernet(base64.urlsafe_b64encode(key))


def validate_token(token: str) -> str:
    """A token is a single printable word: nothing that could smuggle a header or an extra argument."""
    token = token.strip()
    if not _TOKEN.match(token):
        raise SecretBoxError("the access token has an unexpected format (letters, digits and . _ - = + / : @ only)")
    return token


def seal(secret_key: str, token: str) -> str:
    return _fernet(secret_key).encrypt(validate_token(token).encode()).decode()


def unseal(secret_key: str, sealed: str) -> str | None:
    """The plaintext, or None when it cannot be read (the secret key changed or the value is damaged)."""
    try:
        return _fernet(secret_key).decrypt(sealed.encode()).decode()
    except (InvalidToken, SecretBoxError, ValueError):
        return None
