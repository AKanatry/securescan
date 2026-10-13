"""Single sign-on with OpenID Connect: public config, the redirect to the provider, and the callback."""

from __future__ import annotations

import hmac
import logging
import secrets
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from securescan_server import metrics
from securescan_server.config import Settings
from securescan_server.db import utcnow
from securescan_server.deps import AppContext, get_ctx, get_session
from securescan_server.models import RefreshToken, User
from securescan_server.oidc import OidcError
from securescan_server.routes.auth import _issue, _throttle
from securescan_server.schemas import AuthConfig
from securescan_server.security import TokenError

log = logging.getLogger("securescan.sso")
router = APIRouter(prefix="/api/auth", tags=["auth"])

STATE_COOKIE = "ss_oidc"
STATE_PATH = "/api/auth/oidc"
CALLBACK_PATH = "/api/auth/oidc/callback"
UNUSABLE_HASH_PREFIX = "!sso$"  # never matches the scrypt format, so password sign-in can never succeed


def safe_return_to(value: str) -> str:
    """Only a path on this site: anything else would turn the callback into an open redirect."""
    if not value.startswith("/") or value.startswith(("//", "/\\")) or "\\" in value or len(value) > 200 \
            or any(ord(c) < 32 for c in value):
        return "/"
    return value


def redirect_uri(settings: Settings, request: Request) -> str:
    base = settings.public_base_url.rstrip("/") or str(request.base_url).rstrip("/")
    return base + CALLBACK_PATH


def _failure(ctx: AppContext, code: str, detail: str = "") -> RedirectResponse:
    metrics.LOGINS.labels(outcome="sso_failure").inc()
    log.warning("sso sign-in failed: %s %s", code, detail)  # never includes tokens or secrets
    response = RedirectResponse(f"/login?sso_error={quote(code)}", status_code=302)
    response.delete_cookie(STATE_COOKIE, path=STATE_PATH)
    return response


@router.get("/config", response_model=AuthConfig)
def auth_config(ctx: AppContext = Depends(get_ctx), db: Session = Depends(get_session, scope="function")) -> AuthConfig:
    """What the sign-in page needs to know (public)."""
    first = not db.scalar(select(func.count()).select_from(User))
    return AuthConfig(
        password_login=ctx.settings.password_login_enabled,
        registration_open=ctx.settings.password_login_enabled and (ctx.settings.registration_open or first),
        sso={"enabled": ctx.settings.oidc_enabled, "label": ctx.settings.oidc_button_label,
             "login_url": "/api/auth/oidc/login" if ctx.settings.oidc_enabled else ""})


@router.get("/oidc/login")
def oidc_login(request: Request, return_to: str = "/", ctx: AppContext = Depends(get_ctx)) -> RedirectResponse:
    if ctx.oidc is None:
        raise HTTPException(404, "single sign-on is not configured")
    _throttle(ctx, request, "sso")
    try:
        started = ctx.oidc.start(redirect_uri(ctx.settings, request))
    except OidcError as exc:
        return _failure(ctx, exc.code, exc.detail)
    cookie = ctx.tokens.sign_state({"state": started.state, "nonce": started.nonce, "verifier": started.verifier,
                                    "return_to": safe_return_to(return_to)})
    response = RedirectResponse(started.url, status_code=302)
    # Lax, not Strict: the browser comes back from the provider's site, and Strict cookies are not sent on that navigation
    response.set_cookie(STATE_COOKIE, cookie, max_age=600, httponly=True, secure=ctx.settings.secure_cookies,
                        samesite="lax", path=STATE_PATH)
    return response


def _email_allowed(settings: Settings, email: str) -> bool:
    domains = {d.lower().lstrip("@") for d in settings.oidc_allowed_email_domains}
    return not domains or email.rsplit("@", 1)[-1] in domains


def resolve_user(db: Session, settings: Settings, issuer: str, claims: dict[str, Any]) -> User:
    """The account for an authenticated identity (matched by issuer+subject, never by e-mail alone)."""
    sub = claims["sub"]
    email = str(claims.get("email", "")).strip().lower()
    verified = claims.get("email_verified") in (True, "true")
    user = db.scalar(select(User).where(User.oidc_issuer == issuer, User.oidc_subject == sub))
    if user is None:
        if not email or not verified:
            raise OidcError("email_unverified", "the provider did not vouch for the e-mail address")
        if not _email_allowed(settings, email):
            raise OidcError("domain_not_allowed", f"{email.rsplit('@', 1)[-1]} is not an allowed domain")
        existing = db.scalar(select(User).where(func.lower(User.email) == email))
        if existing is not None:
            if not settings.oidc_link_existing_accounts:
                raise OidcError("account_exists", "an account with this e-mail exists and linking is disabled")
            if existing.oidc_subject is not None:
                raise OidcError("account_conflict", "the e-mail is already linked to another identity")
            # Pre-hijacking defence: whoever registered this address with a password of their own never proved they own
            # it, so that password and every session it produced are discarded when the real owner signs in with SSO.
            existing.password_hash = UNUSABLE_HASH_PREFIX + secrets.token_urlsafe(24)
            for t in db.scalars(select(RefreshToken).where(RefreshToken.user_id == existing.id)):
                t.revoked = True
            user = existing
            user.oidc_issuer, user.oidc_subject = issuer, sub
        else:
            if not settings.oidc_auto_create_users:
                raise OidcError("no_account", "no account exists and automatic creation is disabled")
            first = not db.scalar(select(func.count()).select_from(User))
            name = str(claims.get("name") or "").strip() or email.split("@")[0]
            user = User(email=email, display_name=name[:120], password_hash=UNUSABLE_HASH_PREFIX + secrets.token_urlsafe(24),
                        role="admin" if first else "user", oidc_issuer=issuer, oidc_subject=sub)
            db.add(user)
            db.flush()
    elif email and not _email_allowed(settings, email):
        raise OidcError("domain_not_allowed", "the account's e-mail is no longer in an allowed domain")
    if not user.is_active:
        raise OidcError("account_disabled", "the account is deactivated")
    if email and email in {e.strip().lower() for e in settings.oidc_admin_emails} and verified:
        user.role = "admin"  # promotion only: nothing here ever demotes
    return user


@router.get("/oidc/callback")
def oidc_callback(request: Request, code: str | None = None, state: str | None = None, error: str | None = None,
                  ctx: AppContext = Depends(get_ctx),
                  db: Session = Depends(get_session, scope="function")) -> RedirectResponse:
    if ctx.oidc is None:
        raise HTTPException(404, "single sign-on is not configured")
    _throttle(ctx, request, "sso")
    cookie = request.cookies.get(STATE_COOKIE)
    if not cookie:
        return _failure(ctx, "invalid_state", "no state cookie")
    try:
        saved = ctx.tokens.decode(cookie, "oidc_state")
    except TokenError:
        return _failure(ctx, "invalid_state", "state cookie is invalid or expired")
    if error:
        return _failure(ctx, "idp_error", f"the provider answered {error[:40]}")
    if not code or not state or not hmac.compare_digest(state.encode(), str(saved["state"]).encode()):
        return _failure(ctx, "invalid_state", "state mismatch")
    try:
        tokens = ctx.oidc.exchange(code, redirect_uri(ctx.settings, request), saved["verifier"])
        claims = ctx.oidc.verify_id_token(tokens["id_token"], saved["nonce"])
        user = resolve_user(db, ctx.settings, ctx.oidc.issuer, claims)
    except OidcError as exc:
        return _failure(ctx, exc.code, exc.detail)
    metrics.LOGINS.labels(outcome="sso_success").inc()
    user.last_login_at = utcnow()
    response = RedirectResponse(safe_return_to(str(saved.get("return_to", "/"))), status_code=302)
    _issue(ctx, db, user, response)  # the same refresh cookie as a password sign-in: the web app picks the session up
    response.delete_cookie(STATE_COOKIE, path=STATE_PATH)
    return response
