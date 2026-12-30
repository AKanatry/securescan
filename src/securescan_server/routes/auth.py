"""Registration, login, token refresh."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from securescan_server import metrics
from securescan_server.db import utcnow
from securescan_server.deps import AppContext, client_key, current_user, get_ctx, get_session
from securescan_server.models import RefreshToken, User
from securescan_server.schemas import LoginIn, RegisterIn, TokenOut, UserOut
from securescan_server.security import (
    DUMMY_HASH,
    TokenError,
    hash_password,
    password_problems,
    verify_password,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])
COOKIE = "ss_refresh"
CSRF_HEADER = "x-requested-with"


def _issue(ctx: AppContext, db: Session, user: User, response: Response) -> TokenOut:
    access, ttl = ctx.tokens.access_token(user.id, user.role)
    refresh, jti, exp = ctx.tokens.refresh_token(user.id)
    db.add(RefreshToken(jti=jti, user_id=user.id, expires_at=exp))
    response.set_cookie(COOKIE, refresh, max_age=int(ctx.tokens.refresh_ttl.total_seconds()), httponly=True,
                        secure=ctx.settings.secure_cookies, samesite="strict", path="/api/auth")
    return TokenOut(access_token=access, expires_in=ttl, user=UserOut.model_validate(user))


def _require_password_login(ctx: AppContext) -> None:
    if not ctx.settings.password_login_enabled:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "password sign-in is disabled on this server; use single sign-on")


def _throttle(ctx: AppContext, request: Request, scope: str, extra: str = "") -> None:
    ok, retry = ctx.limiter.check(f"{scope}:{client_key(request, ctx)}:{extra}", ctx.settings.login_rate_limit,
                                  ctx.settings.login_rate_window_seconds)
    if not ok:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "too many attempts, slow down",
                            headers={"Retry-After": str(retry)})


@router.post("/register", response_model=TokenOut, status_code=201)
def register(body: RegisterIn, request: Request, response: Response, ctx: AppContext = Depends(get_ctx),
             db: Session = Depends(get_session, scope="function")) -> TokenOut:
    _require_password_login(ctx)
    if not ctx.settings.registration_open and db.scalar(select(func.count()).select_from(User)):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "registration is closed")
    _throttle(ctx, request, "register")
    problems = password_problems(body.password, body.email)
    if problems:
        raise HTTPException(422, "password " + "; ".join(problems))
    if db.scalar(select(User.id).where(User.email == body.email)):
        raise HTTPException(status.HTTP_409_CONFLICT, "an account with this e-mail already exists")
    first = not db.scalar(select(func.count()).select_from(User))
    user = User(email=body.email, display_name=body.display_name.strip() or body.email.split("@")[0],
                password_hash=hash_password(body.password), role="admin" if first else "user")
    db.add(user)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "an account with this e-mail already exists") from None
    user.last_login_at = utcnow()
    return _issue(ctx, db, user, response)


@router.post("/login", response_model=TokenOut)
def login(body: LoginIn, request: Request, response: Response, ctx: AppContext = Depends(get_ctx),
          db: Session = Depends(get_session, scope="function")) -> TokenOut:
    _require_password_login(ctx)
    email = body.email.strip().lower()
    _throttle(ctx, request, "login", email)
    user = db.scalar(select(User).where(User.email == email))
    # always run a hash verification so response time does not reveal whether the account exists
    valid = verify_password(body.password, user.password_hash if user else DUMMY_HASH)
    if not (user and valid and user.is_active):
        metrics.LOGINS.labels(outcome="failure").inc()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid e-mail or password")
    metrics.LOGINS.labels(outcome="success").inc()
    user.last_login_at = utcnow()
    return _issue(ctx, db, user, response)


@router.post("/refresh", response_model=TokenOut)
def refresh(request: Request, response: Response, ctx: AppContext = Depends(get_ctx),
            db: Session = Depends(get_session, scope="function")) -> TokenOut:
    if request.headers.get(CSRF_HEADER) != "securescan":  # forces a CORS preflight for cross-site callers
        raise HTTPException(status.HTTP_403_FORBIDDEN, "missing anti-CSRF header")
    token = request.cookies.get(COOKIE)
    unauthorized = HTTPException(status.HTTP_401_UNAUTHORIZED, "session expired")
    if not token:
        raise unauthorized
    try:
        claims = ctx.tokens.decode(token, "refresh")
    except TokenError:
        raise unauthorized from None
    record = db.get(RefreshToken, claims["jti"])
    if record is None or record.revoked:
        # a reused/unknown refresh token: revoke the whole family for this user (possible theft)
        if record is not None:
            for t in db.scalars(select(RefreshToken).where(RefreshToken.user_id == record.user_id)):
                t.revoked = True
        db.commit()
        raise unauthorized
    user = db.get(User, claims["sub"])
    if user is None or not user.is_active:
        raise unauthorized
    record.revoked = True  # rotation
    return _issue(ctx, db, user, response)


@router.post("/logout", status_code=204)
def logout(request: Request, response: Response, ctx: AppContext = Depends(get_ctx),
           db: Session = Depends(get_session, scope="function")) -> Response:
    if request.headers.get(CSRF_HEADER) != "securescan":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "missing anti-CSRF header")
    token = request.cookies.get(COOKIE)
    if token:
        try:
            record = db.get(RefreshToken, ctx.tokens.decode(token, "refresh")["jti"])
            if record:
                record.revoked = True
        except TokenError:
            pass
    response.delete_cookie(COOKIE, path="/api/auth")
    response.status_code = 204
    return response


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(current_user)) -> User:
    return user
