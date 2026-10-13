"""Alert channels of a project: Slack-compatible webhooks, signed webhooks and e-mail to the project owner."""

from __future__ import annotations

import secrets
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from securescan.model import Severity
from securescan_server import netguard
from securescan_server.deps import AppContext, current_user, get_ctx, get_session, project_access
from securescan_server.models import NotificationChannel, NotificationDelivery, User
from securescan_server.schemas import ChannelIn, ChannelList, ChannelOut, ChannelPatch, DeliveryOut

router = APIRouter(tags=["notifications"])

SEVERITY_NAMES = {int(s): s.label for s in Severity}


def channel_out(channel: NotificationChannel, secret: str | None = None) -> ChannelOut:
    host = urlsplit(channel.target).hostname if channel.target else None
    return ChannelOut(
        id=channel.id, kind=channel.kind, name=channel.name, target_host=host, triggers=list(channel.triggers or []),  # type: ignore[arg-type]
        min_severity=SEVERITY_NAMES.get(channel.min_severity, "high"),  # type: ignore[arg-type]
        enabled=channel.enabled, last_status=channel.last_status, last_error=channel.last_error,
        last_sent_at=channel.last_sent_at, created_at=channel.created_at, secret=secret)


def check_target(ctx: AppContext, kind: str, target: str) -> str:
    """Validate (and for e-mail, discard) the destination of a channel."""
    if not ctx.settings.notify_enabled:
        raise HTTPException(422, "notifications are disabled on this server")
    if kind == "email":
        if not ctx.settings.smtp_host:
            raise HTTPException(422, "e-mail is not configured on this server")
        return ""
    s = ctx.settings
    try:
        return netguard.resolve_target(
            target, noun="webhook URL", allow_http=s.notify_allow_insecure_http,
            allow_private=s.notify_allow_private_hosts, allowed_hosts=s.notify_allowed_hosts).url
    except netguard.UnsafeUrl as exc:
        raise HTTPException(422, str(exc)) from exc


def owned_channel(channel_id: str, user: User, db: Session) -> NotificationChannel:
    channel = db.get(NotificationChannel, channel_id)
    if channel is None:
        raise HTTPException(404, "notification channel not found")
    project_access(channel.project_id, user, db, "maintainer")  # a foreign project is indistinguishable from a missing one
    return channel


@router.get("/api/projects/{project_id}/notifications", response_model=ChannelList)
def list_channels(project_id: str, user: User = Depends(current_user), ctx: AppContext = Depends(get_ctx),
                  db: Session = Depends(get_session, scope="function")) -> ChannelList:
    p = project_access(project_id, user, db, "maintainer")
    rows = db.scalars(select(NotificationChannel).where(NotificationChannel.project_id == p.id)
                      .order_by(NotificationChannel.created_at))
    return ChannelList(email_available=bool(ctx.settings.smtp_host), email_address=p.owner.email,
                       channels=[channel_out(c) for c in rows])


@router.post("/api/projects/{project_id}/notifications", response_model=ChannelOut, status_code=201)
def create_channel(project_id: str, body: ChannelIn, user: User = Depends(current_user),
                   ctx: AppContext = Depends(get_ctx), db: Session = Depends(get_session, scope="function")) -> ChannelOut:
    p = project_access(project_id, user, db, "maintainer")
    count = db.scalar(select(func.count()).select_from(NotificationChannel)
                      .where(NotificationChannel.project_id == p.id)) or 0
    if count >= ctx.settings.notify_max_channels_per_project:
        raise HTTPException(409, f"a project can have at most {ctx.settings.notify_max_channels_per_project} channels")
    target = check_target(ctx, body.kind, body.target)
    secret = secrets.token_urlsafe(32) if body.kind == "webhook" else None
    channel = NotificationChannel(
        project_id=p.id, kind=body.kind, name=body.name.strip() or body.kind.capitalize(), target=target, secret=secret,
        triggers=sorted(set(body.triggers)), min_severity=int(Severity.parse(body.min_severity)))
    db.add(channel)
    db.flush()
    return channel_out(channel, secret)


@router.patch("/api/notifications/{channel_id}", response_model=ChannelOut)
def update_channel(channel_id: str, body: ChannelPatch, user: User = Depends(current_user),
                   ctx: AppContext = Depends(get_ctx), db: Session = Depends(get_session, scope="function")) -> ChannelOut:
    channel = owned_channel(channel_id, user, db)
    if body.name is not None:
        channel.name = body.name.strip() or channel.kind.capitalize()
    if body.target is not None and channel.kind != "email":
        channel.target = check_target(ctx, channel.kind, body.target)
    if body.triggers is not None:
        channel.triggers = sorted(set(body.triggers))
    if body.min_severity is not None:
        channel.min_severity = int(Severity.parse(body.min_severity))
    if body.enabled is not None:
        channel.enabled = body.enabled
    db.flush()
    return channel_out(channel)


@router.delete("/api/notifications/{channel_id}", status_code=204)
def delete_channel(channel_id: str, user: User = Depends(current_user),
                   db: Session = Depends(get_session, scope="function")) -> None:
    db.delete(owned_channel(channel_id, user, db))


@router.post("/api/notifications/{channel_id}/secret", response_model=ChannelOut)
def rotate_secret(channel_id: str, user: User = Depends(current_user),
                  db: Session = Depends(get_session, scope="function")) -> ChannelOut:
    channel = owned_channel(channel_id, user, db)
    if channel.kind != "webhook":
        raise HTTPException(409, "only generic webhooks are signed")
    channel.secret = secret = secrets.token_urlsafe(32)
    db.flush()
    return channel_out(channel, secret)


@router.post("/api/notifications/{channel_id}/test", response_model=DeliveryOut)
def send_test(channel_id: str, user: User = Depends(current_user), ctx: AppContext = Depends(get_ctx),
              db: Session = Depends(get_session, scope="function")) -> DeliveryOut:
    """Send a test message now and report how it went."""
    channel = owned_channel(channel_id, user, db)
    allowed, retry = ctx.limiter.check(f"notify-test:{user.id}", 10, 60)
    if not allowed:
        raise HTTPException(429, "slow down", headers={"Retry-After": str(retry)})
    db.commit()  # release this session's snapshot; the notifier works in its own transaction
    if ctx.notifier is None:
        raise HTTPException(503, "notifications are unavailable")
    delivery = ctx.notifier.send_test(channel.id)
    if delivery is None:
        raise HTTPException(404, "notification channel not found")
    return DeliveryOut.model_validate(delivery)


@router.get("/api/notifications/{channel_id}/deliveries", response_model=list[DeliveryOut])
def deliveries(channel_id: str, user: User = Depends(current_user),
               db: Session = Depends(get_session, scope="function")) -> list[DeliveryOut]:
    channel = owned_channel(channel_id, user, db)
    rows = db.scalars(select(NotificationDelivery).where(NotificationDelivery.channel_id == channel.id)
                      .order_by(NotificationDelivery.created_at.desc()).limit(50))
    return [DeliveryOut.model_validate(r) for r in rows]
