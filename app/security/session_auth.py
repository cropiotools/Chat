"""Server-side session management, rotation, CSRF binding, and cookie helpers."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from flask import Response, current_app, request
from sqlalchemy import select

from app.extensions import db
from app.models.security import Session


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def hash_secret(raw_value: str) -> bytes:
    """Return raw SHA-256 digest bytes for storing session/CSRF/invite hashes."""
    return hashlib.sha256(raw_value.encode("utf-8")).digest()


def derive_session_csrf_token(id_hash: bytes) -> str:
    """Derive a per-session 256-bit CSRF token without storing plaintext in DB."""
    key = (current_app.config.get("SECRET_KEY") or "").encode("utf-8")
    digest = hmac.new(key, b"csrf:" + id_hash, hashlib.sha256).digest()
    import base64

    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def _ip_prefix(remote_addr: str | None) -> str | None:
    if not remote_addr:
        return None
    try:
        addr = ipaddress.ip_address(remote_addr)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv4Address):
        net = ipaddress.ip_network(f"{addr}/24", strict=False)
    else:
        net = ipaddress.ip_network(f"{addr}/64", strict=False)
    return str(net)


def _ua_hash() -> bytes | None:
    ua = request.headers.get("User-Agent", "")
    return hash_secret(ua) if ua else None


def create_server_session(
    account_id: uuid.UUID,
    device_id: uuid.UUID,
    *,
    rotated_from: bytes | None = None,
) -> tuple[str, str, Session]:
    """Create a new server-side session, revoking any existing session on this device."""
    now = utcnow()
    idle_mins = int(current_app.config.get("SESSION_IDLE_MINUTES", 30))
    abs_hours = int(current_app.config.get("SESSION_ABSOLUTE_HOURS", 12))

    active_for_device = db.session.scalars(
        select(Session).where(
            Session.device_id == device_id,
            Session.revoked_at.is_(None),
        )
    ).all()
    for old in active_for_device:
        old.revoked_at = now
        old.revoke_reason = "replaced_by_new_session"

    raw_sid = secrets.token_urlsafe(32)
    id_hash = hash_secret(raw_sid)
    raw_csrf = derive_session_csrf_token(id_hash)
    sess = Session(
        id_hash=id_hash,
        account_id=account_id,
        device_id=device_id,
        csrf_secret_hash=hash_secret(raw_csrf),
        created_at=now,
        last_seen_at=now,
        idle_expires_at=now + timedelta(minutes=idle_mins),
        absolute_expires_at=now + timedelta(hours=abs_hours),
        rotated_from=rotated_from,
        user_agent_hash=_ua_hash(),
        ip_prefix=_ip_prefix(request.remote_addr),
        locked_at=None,
    )
    db.session.add(sess)
    return raw_sid, raw_csrf, sess


def load_active_session(
    raw_sid: str | None, *, touch_idle: bool = True
) -> tuple[Session | None, bool]:
    """Load an active, unexpired session by raw cookie token.

    Returns (session, needs_rotation). Checks rotated_from within the grace window.
    """
    if not raw_sid:
        return None, False

    sid_hash = hash_secret(raw_sid)
    now = utcnow()
    sess = db.session.get(Session, sid_hash)
    from_grace = False

    if sess is None or (sess.revoked_at is not None and sess.revoke_reason == "rotated"):
        grace = int(current_app.config.get("SESSION_ROTATE_GRACE_SECONDS", 30))
        candidate = db.session.scalar(
            select(Session).where(
                Session.rotated_from == sid_hash,
                Session.revoked_at.is_(None),
            )
        )
        if candidate is None:
            return None, False
        if now - _as_utc(candidate.created_at) > timedelta(seconds=grace):
            return None, False
        sess = candidate
        from_grace = True

    if sess.revoked_at is not None:
        return None, False
    if now >= _as_utc(sess.idle_expires_at) or now >= _as_utc(sess.absolute_expires_at):
        sess.revoked_at = now
        sess.revoke_reason = "expired"
        db.session.commit()
        return None, False

    rotate_mins = int(current_app.config.get("SESSION_ROTATE_MINUTES", 15))
    idle_mins = int(current_app.config.get("SESSION_IDLE_MINUTES", 30))
    needs_rotation = (not from_grace) and (
        (now - _as_utc(sess.created_at)) >= timedelta(minutes=rotate_mins)
    )

    # Throttle DB writes on active user requests; background polls pass touch_idle=False so
    # an unattended tab counts down to idle expiry instead of resetting to 30:00 every minute.
    if touch_idle and (
        needs_rotation or (now - _as_utc(sess.last_seen_at)) >= timedelta(seconds=30)
    ):
        sess.last_seen_at = now
        sess.idle_expires_at = min(
            _as_utc(sess.absolute_expires_at), now + timedelta(minutes=idle_mins)
        )
    return sess, needs_rotation


def rotate_server_session(
    old_sess: Session, *, touch_idle: bool = True
) -> tuple[str, str, Session]:
    """Issue a new session ID and CSRF secret, retiring the old session row."""
    now = utcnow()
    idle_mins = int(current_app.config.get("SESSION_IDLE_MINUTES", 30))
    old_sess.revoked_at = now
    old_sess.revoke_reason = "rotated"

    raw_sid = secrets.token_urlsafe(32)
    id_hash = hash_secret(raw_sid)
    raw_csrf = derive_session_csrf_token(id_hash)
    next_idle = (
        min(_as_utc(old_sess.absolute_expires_at), now + timedelta(minutes=idle_mins))
        if touch_idle
        else _as_utc(old_sess.idle_expires_at)
    )
    new_sess = Session(
        id_hash=id_hash,
        account_id=old_sess.account_id,
        device_id=old_sess.device_id,
        csrf_secret_hash=hash_secret(raw_csrf),
        created_at=now,
        last_seen_at=now,
        idle_expires_at=next_idle,
        absolute_expires_at=_as_utc(old_sess.absolute_expires_at),
        rotated_from=old_sess.id_hash,
        user_agent_hash=_ua_hash(),
        ip_prefix=_ip_prefix(request.remote_addr),
        locked_at=_as_utc(old_sess.locked_at) if old_sess.locked_at else None,
    )
    db.session.add(new_sess)
    return raw_sid, raw_csrf, new_sess


def revoke_session(sess: Session, reason: str) -> None:
    """Immediately revoke a server-side session."""
    if sess.revoked_at is None:
        sess.revoked_at = utcnow()
        sess.revoke_reason = reason


def is_within_rotation_grace(sess: Session) -> bool:
    """Return True while a newly rotated session is within the concurrent-request grace window."""
    if sess.rotated_from is None:
        return False
    grace = int(current_app.config.get("SESSION_ROTATE_GRACE_SECONDS", 30))
    return (utcnow() - _as_utc(sess.created_at)) <= timedelta(seconds=grace)


def verify_csrf_and_origin(sess: Session) -> bool:
    """Require valid Origin and constant-time X-CSRF-Token on state changes."""
    allowed = tuple(current_app.config.get("ALLOWED_ORIGINS") or ())
    origin = request.headers.get("Origin")
    if origin:
        normalized = origin.strip().rstrip("/")
        if allowed and normalized not in allowed:
            return False
    csrf_header = request.headers.get("X-CSRF-Token")
    if not csrf_header:
        return False
    provided_hash = hash_secret(csrf_header)
    if hmac.compare_digest(provided_hash, sess.csrf_secret_hash):
        return True
    # Accept the immediately previous CSRF token during the 30s rotation grace window.
    if is_within_rotation_grace(sess):
        old_sess = db.session.get(Session, sess.rotated_from)
        if old_sess is not None and hmac.compare_digest(
            provided_hash, old_sess.csrf_secret_hash
        ):
            return True
    return False


def set_session_cookie(response: Response, raw_sid: str) -> None:
    """Set __Host-sid (or configured cookie name) with strict flags."""
    name = current_app.config.get("SESSION_COOKIE_NAME", "__Host-sid")
    secure = bool(current_app.config.get("SESSION_COOKIE_SECURE", True))
    max_age = int(current_app.config.get("SESSION_ABSOLUTE_HOURS", 12)) * 3600
    response.set_cookie(
        name,
        raw_sid,
        max_age=max_age,
        path="/",
        secure=secure,
        httponly=True,
        samesite="Strict",
    )


def clear_session_cookie(response: Response) -> None:
    """Expire the session cookie."""
    name = current_app.config.get("SESSION_COOKIE_NAME", "__Host-sid")
    secure = bool(current_app.config.get("SESSION_COOKIE_SECURE", True))
    response.delete_cookie(
        name,
        path="/",
        secure=secure,
        httponly=True,
        samesite="Strict",
    )


def record_step_up(account_id: uuid.UUID, sess: Session) -> None:
    """Record a fresh passkey step-up verification in the append-only audit log."""
    from app.security.audit import log_audit_event

    log_audit_event(
        "step_up_verified",
        "success",
        actor_account_id=account_id,
        meta={"session_ref": sess.id_hash[:8].hex()},
    )


def has_fresh_step_up(account_id: uuid.UUID, sess: Session) -> bool:
    """Return True if this session passed a passkey step-up within STEP_UP_WINDOW_MINUTES."""
    from app.models.security import SecurityAuditEvent

    window_mins = int(current_app.config.get("STEP_UP_WINDOW_MINUTES", 5))
    cutoff = utcnow() - timedelta(minutes=window_mins)
    ref = sess.id_hash[:8].hex()
    recent = db.session.scalars(
        select(SecurityAuditEvent)
        .where(
            SecurityAuditEvent.actor_account_id == account_id,
            SecurityAuditEvent.event_type == "step_up_verified",
            SecurityAuditEvent.outcome == "success",
            SecurityAuditEvent.created_at >= cutoff,
        )
        .order_by(SecurityAuditEvent.created_at.desc())
    ).all()
    return any((ev.meta or {}).get("session_ref") == ref for ev in recent)
