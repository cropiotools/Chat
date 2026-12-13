"""Owner control panel blueprint (/owner and owner-only APIs).

Hard rule (06-owner-panel.md): NEVER shows chat content, message text, or file names.
"""

from __future__ import annotations

import secrets
import uuid
from datetime import datetime, timedelta, timezone

from flask import Blueprint, current_app, g, jsonify, render_template
from sqlalchemy import func, select, text

from app.extensions import db
from app.models.account import Account, Invitation
from app.models.device import Device
from app.models.messaging import Attachment, BackupVersion, ConversationMember, MessageEnvelope
from app.models.security import SecurityAuditEvent, Session
from app.security.audit import log_audit_event
from app.security.decorators import require_auth
from app.security.session_auth import hash_secret, revoke_session

owner_bp = Blueprint("owner", __name__)


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc)
    return dt.replace(tzinfo=timezone.utc)


def _invite_label(inv_id: uuid.UUID) -> str:
    return f"Invite {str(inv_id).replace('-', '')[:4].upper()}"


def _invite_status(inv: Invitation, now: datetime) -> str:
    if inv.revoked_at is not None:
        return "revoked"
    if inv.redeemed_at is not None or inv.consumed_at is not None:
        return "used"
    if now >= _as_utc(inv.expires_at):
        return "expired"
    return "unused"


@owner_bp.get("/owner/accounts")
@require_auth(role="owner")
def accounts_page():
    accounts = db.session.scalars(
        select(Account)
        .where(Account.status != "removed")
        .order_by(Account.created_at.asc())
    ).all()
    seats_used = len(accounts)
    return render_template(
        "owner/accounts.html",
        account=g.current_account,
        accounts=[
            {
                "id": a.id,
                "display_name": a.display_name,
                "role": a.role,
                "status": a.status,
                "created_at": _as_utc(a.created_at),
            }
            for a in accounts
        ],
        seats_used=seats_used,
    )


@owner_bp.get("/owner/invites")
@require_auth(role="owner")
def invites_page():
    now = datetime.now(timezone.utc)
    active_accounts = db.session.scalars(
        select(Account).where(Account.status != "removed")
    ).all()
    seats_used = len(active_accounts)
    invites = db.session.scalars(
        select(Invitation).order_by(Invitation.expires_at.desc())
    ).all()
    rows = [
        {
            "id": str(inv.id),
            "label": _invite_label(inv.id),
            "status": _invite_status(inv, now),
            "expires_at": _as_utc(inv.expires_at),
        }
        for inv in invites
    ]
    return render_template(
        "owner/invites.html",
        account=g.current_account,
        invites=rows,
        seats_used=seats_used,
    )


@owner_bp.get("/owner/sessions")
@require_auth(role="owner")
def sessions_log_page():
    active_sessions = db.session.scalars(
        select(Session)
        .where(Session.revoked_at.is_(None))
        .order_by(Session.last_seen_at.desc())
    ).all()
    events = db.session.scalars(
        select(SecurityAuditEvent)
        .order_by(SecurityAuditEvent.created_at.desc(), SecurityAuditEvent.id.desc())
        .limit(50)
    ).all()
    return render_template(
        "owner/sessions.html",
        account=g.current_account,
        current_session=g.current_session,
        sessions=[
            {
                "id_hash": s.id_hash,
                "device_id": s.device_id,
                "last_seen_at": _as_utc(s.last_seen_at),
                "idle_expires_at": _as_utc(s.idle_expires_at),
            }
            for s in active_sessions
        ],
        events=[
            {
                "event_type": ev.event_type,
                "outcome": ev.outcome,
                "created_at": _as_utc(ev.created_at),
            }
            for ev in events
        ],
    )


@owner_bp.post("/v1/invitations")
@require_auth(role="owner", require_step_up=True)
def create_invitation():
    active_count = len(
        db.session.scalars(select(Account.id).where(Account.status != "removed")).all()
    )
    if active_count >= 2:
        return jsonify({"error": "Both seats are used. Remove the partner before creating a new invite."}), 409

    now = datetime.now(timezone.utc)
    raw_token = secrets.token_urlsafe(32)  # 256-bit random (~43 chars)
    inv = Invitation(
        token_hash=hash_secret(raw_token),
        created_by=g.current_account.id,
        expires_at=now + timedelta(hours=24),
    )
    db.session.add(inv)
    db.session.flush()
    log_audit_event(
        "invite_created",
        "success",
        actor_account_id=g.current_account.id,
        meta={"invitation_id": str(inv.id), "label": _invite_label(inv.id)},
    )
    db.session.commit()

    return jsonify(
        {
            "ok": True,
            "id": str(inv.id),
            "label": _invite_label(inv.id),
            "invite_token": raw_token,  # Shown ONCE, never stored or logged.
            "expires_at": inv.expires_at.isoformat(),
        }
    ), 201


@owner_bp.post("/v1/invitations/<uuid:inv_id>/revoke")
@require_auth(role="owner", require_step_up=True)
def revoke_invitation(inv_id: uuid.UUID):
    inv = db.session.get(Invitation, inv_id)
    if inv is None:
        return jsonify({"error": "Invitation not found."}), 404
    if inv.revoked_at is None:
        inv.revoked_at = datetime.now(timezone.utc)
        log_audit_event(
            "invite_revoked",
            "success",
            actor_account_id=g.current_account.id,
            meta={"invitation_id": str(inv.id), "label": _invite_label(inv.id)},
        )
        db.session.commit()
    return jsonify({"ok": True}), 200


@owner_bp.post("/v1/accounts/<uuid:account_id>/approve")
@require_auth(role="owner", require_step_up=True)
def approve_account(account_id: uuid.UUID):
    target = db.session.get(Account, account_id)
    if target is None or target.role != "partner" or target.status != "pending":
        return jsonify({"error": "Pending partner account not found."}), 404

    now = datetime.now(timezone.utc)
    target.status = "approved"
    target.approved_at = now

    inv = db.session.scalar(
        select(Invitation).where(
            Invitation.redeemed_by == target.id,
            Invitation.approved_at.is_(None),
        )
    )
    if inv is not None:
        inv.approved_at = now

    log_audit_event(
        "partner_approved",
        "success",
        actor_account_id=g.current_account.id,
        meta={"target_account_id": str(target.id)},
    )
    db.session.commit()
    return jsonify({"ok": True, "status": target.status}), 200


@owner_bp.post("/v1/accounts/<uuid:account_id>/remove")
@require_auth(role="owner", require_step_up=True)
def remove_or_reject_partner(account_id: uuid.UUID):
    target = db.session.get(Account, account_id)
    if target is None or target.role != "partner" or target.status == "removed":
        return jsonify({"error": "Partner account not found."}), 404

    now = datetime.now(timezone.utc)
    target.status = "removed"
    target.removed_at = now

    for dev in db.session.scalars(select(Device).where(Device.account_id == target.id)).all():
        if dev.state != "revoked":
            dev.state = "revoked"
            dev.revoked_at = now

    for sess in db.session.scalars(
        select(Session).where(Session.account_id == target.id, Session.revoked_at.is_(None))
    ).all():
        revoke_session(sess, "partner_removed")

    for cm in db.session.scalars(
        select(ConversationMember).where(ConversationMember.account_id == target.id)
    ).all():
        cm.status = "removed"

    log_audit_event(
        "partner_removed",
        "success",
        actor_account_id=g.current_account.id,
        meta={"target_account_id": str(target.id)},
    )
    db.session.commit()
    return jsonify({"ok": True, "status": "removed"}), 200


@owner_bp.get("/v1/ops/health")
@require_auth(role="owner", touch_idle=False)
def ops_health():
    """FR-14 content-free operational monitoring endpoint for the approved owner."""
    now = datetime.now(timezone.utc)
    db_ok = bool(db.session.scalar(text("SELECT 1")))
    approved_accounts = int(
        db.session.scalar(select(func.count(Account.id)).where(Account.status == "approved")) or 0
    )
    pending_accounts = int(
        db.session.scalar(select(func.count(Account.id)).where(Account.status == "pending")) or 0
    )
    trusted_devices = int(
        db.session.scalar(select(func.count(Device.id)).where(Device.state == "trusted")) or 0
    )
    pending_devices = int(
        db.session.scalar(select(func.count(Device.id)).where(Device.state == "pending")) or 0
    )
    active_sessions = int(
        db.session.scalar(select(func.count(Session.id_hash)).where(Session.revoked_at.is_(None)))
        or 0
    )
    envelope_count = int(db.session.scalar(select(func.count(MessageEnvelope.id))) or 0)
    attachment_count = int(db.session.scalar(select(func.count(Attachment.id))) or 0)
    backup_count = int(db.session.scalar(select(func.count(BackupVersion.id))) or 0)
    return jsonify(
        {
            "ok": True,
            "db_ok": db_ok,
            "timestamp": now.isoformat(),
            "accounts": {"approved": approved_accounts, "pending": pending_accounts},
            "devices": {"trusted": trusted_devices, "pending": pending_devices},
            "sessions_active": active_sessions,
            "envelopes_queued": envelope_count,
            "attachments_count": attachment_count,
            "backups_count": backup_count,
            "http_5xx_count": int(current_app.extensions.get("ops_http_5xx_count", 0)),
        }
    ), 200
