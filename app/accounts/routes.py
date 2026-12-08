"""Accounts & invite redemption blueprint (join without auto-login)."""

from __future__ import annotations

from datetime import datetime, timezone

from flask import Blueprint, jsonify, request
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from app.extensions import db, limiter
from app.models.account import Account, Invitation
from app.security.audit import log_audit_event
from app.security.entry_gate import has_valid_entry_gate
from app.security.errors import uniform_404
from app.security.session_auth import hash_secret

accounts_bp = Blueprint("accounts", __name__)


def _as_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


@accounts_bp.post("/v1/invitations/redeem")
@limiter.limit("5 per 5 minutes")
def redeem_invitation():
    """Redeem a single-use invite token -> creates a PENDING partner account and NO session."""
    if not has_valid_entry_gate():
        return uniform_404()

    data = request.get_json(silent=True) or {}
    display_name = (data.get("display_name") or "").strip()
    raw_token = (data.get("invite_token") or "").strip()

    if not (3 <= len(display_name) <= 32) or not raw_token:
        return jsonify({"error": "Enter a display name (3 to 32 characters) and a valid invite token."}), 400

    generic_err = {"error": "That invite token is invalid, expired, or no longer available."}
    now = datetime.now(timezone.utc)

    inv = db.session.scalar(
        select(Invitation).where(Invitation.token_hash == hash_secret(raw_token))
    )
    if (
        inv is None
        or inv.revoked_at is not None
        or inv.redeemed_at is not None
        or now >= _as_utc(inv.expires_at)
    ):
        log_audit_event("invite_redeem_failed", "failure", meta={"reason": "invalid_token"}, commit=True)
        return jsonify(generic_err), 400

    # Two-account rule check before insert (DB constraint also enforces atomically).
    partner_exists = db.session.scalar(
        select(Account.id).where(Account.role == "partner", Account.status != "removed")
    )
    if partner_exists is not None:
        log_audit_event("invite_redeem_failed", "denied", meta={"reason": "seats_full"}, commit=True)
        return jsonify(generic_err), 400

    name_taken = db.session.scalar(
        select(Account.id).where(
            func.lower(Account.display_name) == display_name.lower(),
            Account.status != "removed",
        )
    )
    if name_taken is not None:
        log_audit_event("invite_redeem_failed", "denied", meta={"reason": "name_conflict"}, commit=True)
        return jsonify(generic_err), 400

    partner = Account(
        display_name=display_name,
        role="partner",
        status="pending",
        created_at=now,
    )
    db.session.add(partner)
    try:
        db.session.flush()
    except IntegrityError:
        db.session.rollback()
        log_audit_event("invite_redeem_failed", "denied", meta={"reason": "db_constraint"}, commit=True)
        return jsonify(generic_err), 400

    inv.redeemed_by = partner.id
    inv.redeemed_at = now
    log_audit_event(
        "invite_redeemed",
        "success",
        actor_account_id=partner.id,
        meta={"invitation_id": str(inv.id)},
    )
    db.session.commit()

    # Registration NEVER creates a session (03-login-first.md / L-03).
    return jsonify({"ok": True, "status": "pending", "redirect": "/waiting"}), 201
