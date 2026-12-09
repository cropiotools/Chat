"""Encrypted backups, standalone recovery restore (S16/S16b), export & self-delete (S17)."""

from __future__ import annotations

import base64
import hashlib
import uuid
from datetime import datetime, timezone
from pathlib import Path

from flask import Blueprint, current_app, g, jsonify, make_response, render_template, request
from sqlalchemy import select

from app.extensions import db
from app.models.account import AccountVault, Credential
from app.models.device import Device
from app.models.messaging import BackupVersion, ConversationMember
from app.models.security import SecurityAuditEvent, Session
from app.security.audit import log_audit_event
from app.security.decorators import require_auth
from app.security.entry_gate import has_valid_entry_gate
from app.security.errors import uniform_404
from app.security.session_auth import clear_session_cookie, revoke_session

backups_bp = Blueprint("backups", __name__)


def _b64u_enc(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64u_dec(val: str) -> bytes:
    pad = "=" * ((4 - len(val) % 4) % 4)
    return base64.urlsafe_b64decode(val + pad)


def _backup_dir(account_id: uuid.UUID) -> Path:
    root = Path(current_app.instance_path) / "ciphertext_blobs" / "backups" / account_id.hex
    root.mkdir(parents=True, exist_ok=True)
    return root


def _as_utc(dt: datetime) -> datetime:
    return dt.astimezone(timezone.utc) if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


@backups_bp.get("/settings/recovery")
@require_auth(require_trusted_device=True)
def recovery_page():
    latest = db.session.scalar(
        select(BackupVersion)
        .where(
            BackupVersion.account_id == g.current_account.id,
            BackupVersion.kind == "manual",
        )
        .order_by(BackupVersion.version.desc())
    )
    vault = db.session.get(AccountVault, g.current_account.id)
    latest_vault_backup = db.session.scalar(
        select(BackupVersion)
        .where(
            BackupVersion.account_id == g.current_account.id,
            BackupVersion.kind == "vault",
        )
        .order_by(BackupVersion.version.desc())
    )
    return render_template(
        "settings/recovery.html",
        account=g.current_account,
        has_vault=vault is not None,
        vault_info={"updated_at": _as_utc(vault.updated_at)} if vault is not None else None,
        vault_backup=(
            {
                "version": latest_vault_backup.version,
                "created_at": _as_utc(latest_vault_backup.created_at),
            }
            if latest_vault_backup
            else None
        ),
        latest_backup=(
            {
                "version": latest.version,
                "created_at": _as_utc(latest.created_at),
            }
            if latest
            else None
        ),
    )


@backups_bp.get("/restore")
def restore_standalone_page():
    """S16b Standalone restore with 24-word recovery key (accessible signed out)."""
    if not has_valid_entry_gate():
        return uniform_404()
    return render_template("auth/restore.html")


@backups_bp.get("/settings/account")
@require_auth(require_trusted_device=True)
def export_delete_page():
    partner = db.session.scalar(
        select(Device.account_id).where(Device.account_id != g.current_account.id)
    )
    return render_template(
        "settings/export_delete.html",
        account=g.current_account,
        has_partner=partner is not None,
    )


@backups_bp.post("/v1/backups")
@require_auth(require_trusted_device=True)
def upload_backup():
    """Store an encrypted backup blob in PostgreSQL; server never receives decryption keys."""
    data = request.get_json(silent=True) or {}
    blob_b64 = data.get("encrypted_blob") or ""
    digest_b64 = data.get("ciphertext_digest") or ""
    kind = (data.get("kind") or "manual").strip().lower()
    if kind not in ("manual", "vault"):
        return jsonify({"error": "Invalid backup kind."}), 400
    if not blob_b64 or not digest_b64:
        return jsonify({"error": "Invalid backup payload."}), 400

    try:
        blob_bytes = _b64u_dec(blob_b64)
        digest_bytes = _b64u_dec(digest_b64)
    except Exception:
        return jsonify({"error": "Invalid backup encoding."}), 400

    if not blob_bytes or len(blob_bytes) > 16 * 1024 * 1024:
        return jsonify({"error": "Backup size out of range."}), 400
    if hashlib.sha256(blob_bytes).digest() != digest_bytes:
        return jsonify({"error": "Backup integrity digest mismatch."}), 400

    latest = db.session.scalar(
        select(BackupVersion)
        .where(BackupVersion.account_id == g.current_account.id)
        .order_by(BackupVersion.version.desc())
    )
    next_ver = 1 if latest is None else latest.version + 1

    row = BackupVersion(
        account_id=g.current_account.id,
        device_id=g.current_device.id,
        encrypted_blob_location="db",
        kind=kind,
        ciphertext_blob=blob_bytes,
        version=next_ver,
        ciphertext_digest=digest_bytes,
    )
    db.session.add(row)
    db.session.flush()

    if kind == "vault":
        # Keep only the latest 3 auto-synced vault snapshots per account to bound DB size.
        old_vaults = db.session.scalars(
            select(BackupVersion)
            .where(
                BackupVersion.account_id == g.current_account.id,
                BackupVersion.kind == "vault",
            )
            .order_by(BackupVersion.version.desc())
            .offset(3)
        ).all()
        for old_row in old_vaults:
            db.session.delete(old_row)

    log_audit_event(
        "backup_created" if kind == "manual" else "vault_backup_synced",
        "success",
        actor_account_id=g.current_account.id,
        meta={"version": next_ver, "kind": kind},
    )
    db.session.commit()
    return jsonify({"ok": True, "version": next_ver, "kind": kind}), 201


@backups_bp.get("/v1/backups")
@require_auth(require_trusted_device=True)
def get_latest_backup():
    kind = (request.args.get("kind") or "manual").strip().lower()
    if kind not in ("manual", "vault"):
        return jsonify({"error": "Invalid backup kind."}), 400
    latest = db.session.scalar(
        select(BackupVersion)
        .where(
            BackupVersion.account_id == g.current_account.id,
            BackupVersion.kind == kind,
        )
        .order_by(BackupVersion.version.desc())
    )
    if latest is None:
        return jsonify({"backup": None}), 200

    if latest.ciphertext_blob is not None:
        blob = bytes(latest.ciphertext_blob)
    else:
        path = _backup_dir(g.current_account.id) / f"v{int(latest.version)}.bin"
        if not path.exists():
            return jsonify({"error": "Backup blob missing."}), 404
        blob = path.read_bytes()
    return jsonify(
        {
            "backup": {
                "version": latest.version,
                "kind": latest.kind,
                "created_at": _as_utc(latest.created_at).isoformat(),
                "ciphertext_digest": _b64u_enc(latest.ciphertext_digest),
                "encrypted_blob": _b64u_enc(blob),
            }
        }
    ), 200


@backups_bp.post("/v1/export")
@require_auth(require_trusted_device=True, require_step_up=True)
def export_account_data():
    """Export server-held metadata for the caller (messages stay on devices as ciphertext)."""
    acc = g.current_account
    devices = db.session.scalars(
        select(Device).where(Device.account_id == acc.id).order_by(Device.created_at.asc())
    ).all()
    backups = db.session.scalars(
        select(BackupVersion)
        .where(BackupVersion.account_id == acc.id)
        .order_by(BackupVersion.version.asc())
    ).all()
    events = db.session.scalars(
        select(SecurityAuditEvent)
        .where(SecurityAuditEvent.actor_account_id == acc.id)
        .order_by(SecurityAuditEvent.created_at.desc())
        .limit(100)
    ).all()

    log_audit_event("account_exported", "success", actor_account_id=acc.id, commit=True)

    return jsonify(
        {
            "note": "Messages are not part of this file, because they are encrypted on your devices.",
            "account": {
                "id": str(acc.id),
                "display_name": acc.display_name,
                "role": acc.role,
                "status": acc.status,
                "created_at": _as_utc(acc.created_at).isoformat(),
            },
            "devices": [
                {
                    "id": str(d.id),
                    "state": d.state,
                    "enrollment_method": d.enrollment_method,
                    "created_at": _as_utc(d.created_at).isoformat(),
                }
                for d in devices
            ],
            "backups": [
                {"version": b.version, "created_at": _as_utc(b.created_at).isoformat()}
                for b in backups
            ],
            "audit_events": [
                {
                    "event_type": e.event_type,
                    "outcome": e.outcome,
                    "created_at": _as_utc(e.created_at).isoformat(),
                }
                for e in events
            ],
        }
    ), 200


@backups_bp.delete("/v1/accounts/<uuid:account_id>")
@require_auth(require_trusted_device=True, require_step_up=True)
def delete_own_account(account_id: uuid.UUID):
    """Permanently mark own account removed, revoke devices/sessions, delete own backups."""
    if account_id != g.current_account.id:
        return uniform_404()

    acc = g.current_account
    now = datetime.now(timezone.utc)
    acc.status = "removed"
    acc.removed_at = now

    for dev in db.session.scalars(select(Device).where(Device.account_id == acc.id)).all():
        if dev.state != "revoked":
            dev.state = "revoked"
            dev.revoked_at = now

    for sess in db.session.scalars(
        select(Session).where(Session.account_id == acc.id, Session.revoked_at.is_(None))
    ).all():
        revoke_session(sess, "account_deleted")

    for cm in db.session.scalars(
        select(ConversationMember).where(ConversationMember.account_id == acc.id)
    ).all():
        cm.status = "removed"

    bdir = _backup_dir(acc.id)
    for f in bdir.glob("*.bin"):
        f.unlink(missing_ok=True)
    for b in db.session.scalars(
        select(BackupVersion).where(BackupVersion.account_id == acc.id)
    ).all():
        db.session.delete(b)
    vault = db.session.get(AccountVault, acc.id)
    if vault is not None:
        db.session.delete(vault)

    log_audit_event("account_deleted", "success", actor_account_id=acc.id)
    db.session.commit()

    resp = make_response(jsonify({"ok": True, "redirect": "/signin"}), 200)
    clear_session_cookie(resp)
    return resp
