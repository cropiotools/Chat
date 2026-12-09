"""Encrypted chunked attachments blueprint (FR-09, 100 MB cap, membership-checked)."""

from __future__ import annotations

import base64
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask import Blueprint, current_app, g, jsonify, make_response, request
from sqlalchemy import select

from app.extensions import db, limiter
from app.models.messaging import Attachment, Conversation, ConversationMember
from app.security.audit import log_audit_event
from app.security.challenges import consume_challenge, issue_challenge
from app.security.decorators import require_auth
from app.security.errors import uniform_404

attachments_bp = Blueprint("attachments", __name__)


def _b64u_dec(val: str) -> bytes:
    pad = "=" * ((4 - len(val) % 4) % 4)
    return base64.urlsafe_b64decode(val + pad)


def _as_utc(dt: datetime) -> datetime:
    return dt.astimezone(timezone.utc) if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def _unlink_blob_safely(storage_key: str) -> None:
    try:
        _safe_blob_path(storage_key).unlink(missing_ok=True)
    except (OSError, ValueError) as exc:
        current_app.logger.debug("Attachment blob unlink skipped: %s", type(exc).__name__)


def purge_expired_attachments() -> int:
    """Delete encrypted attachments whose 3-day (72h) server retention window has elapsed."""
    now = datetime.now(timezone.utc)
    expired = db.session.scalars(
        select(Attachment).where(
            Attachment.retention_until.is_not(None),
            Attachment.retention_until <= now,
        )
    ).all()
    for row in expired:
        _unlink_blob_safely(row.storage_key)
        db.session.delete(row)
    return len(expired)


def _blob_dir() -> Path:
    root = Path(current_app.instance_path) / "ciphertext_blobs" / "attachments"
    root.mkdir(parents=True, exist_ok=True)
    return root


def _safe_blob_path(storage_key: str) -> Path:
    # Strictly allow 32-char UUID hex keys only (prevents path traversal).
    key_hex = uuid.UUID(storage_key).hex
    return _blob_dir() / f"{key_hex}.bin"


@attachments_bp.post("/v1/attachments/init")
@require_auth(require_trusted_device=True)
@limiter.limit("20 per 5 minutes")
def init_attachment():
    data = request.get_json(silent=True) or {}
    conv_id_raw = data.get("conversation_id")
    manifest_b64 = data.get("encrypted_manifest") or ""
    expected_bytes = data.get("expected_ciphertext_bytes")
    max_bytes = int(current_app.config.get("MAX_ATTACHMENT_BYTES", 104_857_600))

    if not conv_id_raw or not manifest_b64 or not isinstance(expected_bytes, int):
        return jsonify({"error": "Invalid attachment metadata."}), 400
    if expected_bytes <= 0 or expected_bytes > max_bytes:
        return jsonify({"error": "This file is over 100 MB."}), 413

    try:
        conv_id = uuid.UUID(conv_id_raw)
        manifest_bytes = _b64u_dec(manifest_b64)
    except Exception:
        return jsonify({"error": "Invalid attachment manifest."}), 400
    if not manifest_bytes or len(manifest_bytes) > 65_536:
        return jsonify({"error": "Invalid manifest size."}), 400

    member = db.session.get(ConversationMember, (conv_id, g.current_account.id))
    if member is None or member.status != "active":
        return uniform_404()

    att_id = uuid.uuid4()
    storage_key = att_id.hex
    # Stage empty blob file and record pending metadata in challenge store (15 min TTL).
    _safe_blob_path(storage_key).write_bytes(b"")
    upload_token, _ = issue_challenge(
        "att_upload",
        {
            "attachment_id": str(att_id),
            "storage_key": storage_key,
            "conversation_id": str(conv_id),
            "uploader_device_id": str(g.current_device.id),
            "account_id": str(g.current_account.id),
            "manifest_b64": manifest_b64,
            "expected_bytes": expected_bytes,
        },
        ttl_seconds=900,
    )
    return jsonify(
        {
            "attachment_id": str(att_id),
            "upload_token": upload_token,
            "max_bytes": max_bytes,
        }
    ), 201


@attachments_bp.put("/v1/attachments/<uuid:att_id>/chunk")
@require_auth(require_trusted_device=True)
def upload_chunk(att_id: uuid.UUID):
    """Append an encrypted chunk up to MAX_ATTACHMENT_BYTES."""
    blob_path = _safe_blob_path(att_id.hex)
    if not blob_path.exists():
        return jsonify({"error": "Upload session not found."}), 404

    chunk = request.get_data(cache=False)
    if not chunk:
        return jsonify({"error": "Empty chunk."}), 400

    max_bytes = int(current_app.config.get("MAX_ATTACHMENT_BYTES", 104_857_600))
    current_size = blob_path.stat().st_size
    if current_size + len(chunk) > max_bytes:
        blob_path.unlink(missing_ok=True)
        return jsonify({"error": "This file is over 100 MB."}), 413

    with blob_path.open("ab") as fh:
        fh.write(chunk)

    return jsonify({"ok": True, "received_bytes": current_size + len(chunk)}), 200


@attachments_bp.post("/v1/attachments/complete")
@require_auth(require_trusted_device=True)
def complete_attachment():
    data = request.get_json(silent=True) or {}
    upload_token = (data.get("upload_token") or "").strip()
    chg = consume_challenge("att_upload", upload_token)
    if chg is None:
        return jsonify({"error": "Upload expired or invalid."}), 400
    _raw, payload = chg

    if payload.get("account_id") != str(g.current_account.id) or payload.get("uploader_device_id") != str(g.current_device.id):
        return uniform_404()

    att_id = uuid.UUID(payload["attachment_id"])
    blob_path = _safe_blob_path(payload["storage_key"])
    if not blob_path.exists():
        return jsonify({"error": "Upload failed. Try again."}), 400

    actual_bytes = blob_path.stat().st_size
    max_bytes = int(current_app.config.get("MAX_ATTACHMENT_BYTES", 104_857_600))
    if actual_bytes <= 0 or actual_bytes > max_bytes or actual_bytes != int(payload["expected_bytes"]):
        blob_path.unlink(missing_ok=True)
        return jsonify({"error": "Upload size mismatch."}), 400

    # Clean up expired media automatically so DB storage stays bounded without extra cron cost.
    purge_expired_attachments()

    # Persist encrypted bytes in PostgreSQL up to 50 MB so Railway redeploys never wipe attachments.
    retention_until = datetime.now(timezone.utc) + timedelta(days=3)
    db_blob = blob_path.read_bytes() if actual_bytes <= 52_428_800 else None
    att = Attachment(
        id=att_id,
        conversation_id=uuid.UUID(payload["conversation_id"]),
        uploader_device_id=g.current_device.id,
        storage_key=payload["storage_key"],
        encrypted_manifest=_b64u_dec(payload["manifest_b64"]),
        ciphertext_blob=db_blob,
        ciphertext_bytes=actual_bytes,
        retention_until=retention_until,
    )
    db.session.add(att)
    log_audit_event(
        "attachment_uploaded",
        "success",
        actor_account_id=g.current_account.id,
        meta={"attachment_id": str(att.id), "bytes": actual_bytes},
    )
    db.session.commit()
    if db_blob is not None:
        blob_path.unlink(missing_ok=True)
    return jsonify(
        {
            "ok": True,
            "attachment_id": str(att.id),
            "retention_until": retention_until.isoformat(),
        }
    ), 201


@attachments_bp.get("/v1/attachments/<uuid:att_id>")
@require_auth(require_trusted_device=True)
def download_attachment(att_id: uuid.UUID):
    """Download encrypted attachment bytes after active conversation membership check."""
    att = db.session.get(Attachment, att_id)
    if att is None:
        return uniform_404()
    member = db.session.get(ConversationMember, (att.conversation_id, g.current_account.id))
    if member is None or member.status != "active":
        return uniform_404()

    if att.retention_until is not None and _as_utc(att.retention_until) <= datetime.now(timezone.utc):
        _unlink_blob_safely(att.storage_key)
        db.session.delete(att)
        db.session.commit()
        return uniform_404()

    if att.ciphertext_blob is not None:
        raw = att.ciphertext_blob
    else:
        blob_path = _safe_blob_path(att.storage_key)
        if not blob_path.exists():
            return uniform_404()
        raw = blob_path.read_bytes()

    resp = make_response(raw, 200)
    resp.headers["Content-Type"] = "application/octet-stream"
    resp.headers["Cache-Control"] = "no-store"
    return resp
