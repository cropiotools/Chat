"""E2EE ciphertext relay, conversation membership, and Phase 2 screen routes."""

from __future__ import annotations

import base64
import json
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

from flask import Blueprint, Response, current_app, g, jsonify, render_template, request, send_from_directory, stream_with_context
from sqlalchemy import delete, select

from app.extensions import db, limiter, socketio
from app.models.account import Account, AccountVault
from app.models.device import Device
from app.models.messaging import Attachment, BackupVersion, Conversation, ConversationMember, MessageEnvelope
from app.security.decorators import require_auth
from app.security.entry_gate import has_valid_entry_gate
from app.security.errors import uniform_404

messages_bp = Blueprint("messages", __name__)


def _b64u_enc(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64u_dec(val: str) -> bytes:
    pad = "=" * ((4 - len(val) % 4) % 4)
    return base64.urlsafe_b64decode(val + pad)


def _as_utc(dt: datetime) -> datetime:
    return dt.astimezone(timezone.utc) if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def _get_conv_and_partner_readonly(current_account: Account) -> tuple[Conversation, Account | None]:
    """Fast read-only room + partner lookup for polling and typing endpoints (avoids commit on every poll)."""
    conv = db.session.scalar(select(Conversation).order_by(Conversation.created_at.asc()))
    if conv is None:
        return ensure_room_conversation(current_account)
    member = db.session.get(ConversationMember, (conv.id, current_account.id))
    if member is None or member.status != "active":
        return ensure_room_conversation(current_account)
    partner = db.session.scalar(
        select(Account)
        .join(ConversationMember, ConversationMember.account_id == Account.id)
        .where(
            ConversationMember.conversation_id == conv.id,
            ConversationMember.status == "active",
            Account.id != current_account.id,
            Account.status == "approved",
        )
    )
    return conv, partner


def ensure_room_conversation(current_account: Account) -> tuple[Conversation, Account | None]:
    """Get or create the single two-member conversation and sync approved members."""
    conv = db.session.scalar(select(Conversation).order_by(Conversation.created_at.asc()))
    if conv is None:
        conv = Conversation()
        db.session.add(conv)
        db.session.flush()

    approved_accounts = db.session.scalars(
        select(Account).where(Account.status == "approved")
    ).all()
    for acc in approved_accounts:
        member = db.session.get(ConversationMember, (conv.id, acc.id))
        if member is None:
            db.session.add(
                ConversationMember(
                    conversation_id=conv.id,
                    account_id=acc.id,
                    status="active",
                )
            )
        elif member.status != "active":
            member.status = "active"

    db.session.commit()
    partner = next((a for a in approved_accounts if a.id != current_account.id), None)
    return conv, partner


@messages_bp.get("/chat")
@require_auth(require_trusted_device=True)
def chat_page():
    """S06 Chat page."""
    conv, partner = ensure_room_conversation(g.current_account)
    disappear = getattr(conv, "disappear_after_seconds", 0) or 0
    return render_template(
        "chat/chat.html",
        account=g.current_account,
        partner=partner,
        conversation_id=str(conv.id),
        disappear_after_seconds=disappear,
        device=g.current_device,
    )


@messages_bp.get("/verify")
@require_auth(require_trusted_device=True)
def verify_page():
    """S07 Verify fingerprint page."""
    _conv, partner = ensure_room_conversation(g.current_account)
    return render_template(
        "chat/verify.html",
        account=g.current_account,
        partner=partner,
        device=g.current_device,
    )


@messages_bp.get("/lock")
@require_auth(require_trusted_device=False)
def lock_page():
    """S08 Lock screen — zero product name, zero person names, zero chat text."""
    has_vault = db.session.get(AccountVault, g.current_account.id) is not None
    return render_template("chat/lock.html", has_vault=has_vault)


_TYPING_LOCK = threading.Lock()
_TYPING_UNTIL: dict[tuple[str, str], float] = {}
_TYPING_TTL_SECONDS = 5.0

_STREAM_LOCK = threading.Lock()
_STREAM_COND = threading.Condition(_STREAM_LOCK)
# conv_id -> (msg_seq, typing_seq, typing_actor_id, typing_flag)
_STREAM_STATE: dict[str, tuple[int, int, str, bool]] = {}


def _signal_conv(conv_id: uuid.UUID, kind: str, actor_account_id: uuid.UUID, flag: bool = True) -> None:
    key = str(conv_id)
    with _STREAM_COND:
        m_seq, t_seq, t_actor, t_flag = _STREAM_STATE.get(key, (0, 0, "", False))
        if kind == "message":
            _STREAM_STATE[key] = (m_seq + 1, t_seq, t_actor, t_flag)
        else:
            _STREAM_STATE[key] = (m_seq, t_seq + 1, str(actor_account_id), flag)
        _STREAM_COND.notify_all()


@messages_bp.get("/v1/stream")
@require_auth(require_trusted_device=True)
def stream_events():
    """Real-time content-free SSE wakeup stream for instant message & typing delivery."""
    conv, _partner = _get_conv_and_partner_readonly(g.current_account)
    conv_key = str(conv.id)
    self_acc_id = str(g.current_account.id)
    stream_ttl = 0.2 if current_app.config.get("TESTING") else 25.0
    # Release DB connection immediately before holding the HTTP stream open.
    db.session.remove()

    @stream_with_context
    def _gen():
        with _STREAM_COND:
            last_m, last_t, _a, _f = _STREAM_STATE.get(conv_key, (0, 0, "", False))
        yield ": connected\n\n"
        deadline = time.monotonic() + stream_ttl
        while time.monotonic() < deadline:
            with _STREAM_COND:
                cur = _STREAM_STATE.get(conv_key) or (0, 0, "", False)
                if cur[0] == last_m and cur[1] == last_t:
                    _STREAM_COND.wait(timeout=min(12.0, max(0.05, deadline - time.monotonic())))
                    cur = _STREAM_STATE.get(conv_key) or (0, 0, "", False)
                cur_m, cur_t, actor_id, flag = cur
                events_out: list[str] = []
                if cur_m > last_m:
                    last_m = cur_m
                    events_out.append(f"event: update\ndata: {json.dumps({'type': 'message'})}\n\n")
                if cur_t > last_t:
                    last_t = cur_t
                    if actor_id != self_acc_id:
                        events_out.append(
                            f"event: update\ndata: {json.dumps({'type': 'typing', 'typing': flag})}\n\n"
                        )
            if events_out:
                for chunk in events_out:
                    yield chunk
                continue
            yield ": keepalive\n\n"

    resp = Response(_gen(), mimetype="text/event-stream")
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["X-Accel-Buffering"] = "no"
    return resp


def _set_typing(conv_id: uuid.UUID, account_id: uuid.UUID, is_typing: bool) -> None:
    now = time.monotonic()
    key = (str(conv_id), str(account_id))
    with _TYPING_LOCK:
        stale = [k for k, exp in _TYPING_UNTIL.items() if exp <= now]
        for k in stale:
            _TYPING_UNTIL.pop(k, None)
        if is_typing:
            _TYPING_UNTIL[key] = now + _TYPING_TTL_SECONDS
        else:
            _TYPING_UNTIL.pop(key, None)


def _is_partner_typing(conv_id: uuid.UUID, partner: Account | None) -> bool:
    if partner is None:
        return False
    now = time.monotonic()
    key = (str(conv_id), str(partner.id))
    with _TYPING_LOCK:
        exp = _TYPING_UNTIL.get(key)
        if exp is None:
            return False
        if exp <= now:
            _TYPING_UNTIL.pop(key, None)
            return False
        return True


@messages_bp.get("/sw.js")
def notification_sw():
    """Minimal notification-only service worker (root scope, gate-protected)."""
    if not has_valid_entry_gate():
        return uniform_404()
    resp = send_from_directory(current_app.static_folder, "sw.js", mimetype="text/javascript")
    resp.headers["Cache-Control"] = "no-store"
    return resp


@messages_bp.get("/panic")
def panic_page():
    """S09 Panic screen — plain light 'Untitled note', zero product name."""
    if not has_valid_entry_gate():
        return uniform_404()
    return render_template("chat/panic.html", theme="light", color_scheme="only light")


@messages_bp.get("/settings")
@require_auth(require_trusted_device=True)
def settings_page():
    """S15 Settings page (discreet mode, notifications, disappearing messages, theme, lock)."""
    conv, partner = ensure_room_conversation(g.current_account)
    disappear = getattr(conv, "disappear_after_seconds", 0) or 0
    return render_template(
        "settings/index.html",
        account=g.current_account,
        conversation_id=str(conv.id),
        disappear_after_seconds=disappear,
    )


@messages_bp.get("/states/<string:state_name>")
@require_auth(require_trusted_device=False)
def system_state_page(state_name: str):
    """S18 System states page (revoked, key_changed, offline, unsupported)."""
    allowed = {"revoked", "key_changed", "offline", "unsupported"}
    if state_name not in allowed:
        return uniform_404()
    return render_template("states/state.html", state_name=state_name, account=g.current_account)


@messages_bp.get("/v1/conversations/current")
@require_auth(require_trusted_device=True)
def current_conversation():
    """Return room metadata, partner info, and active trusted devices for fan-out."""
    conv, partner = ensure_room_conversation(g.current_account)
    member_ids = [g.current_account.id] + ([partner.id] if partner else [])
    trusted_devices = db.session.scalars(
        select(Device).where(
            Device.account_id.in_(member_ids),
            Device.state == "trusted",
        )
    ).all()
    return jsonify(
        {
            "conversation_id": str(conv.id),
            "disappear_after_seconds": getattr(conv, "disappear_after_seconds", 0) or 0,
            "self": {
                "id": str(g.current_account.id),
                "display_name": g.current_account.display_name,
                "device_id": str(g.current_device.id),
            },
            "partner": (
                {
                    "id": str(partner.id),
                    "display_name": partner.display_name,
                    "role": partner.role,
                }
                if partner
                else None
            ),
            "trusted_devices": [
                {
                    "device_id": str(d.id),
                    "account_id": str(d.account_id),
                    "public_identity_key": _b64u_enc(d.public_identity_key),
                    "public_device_key": _b64u_enc(d.public_device_key),
                }
                for d in trusted_devices
            ],
        }
    )


@messages_bp.get("/v1/messages")
@require_auth(require_trusted_device=True)
def list_messages():
    """Fetch encrypted envelopes addressed to the caller's trusted device."""
    try:
        cursor = int(request.args.get("cursor", "0"))
    except ValueError:
        return jsonify({"error": "Invalid cursor."}), 400
    limit = min(max(int(request.args.get("limit", "100") or 100), 1), 100)

    conv, partner = _get_conv_and_partner_readonly(g.current_account)
    member = db.session.get(ConversationMember, (conv.id, g.current_account.id))
    if member is None or member.status != "active":
        return uniform_404()

    now = datetime.now(timezone.utc)
    rows = db.session.execute(
        select(MessageEnvelope, Device, Account)
        .join(Device, MessageEnvelope.sender_device_id == Device.id)
        .join(Account, Device.account_id == Account.id)
        .where(
            MessageEnvelope.conversation_id == conv.id,
            MessageEnvelope.recipient_device_id == g.current_device.id,
            MessageEnvelope.server_seq > cursor,
            (MessageEnvelope.expires_at.is_(None) | (MessageEnvelope.expires_at > now)),
        )
        .order_by(MessageEnvelope.server_seq.asc())
        .limit(limit)
    ).all()

    items = [
        {
            "id": str(env.id),
            "conversation_id": str(env.conversation_id),
            "sender_account_id": str(acc.id),
            "sender_display_name": acc.display_name,
            "sender_device_id": str(env.sender_device_id),
            "recipient_device_id": str(env.recipient_device_id),
            "ciphertext": _b64u_enc(env.ciphertext),
            "protocol_version": env.protocol_version,
            "server_seq": env.server_seq,
            "server_received_at": _as_utc(env.server_received_at).isoformat(),
            "expires_at": _as_utc(env.expires_at).isoformat() if env.expires_at else None,
            "idempotency_key": env.idempotency_key,
        }
        for env, _dev, acc in rows
    ]
    next_cursor = items[-1]["server_seq"] if items else cursor
    return jsonify(
        {
            "messages": items,
            "next_cursor": next_cursor,
            "partner_typing": _is_partner_typing(conv.id, partner),
        }
    )


@messages_bp.post("/v1/messages")
@require_auth(require_trusted_device=True)
@limiter.limit("60 per minute")
def send_message():
    """Store per-device encrypted fan-out envelopes without inspecting ciphertext."""
    data = request.get_json(silent=True) or {}
    conv_id_raw = data.get("conversation_id")
    idempotency_key = (data.get("idempotency_key") or "").strip()
    protocol_version = int(data.get("protocol_version") or 1)
    envelopes = data.get("envelopes") or []

    if not conv_id_raw or not idempotency_key or not isinstance(envelopes, list) or not envelopes:
        return jsonify({"error": "Invalid message payload."}), 400
    if len(idempotency_key) > 128 or len(envelopes) > 32:
        return jsonify({"error": "Invalid message envelope limits."}), 400

    try:
        conv_id = uuid.UUID(conv_id_raw)
    except ValueError:
        return jsonify({"error": "Invalid conversation."}), 400

    conv = db.session.get(Conversation, conv_id)
    member = db.session.get(ConversationMember, (conv_id, g.current_account.id)) if conv else None
    if conv is None or member is None or member.status != "active":
        return uniform_404()

    active_member_ids = db.session.scalars(
        select(ConversationMember.account_id).where(
            ConversationMember.conversation_id == conv.id,
            ConversationMember.status == "active",
        )
    ).all()
    valid_devices = {
        d.id: d
        for d in db.session.scalars(
            select(Device).where(
                Device.account_id.in_(active_member_ids),
                Device.state == "trusted",
            )
        ).all()
    }

    now = datetime.now(timezone.utc)
    disappear_secs = getattr(conv, "disappear_after_seconds", None)
    expires_at = (
        now + timedelta(seconds=disappear_secs)
        if isinstance(disappear_secs, int) and disappear_secs > 0
        else None
    )

    parsed_items: list[tuple[uuid.UUID, bytes]] = []
    for item in envelopes:
        try:
            rec_dev_id = uuid.UUID(item["recipient_device_id"])
            ct_bytes = _b64u_dec(item["ciphertext"])
        except Exception:
            return jsonify({"error": "Invalid envelope item."}), 400
        if rec_dev_id not in valid_devices or not ct_bytes:
            return jsonify({"error": "Recipient device is not trusted in this conversation."}), 403
        if len(ct_bytes) > 262_144:
            return jsonify({"error": "Message envelope exceeds maximum size."}), 400
        parsed_items.append((rec_dev_id, ct_bytes))

    rec_ids = [rec_id for rec_id, _ in parsed_items]
    existing_map = {
        row.recipient_device_id: row
        for row in db.session.scalars(
            select(MessageEnvelope).where(
                MessageEnvelope.sender_device_id == g.current_device.id,
                MessageEnvelope.recipient_device_id.in_(rec_ids),
                MessageEnvelope.idempotency_key == idempotency_key,
            )
        ).all()
    }

    created_seqs: list[dict] = []
    notify_devices: list[uuid.UUID] = []
    new_envs: list[MessageEnvelope] = []

    for rec_dev_id, ct_bytes in parsed_items:
        existing = existing_map.get(rec_dev_id)
        if existing is not None:
            created_seqs.append(
                {
                    "recipient_device_id": str(rec_dev_id),
                    "server_seq": existing.server_seq,
                    "server_received_at": _as_utc(existing.server_received_at).isoformat(),
                }
            )
            continue

        env = MessageEnvelope(
            conversation_id=conv.id,
            sender_device_id=g.current_device.id,
            recipient_device_id=rec_dev_id,
            ciphertext=ct_bytes,
            protocol_version=protocol_version,
            server_received_at=now,
            expires_at=expires_at,
            idempotency_key=idempotency_key,
        )
        new_envs.append(env)
        notify_devices.append(rec_dev_id)

    if new_envs:
        db.session.add_all(new_envs)
    db.session.commit()
    for env in new_envs:
        created_seqs.append(
            {
                "recipient_device_id": str(env.recipient_device_id),
                "server_seq": env.server_seq,
                "server_received_at": _as_utc(env.server_received_at).isoformat(),
            }
        )
    _set_typing(conv.id, g.current_account.id, False)
    _signal_conv(conv.id, "message", g.current_account.id, False)

    for rec_dev_id in notify_devices:
        socketio.emit(
            "message.new",
            {"conversation_id": str(conv.id)},
            namespace="/v1/realtime",
            to=f"device:{rec_dev_id}",
        )

    return jsonify({"ok": True, "envelopes": created_seqs}), 201


@messages_bp.post("/v1/receipts")
@require_auth(require_trusted_device=True)
@limiter.limit("60 per minute")
def send_receipt():
    """Relay a content-free delivery/read receipt signal to the partner's devices."""
    data = request.get_json(silent=True) or {}
    kind = data.get("kind")
    idempotency_key = (data.get("idempotency_key") or "").strip()
    if kind not in ("delivered", "read") or not idempotency_key:
        return jsonify({"error": "Invalid receipt payload."}), 400

    conv, partner = ensure_room_conversation(g.current_account)
    if partner is None:
        return jsonify({"ok": True}), 200

    partner_devices = db.session.scalars(
        select(Device).where(Device.account_id == partner.id, Device.state == "trusted")
    ).all()
    for dev in partner_devices:
        socketio.emit(
            "receipt.new",
            {
                "conversation_id": str(conv.id),
                "idempotency_key": idempotency_key,
                "kind": kind,
            },
            namespace="/v1/realtime",
            to=f"device:{dev.id}",
        )
    return jsonify({"ok": True}), 200


@messages_bp.post("/v1/conversations/<uuid:conv_id>/disappearing")
@require_auth(require_trusted_device=True)
def set_disappearing_messages(conv_id: uuid.UUID):
    """Set FR-16 disappearing messages timer (Off, 1 hour, 1 day, 7 days)."""
    data = request.get_json(silent=True) or {}
    secs = data.get("disappear_after_seconds")
    if secs not in (0, 3600, 86400, 604800):
        return jsonify({"error": "Invalid disappearing timer value."}), 400

    conv = db.session.get(Conversation, conv_id)
    member = db.session.get(ConversationMember, (conv_id, g.current_account.id)) if conv else None
    if conv is None or member is None or member.status != "active":
        return uniform_404()

    conv.disappear_after_seconds = secs
    from app.security.audit import log_audit_event

    log_audit_event(
        "disappearing_updated",
        "success",
        actor_account_id=g.current_account.id,
        meta={"seconds": secs},
    )
    db.session.commit()
    return jsonify({"ok": True, "disappear_after_seconds": secs}), 200


@messages_bp.post("/v1/typing")
@require_auth(require_trusted_device=True)
@limiter.limit("120 per minute")
def set_typing_status():
    """Relay ephemeral content-free typing indicator for active conversation members."""
    data = request.get_json(silent=True) or {}
    conv_id_raw = data.get("conversation_id")
    if not conv_id_raw:
        return jsonify({"error": "Invalid typing payload."}), 400
    try:
        conv_id = uuid.UUID(conv_id_raw)
    except ValueError:
        return jsonify({"error": "Invalid conversation."}), 400

    member = db.session.get(ConversationMember, (conv_id, g.current_account.id))
    if member is None or member.status != "active":
        return uniform_404()

    is_typing = bool(data.get("typing", True))
    _set_typing(conv_id, g.current_account.id, is_typing)
    _signal_conv(conv_id, "typing", g.current_account.id, is_typing)

    conv, partner = _get_conv_and_partner_readonly(g.current_account)
    if partner is not None and conv.id == conv_id:
        partner_devices = db.session.scalars(
            select(Device).where(Device.account_id == partner.id, Device.state == "trusted")
        ).all()
        for dev in partner_devices:
            socketio.emit(
                "typing.update",
                {"conversation_id": str(conv.id), "typing": is_typing},
                namespace="/v1/realtime",
                to=f"device:{dev.id}",
            )
    return jsonify({"ok": True}), 200


@messages_bp.post("/v1/messages/delete")
@require_auth(require_trusted_device=True)
@limiter.limit("60 per minute")
def delete_message_envelopes():
    """Delete sender's own encrypted message envelopes from server relay (never received ones)."""
    data = request.get_json(silent=True) or {}
    conv_id_raw = data.get("conversation_id")
    raw_keys = data.get("idempotency_keys")
    single_key = (data.get("idempotency_key") or "").strip()
    if isinstance(raw_keys, list):
        keys = [str(k).strip() for k in raw_keys if str(k).strip()][:100]
    elif single_key:
        keys = [single_key]
    else:
        keys = []

    if not conv_id_raw or not keys:
        return jsonify({"error": "Invalid delete request."}), 400
    try:
        conv_id = uuid.UUID(conv_id_raw)
    except ValueError:
        return jsonify({"error": "Invalid conversation."}), 400

    member = db.session.get(ConversationMember, (conv_id, g.current_account.id))
    if member is None or member.status != "active":
        return uniform_404()

    own_device_ids = db.session.scalars(
        select(Device.id).where(Device.account_id == g.current_account.id)
    ).all()
    if not own_device_ids:
        return jsonify({"ok": True, "deleted": 0}), 200

    res = db.session.execute(
        delete(MessageEnvelope).where(
            MessageEnvelope.conversation_id == conv_id,
            MessageEnvelope.idempotency_key.in_(keys),
            MessageEnvelope.sender_device_id.in_(own_device_ids),
        )
    )
    db.session.commit()
    return jsonify({"ok": True, "deleted": res.rowcount or 0}), 200


@messages_bp.post("/v1/messages/clear")
@require_auth(require_trusted_device=True)
@limiter.limit("20 per 5 minutes")
def clear_chat_history():
    """Clear caller's inbox envelopes, own uploaded media, and vault backup for last_1d, last_2d, or all."""
    from app.attachments.routes import _unlink_blob_safely
    from app.security.audit import log_audit_event

    data = request.get_json(silent=True) or {}
    conv_id_raw = data.get("conversation_id")
    scope = (data.get("scope") or "").strip()
    if not conv_id_raw or scope not in ("last_1d", "last_2d", "all"):
        return jsonify({"error": "Invalid clear request."}), 400
    try:
        conv_id = uuid.UUID(conv_id_raw)
    except ValueError:
        return jsonify({"error": "Invalid conversation."}), 400

    member = db.session.get(ConversationMember, (conv_id, g.current_account.id))
    if member is None or member.status != "active":
        return uniform_404()

    now = datetime.now(timezone.utc)
    cutoff = None
    if scope == "last_1d":
        cutoff = now - timedelta(days=1)
    elif scope == "last_2d":
        cutoff = now - timedelta(days=2)

    own_device_ids = db.session.scalars(
        select(Device.id).where(Device.account_id == g.current_account.id)
    ).all()

    env_deleted = 0
    att_deleted = 0
    if own_device_ids:
        env_q = delete(MessageEnvelope).where(
            MessageEnvelope.conversation_id == conv_id,
            MessageEnvelope.recipient_device_id.in_(own_device_ids),
        )
        if cutoff is not None:
            env_q = env_q.where(MessageEnvelope.server_received_at >= cutoff)
        env_deleted = db.session.execute(env_q).rowcount or 0

        att_stmt = select(Attachment).where(
            Attachment.conversation_id == conv_id,
            Attachment.uploader_device_id.in_(own_device_ids),
        )
        if cutoff is not None:
            att_stmt = att_stmt.where(Attachment.created_at >= cutoff)
        atts = db.session.scalars(att_stmt).all()
        for att_row in atts:
            _unlink_blob_safely(att_row.storage_key)
            db.session.delete(att_row)
        att_deleted = len(atts)

    if scope == "all":
        db.session.execute(
            delete(BackupVersion).where(
                BackupVersion.account_id == g.current_account.id,
                BackupVersion.kind == "vault",
            )
        )

    log_audit_event(
        "chat_cleared",
        "success",
        actor_account_id=g.current_account.id,
        meta={"scope": scope, "envelopes": env_deleted, "attachments": att_deleted},
    )
    db.session.commit()
    return jsonify(
        {
            "ok": True,
            "scope": scope,
            "envelopes_deleted": env_deleted,
            "attachments_deleted": att_deleted,
        }
    ), 200
