"""Phase 7 calling routes: TURN credentials, call lifecycle metadata, and ephemeral signaling."""

from __future__ import annotations

import base64
import hmac
import http.client
import json
import secrets
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Any

from flask import Blueprint, current_app, g, jsonify, request
from sqlalchemy import select

from app.extensions import db, limiter, socketio
from app.messages.routes import ensure_room_conversation, signal_call_event
from app.models.account import Account
from app.models.device import Device
from app.models.messaging import CallSession, ConversationMember
from app.security.audit import log_audit_event
from app.security.decorators import require_auth
from app.security.errors import uniform_404

calls_bp = Blueprint("calls", __name__)

_RING_TIMEOUT_SECONDS = 60
_SIGNAL_TTL_SECONDS = 120.0
_ALLOWED_CALL_KINDS = frozenset({"audio", "video"})
_ALLOWED_SIGNAL_KINDS = frozenset({"offer", "answer", "ice", "renegotiate", "media_state", "ringing"})
_ALLOWED_END_REASONS = frozenset({"ended", "declined", "missed", "failed"})

# ponytail: in-process ephemeral signaling buffer (single-worker Waitress; multi-worker uses Redis).
# Stores transient offer/answer/ICE only in RAM with short TTL; never persisted to DB or logs.
_CALL_SIG_LOCK = threading.Lock()
_CALL_SIG_SEQ = 0
_CALL_SIGNALS: dict[str, deque[tuple[int, float, str, str | None, dict[str, Any]]]] = {}
_CALL_LAST_ACTIVITY: dict[str, float] = {}


def _touch_call_activity(call_id: uuid.UUID) -> None:
    with _CALL_SIG_LOCK:
        _CALL_LAST_ACTIVITY[str(call_id)] = time.monotonic()


def _as_utc(dt: datetime) -> datetime:
    return dt.astimezone(timezone.utc) if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def _prune_signals_locked(now_mono: float) -> None:
    cutoff = now_mono - _SIGNAL_TTL_SECONDS
    for cid in list(_CALL_SIGNALS.keys()):
        q = _CALL_SIGNALS[cid]
        while q and q[0][1] < cutoff:
            q.popleft()
        if not q:
            _CALL_SIGNALS.pop(cid, None)


def _push_signal(
    call_id: uuid.UUID,
    target_account_id: uuid.UUID,
    target_device_id: uuid.UUID | None,
    payload: dict[str, Any],
) -> int:
    global _CALL_SIG_SEQ
    now_mono = time.monotonic()
    cid = str(call_id)
    with _CALL_SIG_LOCK:
        _prune_signals_locked(now_mono)
        _CALL_SIG_SEQ += 1
        seq = _CALL_SIG_SEQ
        q = _CALL_SIGNALS.setdefault(cid, deque(maxlen=128))
        q.append(
            (
                seq,
                now_mono,
                str(target_account_id),
                str(target_device_id) if target_device_id else None,
                payload,
            )
        )
        return seq


def _collect_signals_for_device(
    call_id: uuid.UUID,
    account_id: uuid.UUID,
    device_id: uuid.UUID,
    after_seq: int,
) -> tuple[list[dict[str, Any]], int]:
    now_mono = time.monotonic()
    cid = str(call_id)
    acc_str = str(account_id)
    dev_str = str(device_id)
    out: list[dict[str, Any]] = []
    max_seq = after_seq
    with _CALL_SIG_LOCK:
        _prune_signals_locked(now_mono)
        q = _CALL_SIGNALS.get(cid)
        if not q:
            return out, max_seq
        for seq, _ts, tgt_acc, tgt_dev, payload in q:
            if seq <= after_seq:
                continue
            if tgt_acc != acc_str:
                continue
            if tgt_dev is not None and tgt_dev != dev_str:
                continue
            out.append({"seq": seq, **payload})
            if seq > max_seq:
                max_seq = seq
    return out, max_seq


def _clear_signals(call_id: uuid.UUID) -> None:
    with _CALL_SIG_LOCK:
        cid = str(call_id)
        _CALL_SIGNALS.pop(cid, None)
        _CALL_LAST_ACTIVITY.pop(cid, None)


def _clean_env_val(raw: str | None) -> str:
    return (raw or "").strip().strip('"').strip("'").strip()


def _parse_turn_urls(cfg: dict[str, Any]) -> list[str]:
    raw_multi = (cfg.get("TURN_URLS") or "").strip()
    raw_single = (cfg.get("TURN_URL") or "").strip()
    items = []
    for chunk in (raw_multi + "," + raw_single).replace("\n", ",").split(","):
        u = chunk.strip().strip("[]").strip().strip('"').strip("'").strip()
        if u and u.startswith(("turn:", "turns:")) and not any(ch.isspace() for ch in u):
            items.append(u)
    return list(dict.fromkeys(items))


def _fetch_cloudflare_turn(key_id: str, api_token: str, ttl: int) -> list[dict[str, Any]]:
    """Fetch short-lived TURN ICE servers from Cloudflare Calls API via stdlib HTTPS."""
    conn = http.client.HTTPSConnection("rtc.live.cloudflare.com", timeout=5)
    try:
        body = json.dumps({"ttl": ttl})
        headers = {
            "Authorization": f"Bearer {api_token}",
            "Content-Type": "application/json",
        }
        conn.request(
            "POST",
            f"/v1/turn/keys/{key_id}/credentials/generate-ice-servers",
            body=body,
            headers=headers,
        )
        resp = conn.getresponse()
        raw = resp.read()
        if resp.status not in (200, 201):
            return []
        parsed = json.loads(raw.decode("utf-8"))
        servers = parsed.get("iceServers")
        if isinstance(servers, dict):
            servers = [servers]
        if not isinstance(servers, list):
            return []
        cleaned: list[dict[str, Any]] = []
        for entry in servers:
            if not isinstance(entry, dict):
                continue
            urls = entry.get("urls")
            if isinstance(urls, str):
                urls = [urls]
            if not isinstance(urls, list):
                continue
            valid_urls = [u for u in urls if isinstance(u, str) and u.startswith(("turn:", "turns:", "stun:"))]
            if valid_urls:
                item: dict[str, Any] = {"urls": valid_urls}
                if entry.get("username"):
                    item["username"] = str(entry["username"])
                if entry.get("credential"):
                    item["credential"] = str(entry["credential"])
                cleaned.append(item)
        return cleaned
    except Exception:
        return []
    finally:
        conn.close()


def _build_ice_config(ttl: int = 300) -> dict[str, Any]:
    cfg = current_app.config
    ice_servers: list[dict[str, Any]] = []
    has_turn = False

    cf_key_id = _clean_env_val(cfg.get("CF_TURN_KEY_ID"))
    cf_token = _clean_env_val(cfg.get("CF_TURN_API_TOKEN"))
    if cf_key_id and cf_token:
        cf_servers = _fetch_cloudflare_turn(cf_key_id, cf_token, ttl)
        if cf_servers:
            ice_servers.extend(cf_servers)
            has_turn = any(
                any(u.startswith(("turn:", "turns:")) for u in s.get("urls", []))
                for s in cf_servers
            )

    turn_urls = _parse_turn_urls(cfg)
    shared_secret = _clean_env_val(cfg.get("TURN_SHARED_SECRET"))
    if turn_urls and shared_secret:
        expiry = int(time.time()) + ttl
        username = f"{expiry}:{secrets.token_hex(8)}"
        sig = hmac.new(
            shared_secret.encode("utf-8"),
            username.encode("utf-8"),
            "sha1",
        ).digest()
        credential = base64.b64encode(sig).decode("ascii")
        ice_servers.append(
            {"urls": turn_urls, "username": username, "credential": credential}
        )
        has_turn = True
    elif turn_urls:
        static_user = _clean_env_val(cfg.get("TURN_USERNAME"))
        static_cred = _clean_env_val(cfg.get("TURN_CREDENTIAL"))
        if static_user and static_cred:
            ice_servers.append(
                {
                    "urls": turn_urls,
                    "username": static_user,
                    "credential": static_cred,
                }
            )
            has_turn = True

    policy = _clean_env_val(cfg.get("CALL_ICE_POLICY") or "auto").lower()
    if policy == "relay":
        relay_only = True
    elif policy == "all":
        relay_only = False
    else:
        relay_only = has_turn

    if not relay_only and not any(
        any(str(u).startswith("stun:") for u in (s.get("urls") or []))
        for s in ice_servers
    ):
        ice_servers.append({"urls": ["stun:stun.l.google.com:19302"]})

    return {
        "ice_servers": ice_servers,
        "relay_only": relay_only,
        "has_turn": has_turn,
        "ttl": ttl,
    }


def _require_conv_and_partner():
    conv, partner = ensure_room_conversation(g.current_account)
    member = db.session.get(ConversationMember, (conv.id, g.current_account.id))
    if member is None or member.status != "active":
        return None, None
    return conv, partner


def _expire_stale_ringing(conv_id: uuid.UUID, now: datetime) -> None:
    ring_cutoff = now - timedelta(seconds=_RING_TIMEOUT_SECONDS)
    active_cutoff = now - timedelta(hours=2)
    stale_ring = db.session.scalars(
        select(CallSession).where(
            CallSession.conversation_id == conv_id,
            CallSession.outcome == "ringing",
            CallSession.started_at < ring_cutoff,
        )
    ).all()
    for row in stale_ring:
        row.outcome = "missed"
        row.ended_at = now
        _clear_signals(row.id)
    stale_active = db.session.scalars(
        select(CallSession).where(
            CallSession.conversation_id == conv_id,
            CallSession.outcome == "active",
        )
    ).all()
    now_mono = time.monotonic()
    with _CALL_SIG_LOCK:
        active_last_seen = {str(r.id): _CALL_LAST_ACTIVITY.get(str(r.id)) for r in stale_active}
    closed_any_active = False
    for row in stale_active:
        seen_mono = active_last_seen.get(str(row.id))
        is_idle_dead = seen_mono is not None and (now_mono - seen_mono) > 30.0
        is_ancient = row.started_at < active_cutoff
        if is_idle_dead or is_ancient:
            row.outcome = "ended"
            row.ended_at = now
            _clear_signals(row.id)
            closed_any_active = True
    if stale_ring or closed_any_active:
        db.session.commit()


def _emit_socket_call(account_id: uuid.UUID, device_id: uuid.UUID | None, payload: dict[str, Any]) -> None:
    if device_id is not None:
        socketio.emit("call.signal", payload, namespace="/v1/realtime", to=f"device:{device_id}")
        return
    devs = db.session.scalars(
        select(Device.id).where(Device.account_id == account_id, Device.state == "trusted")
    ).all()
    for did in devs:
        socketio.emit("call.signal", payload, namespace="/v1/realtime", to=f"device:{did}")


def _call_duration_seconds(call: CallSession) -> int:
    if call.answered_at is None or call.ended_at is None:
        return 0
    return max(0, int((_as_utc(call.ended_at) - _as_utc(call.answered_at)).total_seconds()))


def _serialize_call(call: CallSession) -> dict[str, Any]:
    return {
        "call_id": str(call.id),
        "conversation_id": str(call.conversation_id),
        "caller_account_id": str(call.caller_account_id),
        "caller_device_id": str(call.caller_device_id),
        "callee_device_id": str(call.callee_device_id) if call.callee_device_id else None,
        "call_kind": call.call_kind,
        "outcome": call.outcome,
        "duration_seconds": _call_duration_seconds(call),
        "started_at": _as_utc(call.started_at).isoformat(),
        "answered_at": _as_utc(call.answered_at).isoformat() if call.answered_at else None,
        "ended_at": _as_utc(call.ended_at).isoformat() if call.ended_at else None,
    }


@calls_bp.post("/v1/calls/turn-credentials")
@require_auth(require_trusted_device=True)
@limiter.limit("30 per 5 minutes")
def turn_credentials():
    """Issue short-lived ICE/TURN configuration for the current conversation member."""
    conv, _partner = _require_conv_and_partner()
    if conv is None:
        return uniform_404()
    return jsonify(_build_ice_config(ttl=300)), 200


@calls_bp.post("/v1/calls/invite")
@require_auth(require_trusted_device=True)
@limiter.limit("20 per 5 minutes")
def invite_call():
    """Start a quiet two-person call invitation; no SDP/ICE/IP stored."""
    conv, partner = _require_conv_and_partner()
    if conv is None:
        return uniform_404()
    if partner is None:
        return jsonify({"error": "No approved partner is in this room yet."}), 409

    data = request.get_json(silent=True) or {}
    call_kind = str(data.get("call_kind") or "audio").strip().lower()
    if call_kind not in _ALLOWED_CALL_KINDS:
        return jsonify({"error": "Invalid call kind."}), 400

    signed_fp = data.get("signed_fingerprint")
    if signed_fp is not None:
        if not isinstance(signed_fp, dict) or len(json.dumps(signed_fp)) > 1024:
            return jsonify({"error": "Invalid fingerprint payload."}), 400

    now = datetime.now(timezone.utc)
    _expire_stale_ringing(conv.id, now)

    live_call = db.session.scalar(
        select(CallSession).where(
            CallSession.conversation_id == conv.id,
            CallSession.outcome.in_(("ringing", "active")),
        )
    )
    if live_call is not None:
        same_device_active = (
            live_call.outcome == "active"
            and g.current_device.id in (live_call.caller_device_id, live_call.callee_device_id)
        )
        if same_device_active:
            live_call.outcome = "ended"
            live_call.ended_at = now
            _clear_signals(live_call.id)
            db.session.commit()
        else:
            return jsonify({"error": "Another call is already in progress."}), 409

    call = CallSession(
        conversation_id=conv.id,
        caller_account_id=g.current_account.id,
        caller_device_id=g.current_device.id,
        call_kind=call_kind,
        outcome="ringing",
        started_at=now,
    )
    db.session.add(call)
    db.session.flush()
    log_audit_event(
        "call_invited",
        "success",
        actor_account_id=g.current_account.id,
        meta={"call_id": str(call.id), "call_kind": call_kind},
    )
    db.session.commit()

    sig_payload: dict[str, Any] = {
        "kind": "invite",
        "call_id": str(call.id),
        "call_kind": call_kind,
        "caller_account_id": str(g.current_account.id),
        "caller_device_id": str(g.current_device.id),
    }
    if signed_fp is not None:
        sig_payload["signed_fingerprint"] = signed_fp

    _push_signal(call.id, partner.id, None, sig_payload)
    _touch_call_activity(call.id)
    signal_call_event(conv.id, g.current_account.id, call.id)
    _emit_socket_call(partner.id, None, sig_payload)

    return jsonify(_serialize_call(call)), 201


@calls_bp.post("/v1/calls/<uuid:call_id>/accept")
@require_auth(require_trusted_device=True)
def accept_call(call_id: uuid.UUID):
    """Accept an incoming call invitation on the callee's trusted device."""
    conv, _partner = _require_conv_and_partner()
    if conv is None:
        return uniform_404()

    call = db.session.get(CallSession, call_id)
    if call is None or call.conversation_id != conv.id:
        return uniform_404()
    if call.caller_account_id == g.current_account.id:
        return jsonify({"error": "Caller cannot accept own invitation."}), 400

    now = datetime.now(timezone.utc)
    if call.outcome != "ringing":
        return jsonify({"error": "Call invitation is no longer active."}), 409
    if _as_utc(call.started_at) + timedelta(seconds=_RING_TIMEOUT_SECONDS) < now:
        call.outcome = "missed"
        call.ended_at = now
        db.session.commit()
        return jsonify({"error": "Call invitation expired."}), 409

    data = request.get_json(silent=True) or {}
    signed_fp = data.get("signed_fingerprint")
    if signed_fp is not None:
        if not isinstance(signed_fp, dict) or len(json.dumps(signed_fp)) > 1024:
            return jsonify({"error": "Invalid fingerprint payload."}), 400

    call.outcome = "active"
    call.callee_device_id = g.current_device.id
    call.answered_at = now
    log_audit_event(
        "call_accepted",
        "success",
        actor_account_id=g.current_account.id,
        meta={"call_id": str(call.id)},
    )
    db.session.commit()

    sig_payload: dict[str, Any] = {
        "kind": "accept",
        "call_id": str(call.id),
        "callee_account_id": str(g.current_account.id),
        "callee_device_id": str(g.current_device.id),
    }
    if signed_fp is not None:
        sig_payload["signed_fingerprint"] = signed_fp

    _push_signal(call.id, call.caller_account_id, call.caller_device_id, sig_payload)
    _touch_call_activity(call.id)
    signal_call_event(conv.id, g.current_account.id, call.id)
    _emit_socket_call(call.caller_account_id, call.caller_device_id, sig_payload)

    return jsonify(_serialize_call(call)), 200


@calls_bp.post("/v1/calls/<uuid:call_id>/signal")
@require_auth(require_trusted_device=True)
@limiter.limit("120 per minute")
def relay_call_signal(call_id: uuid.UUID):
    """Relay transient WebRTC SDP offer/answer/ICE or media state without storing it."""
    conv, partner = _require_conv_and_partner()
    if conv is None:
        return uniform_404()
    if partner is None:
        return jsonify({"error": "No partner in conversation."}), 409

    call = db.session.get(CallSession, call_id)
    if call is None or call.conversation_id != conv.id:
        return uniform_404()
    if call.outcome not in ("ringing", "active"):
        return jsonify({"error": "Call has already ended."}), 409

    data = request.get_json(silent=True) or {}
    kind = str(data.get("kind") or "").strip().lower()
    if kind not in _ALLOWED_SIGNAL_KINDS:
        return jsonify({"error": "Unsupported signal kind."}), 400
    payload = data.get("payload")
    if not isinstance(payload, dict) or len(json.dumps(payload)) > 40_000:
        return jsonify({"error": "Invalid or oversized signal payload."}), 400

    # Restrict signaling between the two participating devices once answered.
    is_caller = g.current_account.id == call.caller_account_id
    if is_caller and g.current_device.id != call.caller_device_id:
        return jsonify({"error": "Call belongs to another device."}), 409
    if (not is_caller) and call.callee_device_id is not None and g.current_device.id != call.callee_device_id:
        return jsonify({"error": "Call was answered on another device."}), 409

    target_dev_id = call.callee_device_id if is_caller else call.caller_device_id
    sig_event = {
        "kind": kind,
        "call_id": str(call.id),
        "from_account_id": str(g.current_account.id),
        "from_device_id": str(g.current_device.id),
        "payload": payload,
    }
    seq = _push_signal(call.id, partner.id, target_dev_id, sig_event)
    _touch_call_activity(call.id)
    signal_call_event(conv.id, g.current_account.id, call.id)
    _emit_socket_call(partner.id, target_dev_id, {"seq": seq, **sig_event})
    return jsonify({"ok": True, "seq": seq}), 200


@calls_bp.post("/v1/calls/<uuid:call_id>/end")
@require_auth(require_trusted_device=True)
def end_call(call_id: uuid.UUID):
    """End, decline, or cancel a call and purge ephemeral signaling state."""
    conv, partner = _require_conv_and_partner()
    if conv is None:
        return uniform_404()

    call = db.session.get(CallSession, call_id)
    if call is None or call.conversation_id != conv.id:
        return uniform_404()

    data = request.get_json(silent=True) or {}
    raw_reason = str(data.get("reason") or "ended").strip().lower()
    if raw_reason not in _ALLOWED_END_REASONS:
        raw_reason = "ended"

    now = datetime.now(timezone.utc)
    if call.outcome in ("ringing", "active"):
        if call.outcome == "ringing" and raw_reason == "ended":
            final_outcome = "missed" if g.current_account.id == call.caller_account_id else "declined"
        else:
            final_outcome = raw_reason
        call.outcome = final_outcome
        call.ended_at = now
        log_audit_event(
            "call_ended",
            "success",
            actor_account_id=g.current_account.id,
            meta={"call_id": str(call.id), "outcome": final_outcome},
        )
        db.session.commit()
    else:
        final_outcome = call.outcome

    _clear_signals(call.id)
    if partner is not None:
        end_event = {
            "kind": "end",
            "call_id": str(call.id),
            "outcome": final_outcome,
            "by_account_id": str(g.current_account.id),
            "duration_seconds": _call_duration_seconds(call),
            "started_at": _as_utc(call.started_at).isoformat(),
            "answered_at": _as_utc(call.answered_at).isoformat() if call.answered_at else None,
            "ended_at": _as_utc(call.ended_at).isoformat() if call.ended_at else None,
        }
        _push_signal(call.id, partner.id, None, end_event)
        signal_call_event(conv.id, g.current_account.id, call.id)
        _emit_socket_call(partner.id, None, end_event)

    return jsonify(_serialize_call(call)), 200


@calls_bp.get("/v1/calls/history")
@require_auth(require_trusted_device=True)
def call_history():
    """Return newest-first call metadata history (who called, kind, duration, timestamps)."""
    conv, _partner = _require_conv_and_partner()
    if conv is None:
        return uniform_404()

    now = datetime.now(timezone.utc)
    _expire_stale_ringing(conv.id, now)

    limit = min(max(int(request.args.get("limit", "50") or 50), 1), 100)
    rows = db.session.scalars(
        select(CallSession)
        .where(CallSession.conversation_id == conv.id)
        .order_by(CallSession.started_at.desc())
        .limit(limit)
    ).all()

    account_ids = {r.caller_account_id for r in rows}
    names_by_id: dict[uuid.UUID, str] = {}
    if account_ids:
        for acc in db.session.scalars(select(Account).where(Account.id.in_(account_ids))).all():
            names_by_id[acc.id] = acc.display_name

    items = []
    for row in rows:
        item = _serialize_call(row)
        item["direction"] = "outgoing" if row.caller_account_id == g.current_account.id else "incoming"
        item["caller_display_name"] = names_by_id.get(row.caller_account_id, "Account")
        items.append(item)

    return jsonify({"calls": items}), 200


@calls_bp.get("/v1/calls/pending")
@require_auth(require_trusted_device=True, touch_idle=False)
def pending_call_state():
    """Return current live/recent call metadata and pending signals for this device."""
    conv, _partner = _require_conv_and_partner()
    if conv is None:
        return uniform_404()

    try:
        after = int(request.args.get("after", "0"))
    except ValueError:
        return jsonify({"error": "Invalid cursor."}), 400

    now = datetime.now(timezone.utc)
    _expire_stale_ringing(conv.id, now)

    call = db.session.scalar(
        select(CallSession)
        .where(CallSession.conversation_id == conv.id)
        .order_by(CallSession.started_at.desc())
        .limit(1)
    )
    if call is None:
        return jsonify({"call": None, "signals": [], "next_seq": after}), 200

    is_recent_ended = (
        call.ended_at is not None and (_as_utc(now) - _as_utc(call.ended_at)).total_seconds() <= 15.0
    )
    if call.outcome not in ("ringing", "active") and not is_recent_ended:
        return jsonify({"call": None, "signals": [], "next_seq": after}), 200

    if call.outcome in ("ringing", "active"):
        _touch_call_activity(call.id)
    signals, next_seq = _collect_signals_for_device(
        call.id, g.current_account.id, g.current_device.id, after
    )
    return jsonify(
        {
            "call": _serialize_call(call),
            "signals": signals,
            "next_seq": next_seq,
        }
    ), 200
