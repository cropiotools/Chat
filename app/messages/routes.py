"""E2EE ciphertext relay, conversation membership, and Phase 2 screen routes."""

from __future__ import annotations

import base64
import json
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from flask import Blueprint, Response, current_app, g, jsonify, make_response, render_template, request, send_from_directory, stream_with_context
from sqlalchemy import delete, func, select

from app.extensions import db, limiter, socketio
from app.models.account import Account, AccountVault, LastSeenLog
from app.models.device import Device
from app.models.messaging import Attachment, BackupVersion, Conversation, ConversationMember, MessageEnvelope
from app.security.decorators import require_auth
from app.security.entry_gate import has_valid_entry_gate
from app.security.session_auth import load_active_session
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
@require_auth(require_trusted_device=False, allow_locked=True)
def lock_page():
    """S08 Lock screen — zero product name, zero person names, zero chat text."""
    if g.current_session.locked_at is None:
        g.current_session.locked_at = datetime.now(timezone.utc)
        db.session.commit()
    has_vault = db.session.get(AccountVault, g.current_account.id) is not None
    return render_template("chat/lock.html", has_vault=has_vault)


@dataclass
class _ConvStreamState:
    msg_seq: int = 0
    typing_seq: int = 0
    typing_actor_id: str = ""
    typing_flag: bool = False
    receipt_seq: int = 0
    receipt_actor_id: str = ""
    receipt_delivered_seq: int = 0
    receipt_read_seq: int = 0
    presence_seq: int = 0
    presence_actor_id: str = ""
    call_seq: int = 0
    call_actor_id: str = ""
    call_id: str = ""


_TYPING_LOCK = threading.Lock()
_TYPING_UNTIL: dict[tuple[str, str], float] = {}
_TYPING_TTL_SECONDS = 5.0

_PRESENCE_TTL_SECONDS = 15.0
_PRESENCE_STREAM_GRACE_SECONDS = 5.0
_ACTIVE_STREAM_IDS: dict[tuple[str, str], dict[str, set[str]]] = {}
_DEVICE_PRESENCE_UNTIL: dict[tuple[str, str, str], float] = {}
_DEVICE_PRESENCE_EXP_UTC: dict[tuple[str, str, str], datetime] = {}
_ACCOUNT_LAST_SEEN: dict[str, datetime] = {}
_ACCOUNT_SHOW_LAST_SEEN: dict[str, bool] = {}

_STREAM_LOCK = threading.Lock()
_STREAM_COND = threading.Condition(_STREAM_LOCK)
_STREAM_STATE: dict[str, _ConvStreamState] = {}


def _record_account_last_seen(account: Account, *, force: bool = False) -> bool:
    """Update cached and persisted last_seen_at (throttled to 30s unless forced)."""
    now = datetime.now(timezone.utc)
    acc_key = str(account.id)
    show_flag = bool(getattr(account, "show_last_seen", True))
    with _STREAM_COND:
        prev_mem = _ACCOUNT_LAST_SEEN.get(acc_key)
        if prev_mem is None or now > prev_mem:
            _ACCOUNT_LAST_SEEN[acc_key] = now
        _ACCOUNT_SHOW_LAST_SEEN[acc_key] = show_flag
    prev_db = _as_utc(account.last_seen_at) if getattr(account, "last_seen_at", None) else None
    if force or prev_db is None or (now - prev_db) >= timedelta(seconds=30):
        account.last_seen_at = now
        return True
    return False


def _sync_partner_last_seen_cache(partner: Account | None) -> None:
    if partner is None:
        return
    p_key = str(partner.id)
    p_db = _as_utc(partner.last_seen_at) if getattr(partner, "last_seen_at", None) else None
    if p_db is None:
        with _STREAM_COND:
            has_mem = _ACCOUNT_LAST_SEEN.get(p_key) is not None
        if not has_mem:
            from app.models.security import Session

            sess_ts = db.session.scalar(
                select(func.max(Session.last_seen_at)).where(Session.account_id == partner.id)
            )
            if sess_ts is not None:
                p_db = _as_utc(sess_ts)
    p_show = bool(getattr(partner, "show_last_seen", True))
    with _STREAM_COND:
        _ACCOUNT_SHOW_LAST_SEEN[p_key] = p_show
        if p_db is not None:
            prev_mem = _ACCOUNT_LAST_SEEN.get(p_key)
            if prev_mem is None or p_db > prev_mem:
                _ACCOUNT_LAST_SEEN[p_key] = p_db


def _visible_last_seen_iso(viewer: Account | None, partner: Account | None) -> str | None:
    """Return partner last_seen ISO timestamp only when both accounts allow sharing last seen."""
    if viewer is None or partner is None:
        return None
    v_show = bool(getattr(viewer, "show_last_seen", True))
    p_show = bool(getattr(partner, "show_last_seen", True))
    _sync_partner_last_seen_cache(partner)
    with _STREAM_COND:
        _ACCOUNT_SHOW_LAST_SEEN[str(viewer.id)] = v_show
        best = _ACCOUNT_LAST_SEEN.get(str(partner.id))
    if not (v_show and p_show) or best is None:
        return None
    return best.isoformat()


def purge_expired_last_seen_logs(now: datetime | None = None) -> int:
    """Delete last-seen visit logs older than 24 hours."""
    cutoff = (now or datetime.now(timezone.utc)) - timedelta(hours=24)
    res = db.session.execute(
        delete(LastSeenLog).where(
            func.coalesce(LastSeenLog.offline_at, LastSeenLog.online_at) < cutoff
        )
    )
    return int(res.rowcount or 0)


def _close_stale_open_last_seen_logs(
    account_id: uuid.UUID,
    now: datetime,
    *,
    fallback_close: datetime | None = None,
) -> int:
    """Close any orphaned open LastSeenLog rows using the best known offline timestamp."""
    open_rows = db.session.scalars(
        select(LastSeenLog)
        .where(LastSeenLog.account_id == account_id, LastSeenLog.offline_at.is_(None))
        .order_by(LastSeenLog.online_at.desc())
    ).all()
    if not open_rows:
        return 0
    if fallback_close is None:
        acc = db.session.get(Account, account_id)
        if acc is not None and acc.last_seen_at is not None:
            fallback_close = min(now, _as_utc(acc.last_seen_at))
    for row in open_rows:
        on_utc = _as_utc(row.online_at)
        close_at = fallback_close if fallback_close is not None else on_utc
        row.offline_at = max(on_utc, min(now, close_at))
    return len(open_rows)


def _write_last_seen_visit_log(
    account_id: uuid.UUID,
    is_online: bool,
    at_time: datetime | None = None,
    *,
    close_only: bool = False,
) -> None:
    """Record online/offline visit boundaries cleanly outside _STREAM_COND."""
    now = _as_utc(at_time) if at_time is not None else datetime.now(timezone.utc)
    purge_expired_last_seen_logs(now)
    if is_online:
        # Close any orphaned open row (e.g. after server restart or missed disconnect) before opening a new visit.
        _close_stale_open_last_seen_logs(account_id, now)
        db.session.add(LastSeenLog(account_id=account_id, online_at=now, offline_at=None))
    else:
        closed = _close_stale_open_last_seen_logs(account_id, now, fallback_close=now)
        if not closed and not close_only:
            db.session.add(LastSeenLog(account_id=account_id, online_at=now, offline_at=now))
    db.session.commit()


def _is_account_online_locked(
    conv_key: str,
    acc_key: str,
    now: float | None = None,
    expired_accounts_out: dict[str, datetime] | None = None,
) -> bool:
    now_ts = time.monotonic() if now is None else now
    utc_now = datetime.now(timezone.utc)
    dev_streams = _ACTIVE_STREAM_IDS.get((conv_key, acc_key))
    if dev_streams and any(uids for uids in dev_streams.values()):
        return True
    expired_candidates: dict[tuple[str, str], datetime] = {}
    active_match = False
    for (ck, ak, dk), exp in list(_DEVICE_PRESENCE_UNTIL.items()):
        if exp <= now_ts:
            _DEVICE_PRESENCE_UNTIL.pop((ck, ak, dk), None)
            exp_utc = _DEVICE_PRESENCE_EXP_UTC.pop((ck, ak, dk), None)
            if exp_utc is None or exp_utc > utc_now:
                exp_utc = utc_now - timedelta(seconds=max(0.0, now_ts - exp))
            prev_cand = expired_candidates.get((ck, ak))
            if prev_cand is None or exp_utc > prev_cand:
                expired_candidates[(ck, ak)] = exp_utc
        elif ck == conv_key and ak == acc_key:
            active_match = True
    if expired_accounts_out is not None and expired_candidates:
        for (e_ck, e_ak), e_utc in expired_candidates.items():
            if not any(ck == e_ck and ak == e_ak for (ck, ak, _dk) in _DEVICE_PRESENCE_UNTIL):
                streams = _ACTIVE_STREAM_IDS.get((e_ck, e_ak))
                if not (streams and any(uids for uids in streams.values())):
                    prev_out = expired_accounts_out.get(e_ak)
                    if prev_out is None or e_utc > prev_out:
                        expired_accounts_out[e_ak] = e_utc
    return active_match


def _is_account_online(conv_id: uuid.UUID, account_id: uuid.UUID) -> bool:
    expired_accs: dict[str, datetime] = {}
    with _STREAM_COND:
        res = _is_account_online_locked(str(conv_id), str(account_id), expired_accounts_out=expired_accs)
    for ak, exp_utc in expired_accs.items():
        try:
            _write_last_seen_visit_log(uuid.UUID(ak), False, at_time=exp_utc, close_only=True)
        except Exception:
            db.session.rollback()
    return res


def _bump_presence_locked(conv_key: str, acc_key: str) -> None:
    st = _STREAM_STATE.setdefault(conv_key, _ConvStreamState())
    st.presence_seq += 1
    st.presence_actor_id = acc_key
    _STREAM_COND.notify_all()


def _mark_presence(
    conv_id: uuid.UUID,
    account_id: uuid.UUID,
    device_id: uuid.UUID,
    ttl: float = _PRESENCE_TTL_SECONDS,
) -> None:
    conv_key, acc_key, dev_key = str(conv_id), str(account_id), str(device_id)
    now = time.monotonic()
    exp_utc = datetime.now(timezone.utc) + timedelta(seconds=ttl)
    became_online = False
    with _STREAM_COND:
        was = _is_account_online_locked(conv_key, acc_key, now)
        key = (conv_key, acc_key, dev_key)
        _DEVICE_PRESENCE_UNTIL[key] = max(_DEVICE_PRESENCE_UNTIL.get(key, 0.0), now + ttl)
        prev_exp_utc = _DEVICE_PRESENCE_EXP_UTC.get(key)
        if prev_exp_utc is None or exp_utc > prev_exp_utc:
            _DEVICE_PRESENCE_EXP_UTC[key] = exp_utc
        if not was:
            became_online = True
            _bump_presence_locked(conv_key, acc_key)
    if became_online:
        _write_last_seen_visit_log(account_id, True)


def _mark_device_offline(
    conv_id: uuid.UUID,
    account_id: uuid.UUID,
    device_id: uuid.UUID,
) -> None:
    conv_key, acc_key, dev_key = str(conv_id), str(account_id), str(device_id)
    now = time.monotonic()
    became_offline = False
    still_online = False
    with _STREAM_COND:
        was = _is_account_online_locked(conv_key, acc_key, now)
        _DEVICE_PRESENCE_UNTIL.pop((conv_key, acc_key, dev_key), None)
        _DEVICE_PRESENCE_EXP_UTC.pop((conv_key, acc_key, dev_key), None)
        dev_streams = _ACTIVE_STREAM_IDS.get((conv_key, acc_key))
        if dev_streams:
            dev_streams.pop(dev_key, None)
            if not dev_streams:
                _ACTIVE_STREAM_IDS.pop((conv_key, acc_key), None)
        still_online = _is_account_online_locked(conv_key, acc_key, now)
        if was and not still_online:
            became_offline = True
            _bump_presence_locked(conv_key, acc_key)
    if became_offline:
        _write_last_seen_visit_log(account_id, False)
    elif not still_online:
        _write_last_seen_visit_log(account_id, False, close_only=True)


def mark_account_device_offline(account_id: uuid.UUID, device_id: uuid.UUID) -> None:
    """Clear presence immediately when an account signs out or locks a device."""
    acc_key, dev_key = str(account_id), str(device_id)
    now = time.monotonic()
    utc_now = datetime.now(timezone.utc)
    became_offline = False
    still_online = False
    with _STREAM_COND:
        _ACCOUNT_LAST_SEEN[acc_key] = utc_now
        conv_keys = (
            {ck for (ck, ak) in _ACTIVE_STREAM_IDS if ak == acc_key}
            | {ck for (ck, ak, _dk) in _DEVICE_PRESENCE_UNTIL if ak == acc_key}
            | set(_STREAM_STATE.keys())
        )
        for conv_key in conv_keys:
            was = _is_account_online_locked(conv_key, acc_key, now)
            _DEVICE_PRESENCE_UNTIL.pop((conv_key, acc_key, dev_key), None)
            _DEVICE_PRESENCE_EXP_UTC.pop((conv_key, acc_key, dev_key), None)
            dev_streams = _ACTIVE_STREAM_IDS.get((conv_key, acc_key))
            if dev_streams:
                dev_streams.pop(dev_key, None)
                if not dev_streams:
                    _ACTIVE_STREAM_IDS.pop((conv_key, acc_key), None)
            now_online = _is_account_online_locked(conv_key, acc_key, now)
            if now_online:
                still_online = True
            elif was:
                became_offline = True
                _bump_presence_locked(conv_key, acc_key)
    if became_offline:
        _write_last_seen_visit_log(account_id, False, utc_now)
    elif not still_online:
        _write_last_seen_visit_log(account_id, False, utc_now, close_only=True)


def _signal_conv(
    conv_id: uuid.UUID,
    kind: str,
    actor_account_id: uuid.UUID,
    flag: bool = True,
    delivered_seq: int = 0,
    read_seq: int = 0,
    call_id: str = "",
) -> None:
    key = str(conv_id)
    with _STREAM_COND:
        st = _STREAM_STATE.setdefault(key, _ConvStreamState())
        if kind == "message":
            st.msg_seq += 1
        elif kind == "receipt":
            st.receipt_seq += 1
            st.receipt_actor_id = str(actor_account_id)
            st.receipt_delivered_seq = delivered_seq
            st.receipt_read_seq = read_seq
        elif kind == "call":
            st.call_seq += 1
            st.call_actor_id = str(actor_account_id)
            st.call_id = call_id
        else:
            st.typing_seq += 1
            st.typing_actor_id = str(actor_account_id)
            st.typing_flag = flag
        _STREAM_COND.notify_all()


def signal_call_event(conv_id: uuid.UUID, actor_account_id: uuid.UUID, call_id: uuid.UUID | str) -> None:
    """Wake SSE listeners immediately when a call signaling update occurs."""
    _signal_conv(conv_id, "call", actor_account_id, call_id=str(call_id))


@messages_bp.get("/v1/stream")
@require_auth(require_trusted_device=True, touch_idle=False, allow_rotate=False)
def stream_events():
    """Real-time content-free SSE wakeup stream for messages, typing, receipts, and presence."""
    conv, partner = _get_conv_and_partner_readonly(g.current_account)
    conv_key = str(conv.id)
    self_acc_id = str(g.current_account.id)
    self_dev_id = str(g.current_device.id)
    _sync_partner_last_seen_cache(partner)
    _mark_presence(
        conv.id,
        g.current_account.id,
        g.current_device.id,
        ttl=_PRESENCE_STREAM_GRACE_SECONDS,
    )
    if _record_account_last_seen(g.current_account, force=False):
        db.session.commit()
    is_testing = bool(current_app.config.get("TESTING"))
    stream_ttl = 0.2 if is_testing else 25.0
    stream_uid = uuid.uuid4().hex
    # Release DB connection immediately before holding the HTTP stream open.
    db.session.remove()

    @stream_with_context
    def _gen():
        with _STREAM_COND:
            was_online = _is_account_online_locked(conv_key, self_acc_id)
            dev_map = _ACTIVE_STREAM_IDS.setdefault((conv_key, self_acc_id), {})
            dev_map.setdefault(self_dev_id, set()).add(stream_uid)
            if not was_online:
                _bump_presence_locked(conv_key, self_acc_id)
            st = _STREAM_STATE.setdefault(conv_key, _ConvStreamState())
            last_m = st.msg_seq
            last_t = st.typing_seq
            last_r = st.receipt_seq
            last_p = st.presence_seq
            last_c = st.call_seq
        try:
            yield ": connected\n\n"
            deadline = time.monotonic() + stream_ttl
            while time.monotonic() < deadline:
                with _STREAM_COND:
                    st = _STREAM_STATE.setdefault(conv_key, _ConvStreamState())
                    if (
                        st.msg_seq == last_m
                        and st.typing_seq == last_t
                        and st.receipt_seq == last_r
                        and st.presence_seq == last_p
                        and st.call_seq == last_c
                    ):
                        _STREAM_COND.wait(timeout=min(12.0, max(0.05, deadline - time.monotonic())))
                        st = _STREAM_STATE.setdefault(conv_key, _ConvStreamState())
                    events_out: list[str] = []
                    if st.msg_seq > last_m:
                        last_m = st.msg_seq
                        events_out.append(f"event: update\ndata: {json.dumps({'type': 'message'})}\n\n")
                    if st.typing_seq > last_t:
                        last_t = st.typing_seq
                        if st.typing_actor_id != self_acc_id:
                            events_out.append(
                                f"event: update\ndata: {json.dumps({'type': 'typing', 'typing': st.typing_flag})}\n\n"
                            )
                    if st.receipt_seq > last_r:
                        last_r = st.receipt_seq
                        if st.receipt_actor_id != self_acc_id:
                            events_out.append(
                                "event: update\n"
                                f"data: {json.dumps({'type': 'receipt', 'delivered_seq': st.receipt_delivered_seq, 'read_seq': st.receipt_read_seq})}\n\n"
                            )
                    if st.presence_seq > last_p:
                        last_p = st.presence_seq
                        if st.presence_actor_id and st.presence_actor_id != self_acc_id:
                            online_now = _is_account_online_locked(conv_key, st.presence_actor_id)
                            allow_ls = _ACCOUNT_SHOW_LAST_SEEN.get(self_acc_id, True) and _ACCOUNT_SHOW_LAST_SEEN.get(st.presence_actor_id, True)
                            ls_dt = _ACCOUNT_LAST_SEEN.get(st.presence_actor_id) if allow_ls else None
                            events_out.append(
                                "event: update\n"
                                f"data: {json.dumps({'type': 'presence', 'online': online_now, 'last_seen_at': ls_dt.isoformat() if ls_dt else None})}\n\n"
                            )
                    if st.call_seq > last_c:
                        last_c = st.call_seq
                        if st.call_actor_id != self_acc_id:
                            events_out.append(
                                f"event: update\ndata: {json.dumps({'type': 'call', 'call_id': st.call_id})}\n\n"
                            )
                if events_out:
                    for chunk in events_out:
                        yield chunk
                    continue
                yield ": keepalive\n\n"
        finally:
            now = time.monotonic()
            went_offline = False
            with _STREAM_COND:
                dev_map = _ACTIVE_STREAM_IDS.get((conv_key, self_acc_id))
                still_registered = bool(dev_map and stream_uid in dev_map.get(self_dev_id, ()))
                if dev_map and self_dev_id in dev_map:
                    dev_map[self_dev_id].discard(stream_uid)
                    if not dev_map[self_dev_id]:
                        dev_map.pop(self_dev_id, None)
                    if not dev_map:
                        _ACTIVE_STREAM_IDS.pop((conv_key, self_acc_id), None)
                if still_registered and not is_testing:
                    grace_key = (conv_key, self_acc_id, self_dev_id)
                    _DEVICE_PRESENCE_UNTIL[grace_key] = max(
                        _DEVICE_PRESENCE_UNTIL.get(grace_key, 0.0),
                        now + _PRESENCE_STREAM_GRACE_SECONDS,
                    )
                    grace_utc = datetime.now(timezone.utc) + timedelta(seconds=_PRESENCE_STREAM_GRACE_SECONDS)
                    prev_g_utc = _DEVICE_PRESENCE_EXP_UTC.get(grace_key)
                    if prev_g_utc is None or grace_utc > prev_g_utc:
                        _DEVICE_PRESENCE_EXP_UTC[grace_key] = grace_utc
                if not _is_account_online_locked(conv_key, self_acc_id, now):
                    _ACCOUNT_LAST_SEEN[self_acc_id] = datetime.now(timezone.utc)
                    _bump_presence_locked(conv_key, self_acc_id)
                    went_offline = True
            if went_offline:
                try:
                    _write_last_seen_visit_log(uuid.UUID(self_acc_id), False)
                except Exception:
                    db.session.rollback()
                finally:
                    db.session.remove()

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
    """Minimal notification + share-target service worker (root scope, gate-protected)."""
    if not has_valid_entry_gate():
        return uniform_404()
    resp = send_from_directory(current_app.static_folder, "sw.js", mimetype="text/javascript")
    resp.headers["Cache-Control"] = "no-store"
    return resp


@messages_bp.get("/manifest.webmanifest")
def pwa_manifest():
    """Serve PWA manifest with Web Share Target so mobile apps can share links into Duet."""
    if not has_valid_entry_gate():
        return uniform_404()
    manifest = {
        "name": "Duet",
        "short_name": "Duet",
        "start_url": "/",
        "scope": "/",
        "display": "standalone",
        "background_color": "#F6F7F9",
        "theme_color": "#0F766E",
        "icons": [
            {
                "src": "/static/img/icon-192.png",
                "sizes": "192x192",
                "type": "image/png",
                "purpose": "any",
            },
            {
                "src": "/static/img/icon-512.png",
                "sizes": "512x512",
                "type": "image/png",
                "purpose": "any maskable",
            },
            {
                "src": "/static/img/favicon.svg",
                "sizes": "any",
                "type": "image/svg+xml",
            },
        ],
        "share_target": {
            "action": "/chat",
            "method": "GET",
            "enctype": "application/x-www-form-urlencoded",
            "params": {
                "title": "share_title",
                "text": "share_text",
                "url": "share_url",
            },
        },
    }
    resp = Response(
        json.dumps(manifest),
        status=200,
        content_type="application/manifest+json; charset=utf-8",
    )
    resp.headers["Cache-Control"] = "no-store"
    return resp


@messages_bp.get("/panic")
def panic_page():
    """S09 Panic screen — plain light 'Untitled note', zero product name."""
    if not has_valid_entry_gate():
        return uniform_404()
    cookie_name = current_app.config.get("SESSION_COOKIE_NAME", "__Host-sid")
    sess, _ = load_active_session(request.cookies.get(cookie_name), touch_idle=False)
    if sess is not None and sess.locked_at is None:
        sess.locked_at = datetime.now(timezone.utc)
        db.session.commit()
    resp = make_response(render_template("chat/panic.html", theme="light", color_scheme="only light"))
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Pragma"] = "no-cache"
    return resp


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
        show_last_seen=bool(getattr(g.current_account, "show_last_seen", True)),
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
                "show_last_seen": bool(getattr(g.current_account, "show_last_seen", True)),
            },
            "partner": (
                {
                    "id": str(partner.id),
                    "display_name": partner.display_name,
                    "role": partner.role,
                    "last_seen_at": _visible_last_seen_iso(g.current_account, partner),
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


def _resolve_group_max_seq(
    conv_id: uuid.UUID,
    seq: int,
    idempotency_key: str | None = None,
) -> int:
    """Normalize a fan-out server_seq to the max sequence sharing the same message key."""
    if seq <= 0 and not idempotency_key:
        return 0
    key = idempotency_key
    if not key and seq > 0:
        key = db.session.scalar(
            select(MessageEnvelope.idempotency_key)
            .where(
                MessageEnvelope.conversation_id == conv_id,
                MessageEnvelope.server_seq == seq,
            )
            .limit(1)
        )
    if key:
        group_max = db.session.scalar(
            select(func.max(MessageEnvelope.server_seq)).where(
                MessageEnvelope.conversation_id == conv_id,
                MessageEnvelope.idempotency_key == key,
            )
        )
        return max(seq, int(group_max or 0))
    return seq


@messages_bp.get("/v1/messages")
@require_auth(require_trusted_device=True, touch_idle=False)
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

    _mark_presence(conv.id, g.current_account.id, g.current_device.id)
    now = datetime.now(timezone.utc)
    changed_ls = _record_account_last_seen(g.current_account, force=False)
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
    committed = False
    if items:
        caller_delivered = _resolve_group_max_seq(
            conv.id,
            int(items[-1]["server_seq"]),
            items[-1]["idempotency_key"],
        )
        if caller_delivered > (member.last_delivered_seq or 0):
            member.last_delivered_seq = caller_delivered
            db.session.commit()
            committed = True
            _signal_conv(
                conv.id,
                "receipt",
                g.current_account.id,
                delivered_seq=int(member.last_delivered_seq or 0),
                read_seq=int(member.last_read_seq or 0),
            )
    if changed_ls and not committed:
        db.session.commit()

    partner_member = (
        db.session.get(ConversationMember, (conv.id, partner.id))
        if partner is not None
        else None
    )
    next_cursor = items[-1]["server_seq"] if items else cursor
    return jsonify(
        {
            "messages": items,
            "next_cursor": next_cursor,
            "partner_typing": _is_partner_typing(conv.id, partner),
            "partner_online": _is_account_online(conv.id, partner.id) if partner else False,
            "partner_last_seen": _visible_last_seen_iso(g.current_account, partner),
            "partner_delivered_seq": int(partner_member.last_delivered_seq or 0) if partner_member else 0,
            "partner_read_seq": int(partner_member.last_read_seq or 0) if partner_member else 0,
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
    _mark_presence(conv.id, g.current_account.id, g.current_device.id)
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
@require_auth(require_trusted_device=True, touch_idle=False)
@limiter.limit("60 per minute")
def send_receipt():
    """Update content-free delivery/read watermark sequences and signal partner devices."""
    data = request.get_json(silent=True) or {}
    kind = data.get("kind")
    idempotency_key = (data.get("idempotency_key") or "").strip()
    raw_seq = data.get("up_to_seq")
    up_to_seq: int | None = None
    if raw_seq is not None:
        try:
            up_to_seq = int(raw_seq)
        except (TypeError, ValueError):
            return jsonify({"error": "Invalid receipt payload."}), 400
    if kind not in ("delivered", "read") or (not idempotency_key and (up_to_seq is None or up_to_seq <= 0)):
        return jsonify({"error": "Invalid receipt payload."}), 400

    conv, partner = _get_conv_and_partner_readonly(g.current_account)
    member = db.session.get(ConversationMember, (conv.id, g.current_account.id))
    if member is None or member.status != "active":
        return uniform_404()

    _mark_presence(conv.id, g.current_account.id, g.current_device.id)
    if up_to_seq is not None and up_to_seq > 0:
        effective_seq = _resolve_group_max_seq(conv.id, up_to_seq)
        changed = False
        if effective_seq > (member.last_delivered_seq or 0):
            member.last_delivered_seq = effective_seq
            changed = True
        if kind == "read" and effective_seq > (member.last_read_seq or 0):
            member.last_read_seq = effective_seq
            changed = True
        if changed:
            db.session.commit()
            _signal_conv(
                conv.id,
                "receipt",
                g.current_account.id,
                delivered_seq=int(member.last_delivered_seq or 0),
                read_seq=int(member.last_read_seq or 0),
            )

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
                "up_to_seq": int(member.last_read_seq or member.last_delivered_seq or 0),
            },
            namespace="/v1/realtime",
            to=f"device:{dev.id}",
        )
    return jsonify({"ok": True}), 200


@messages_bp.post("/v1/presence")
@require_auth(require_trusted_device=True, touch_idle=False)
@limiter.limit("120 per minute")
def set_presence_status():
    """Update explicit online/offline presence (for instant Offline on tab close/lock)."""
    data = request.get_json(silent=True) or {}
    online = bool(data.get("online", True))
    conv, _partner = _get_conv_and_partner_readonly(g.current_account)
    if online:
        _mark_presence(conv.id, g.current_account.id, g.current_device.id)
        if _record_account_last_seen(g.current_account, force=False):
            db.session.commit()
    else:
        _record_account_last_seen(g.current_account, force=True)
        db.session.commit()
        _mark_device_offline(conv.id, g.current_account.id, g.current_device.id)
    return jsonify({"ok": True}), 200


@messages_bp.post("/v1/account/last-seen")
@require_auth(require_trusted_device=True)
@limiter.limit("30 per minute")
def set_last_seen_visibility():
    """Toggle whether this account shares its last_seen timestamp (mutual privacy rule)."""
    data = request.get_json(silent=True) or {}
    enabled = bool(data.get("show_last_seen", True))
    g.current_account.show_last_seen = enabled
    db.session.commit()
    acc_key = str(g.current_account.id)
    conv, _partner = _get_conv_and_partner_readonly(g.current_account)
    with _STREAM_COND:
        _ACCOUNT_SHOW_LAST_SEEN[acc_key] = enabled
        _bump_presence_locked(str(conv.id), acc_key)
    return jsonify({"ok": True, "show_last_seen": enabled}), 200


@messages_bp.get("/v1/account/last-seen/logs")
@require_auth(require_trusted_device=True, touch_idle=False)
@limiter.limit("60 per minute")
def get_last_seen_logs():
    """Return partner's 24-hour ephemeral online/last-seen visit logs ('today' or 'last10')."""
    now = datetime.now(timezone.utc)
    if purge_expired_last_seen_logs(now):
        db.session.commit()

    conv, partner = _get_conv_and_partner_readonly(g.current_account)
    mode = (request.args.get("mode") or "today").strip().lower()
    if mode not in ("today", "last10"):
        mode = "today"
    try:
        tz_offset_min = max(-840, min(840, int(request.args.get("tz_offset", "0"))))
    except ValueError:
        tz_offset_min = 0

    viewer_show = bool(getattr(g.current_account, "show_last_seen", True))
    partner_show = bool(getattr(partner, "show_last_seen", True)) if partner else False
    if partner is None or not (viewer_show and partner_show):
        return jsonify(
            {
                "enabled": viewer_show and (partner_show if partner else True),
                "mode": mode,
                "partner_name": partner.display_name if partner else None,
                "partner_online": False,
                "partner_last_seen": None,
                "logs": [],
            }
        ), 200

    partner_online = _is_account_online(conv.id, partner.id)
    if not partner_online and _close_stale_open_last_seen_logs(partner.id, now):
        db.session.commit()

    rows = db.session.scalars(
        select(LastSeenLog)
        .where(LastSeenLog.account_id == partner.id)
        .order_by(LastSeenLog.online_at.desc())
        .limit(500)
    ).all()

    offset_delta = timedelta(minutes=tz_offset_min)
    local_today = (now - offset_delta).date()
    filtered: list[LastSeenLog] = []
    for row in rows:
        on_utc = _as_utc(row.online_at)
        off_utc = _as_utc(row.offline_at) if row.offline_at else None
        if mode == "today":
            on_day = (on_utc - offset_delta).date()
            off_day = (off_utc - offset_delta).date() if off_utc else local_today
            if on_day != local_today and off_day != local_today:
                continue
        filtered.append(row)
        if mode == "last10" and len(filtered) >= 10:
            break

    return jsonify(
        {
            "enabled": True,
            "mode": mode,
            "partner_name": partner.display_name,
            "partner_online": partner_online,
            "partner_last_seen": _visible_last_seen_iso(g.current_account, partner),
            "logs": [
                {
                    "id": str(r.id),
                    "online_at": _as_utc(r.online_at).isoformat(),
                    "offline_at": _as_utc(r.offline_at).isoformat() if r.offline_at else None,
                    "active": r.offline_at is None,
                }
                for r in filtered
            ],
        }
    ), 200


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
    _mark_presence(conv_id, g.current_account.id, g.current_device.id)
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
