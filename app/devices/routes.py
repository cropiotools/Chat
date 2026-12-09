"""Devices, prekeys, signed device lists, pairing, and session revocation routes."""

from __future__ import annotations

import base64
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from flask import Blueprint, current_app, g, jsonify, render_template, request
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey
from sqlalchemy import select

from app.extensions import db, limiter, socketio
from app.models.account import Account
from app.models.device import Device, DeviceList, Prekey
from app.models.security import Session
from app.security.audit import log_audit_event
from app.security.challenges import consume_challenge, issue_challenge
from app.security.decorators import require_auth
from app.security.session_auth import hash_secret, revoke_session

devices_bp = Blueprint("devices", __name__)
# ponytail: in-process 120s pairing-code lookup map (multi-worker prod uses Redis).
_PAIR_LOOKUP: dict[str, tuple[str, str, datetime]] = {}


def _b64u_enc(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64u_dec(val: str) -> bytes:
    pad = "=" * ((4 - len(val) % 4) % 4)
    return base64.urlsafe_b64decode(val + pad)


def _as_utc(dt: datetime) -> datetime:
    return dt.astimezone(timezone.utc) if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def _verify_ed25519(pub_key: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pub_key) != 32 or len(sig) != 64:
        return False
    try:
        VerifyKey(pub_key).verify(msg, sig)
        return True
    except (BadSignatureError, ValueError):
        return False


@devices_bp.get("/devices")
@require_auth(require_trusted_device=True)
def devices_page():
    rows = db.session.scalars(
        select(Device)
        .where(Device.account_id == g.current_account.id)
        .order_by(Device.created_at.desc())
    ).all()
    devices = [
        {
            "id": str(d.id),
            "short_id": str(d.id)[:8].upper(),
            "state": d.state,
            "enrollment_method": d.enrollment_method,
            "is_current": d.id == g.current_device.id,
            "created_at": _as_utc(d.created_at),
            "revoked_at": _as_utc(d.revoked_at) if d.revoked_at else None,
        }
        for d in rows
    ]
    return render_template(
        "devices/list.html",
        account=g.current_account,
        devices=devices,
        pending_devices=[d for d in devices if d["state"] == "pending"],
    )


@devices_bp.get("/devices/add")
@require_auth(require_trusted_device=False)
def add_device_page():
    return render_template(
        "devices/add.html",
        account=g.current_account,
        device=g.current_device,
    )


@devices_bp.post("/v1/devices/pairing")
@require_auth(require_trusted_device=False)
@limiter.limit("10 per 5 minutes")
def create_pairing_code():
    """Issue a 2-minute 6-digit pairing code for the current pending device (S11)."""
    dev = g.current_device
    if dev.state == "trusted":
        return jsonify({"ok": True, "already_trusted": True, "redirect": "/chat"}), 200
    if dev.state == "revoked":
        return jsonify({"error": "Device is revoked."}), 403

    code = f"{secrets.randbelow(1_000_000):06d}"
    challenge_id, _ = issue_challenge(
        "device_pair",
        {
            "account_id": str(g.current_account.id),
            "device_id": str(dev.id),
            "code_hash": hash_secret(code).hex(),
        },
        ttl_seconds=120,
    )
    # Index by account+code hash so trusted device only needs to type the 6-digit code.
    code_key = f"{g.current_account.id}:{hash_secret(code).hex()[:16]}"
    _PAIR_LOOKUP[code_key] = (challenge_id, str(dev.id), datetime.now(timezone.utc) + timedelta(seconds=120))
    log_audit_event(
        "device_pairing_requested",
        "success",
        actor_account_id=g.current_account.id,
        meta={"device_id": str(dev.id)},
        commit=True,
    )
    return jsonify(
        {
            "ok": True,
            "device_id": str(dev.id),
            "pairing_token": challenge_id,
            "code": code,
            "expires_in_seconds": 120,
        }
    ), 201


@devices_bp.post("/v1/devices/passkey-link")
@require_auth(require_trusted_device=True, require_step_up=True)
@limiter.limit("5 per 5 minutes")
def create_device_passkey_link():
    """Mint a single-use 5-minute enrollment link for adding a passkey on another device."""
    tok, _ = issue_challenge(
        "device_enroll",
        {"account_id": str(g.current_account.id)},
        ttl_seconds=300,
    )
    log_audit_event(
        "device_passkey_link_created",
        "success",
        actor_account_id=g.current_account.id,
        meta={"device_id": str(g.current_device.id)},
        commit=True,
    )
    origin = str(current_app.config.get("WEBAUTHN_ORIGIN") or "").rstrip("/")
    enroll_path = f"/enroll?token={tok}"
    return jsonify(
        {
            "ok": True,
            "token": tok,
            "enroll_url": f"{origin}{enroll_path}" if origin else enroll_path,
            "expires_in_seconds": 300,
        }
    ), 201


@devices_bp.post("/v1/devices/pairing/approve")
@require_auth(require_trusted_device=True, require_step_up=True)
@limiter.limit("10 per 5 minutes")
def approve_device_by_code():
    """Approve a pending device using only the 6-digit pairing code shown on S11."""
    data = request.get_json(silent=True) or {}
    code = (data.get("code") or "").strip().replace(" ", "")
    if len(code) != 6 or not code.isdigit():
        return jsonify({"error": "Enter the 6-digit pairing code."}), 400
    code_key = f"{g.current_account.id}:{hash_secret(code).hex()[:16]}"
    entry = _PAIR_LOOKUP.pop(code_key, None)
    if entry is None or datetime.now(timezone.utc) >= entry[2]:
        return jsonify({"error": "Pairing code expired or incorrect."}), 400
    pairing_token, dev_id_str, _exp = entry
    return _approve_device_impl(uuid.UUID(dev_id_str), pairing_token, code)


@devices_bp.post("/v1/devices/<uuid:device_id>/approve")
@require_auth(require_trusted_device=True, require_step_up=True)
@limiter.limit("10 per 5 minutes")
def approve_device(device_id: uuid.UUID):
    """Approve a pending paired device after verifying the 2-minute pairing code."""
    data = request.get_json(silent=True) or {}
    pairing_token = (data.get("pairing_token") or "").strip()
    code = (data.get("code") or "").strip().replace(" ", "")
    return _approve_device_impl(device_id, pairing_token, code)


def _approve_device_impl(device_id: uuid.UUID, pairing_token: str, code: str):

    target = db.session.get(Device, device_id)
    if target is None or target.account_id != g.current_account.id or target.state != "pending":
        return jsonify({"error": "Pending device not found."}), 404

    chg = consume_challenge("device_pair", pairing_token)
    if chg is None:
        return jsonify({"error": "Pairing code expired or invalid."}), 400
    _raw, payload = chg
    if (
        payload.get("account_id") != str(g.current_account.id)
        or payload.get("device_id") != str(target.id)
        or not secrets.compare_digest(hash_secret(code).hex(), payload.get("code_hash", ""))
    ):
        log_audit_event(
            "device_pairing_failed",
            "failure",
            actor_account_id=g.current_account.id,
            meta={"device_id": str(target.id)},
            commit=True,
        )
        return jsonify({"error": "Pairing code is incorrect."}), 400

    target.state = "trusted"
    target.approved_by_device_id = g.current_device.id
    log_audit_event(
        "device_approved",
        "success",
        actor_account_id=g.current_account.id,
        meta={"device_id": str(target.id), "approved_by": str(g.current_device.id)},
    )
    db.session.commit()

    socketio.emit(
        "device.approved",
        {"device_id": str(target.id)},
        namespace="/v1/realtime",
        to=f"device:{target.id}",
    )
    return jsonify({"ok": True, "device_id": str(target.id), "state": target.state}), 200


@devices_bp.post("/v1/devices/<uuid:device_id>/revoke")
@require_auth(require_trusted_device=True, require_step_up=True)
def revoke_device(device_id: uuid.UUID):
    """Revoke a device and terminate its active sessions immediately (FR-11)."""
    target = db.session.get(Device, device_id)
    if target is None or target.account_id != g.current_account.id:
        return jsonify({"error": "Device not found."}), 404
    if target.state == "revoked":
        return jsonify({"ok": True, "state": "revoked"}), 200

    now = datetime.now(timezone.utc)
    target.state = "revoked"
    target.revoked_at = now
    for sess in db.session.scalars(
        select(Session).where(Session.device_id == target.id, Session.revoked_at.is_(None))
    ).all():
        revoke_session(sess, "device_revoked")

    log_audit_event(
        "device_revoked",
        "success",
        actor_account_id=g.current_account.id,
        meta={"device_id": str(target.id)},
    )
    db.session.commit()

    socketio.emit(
        "device.revoked",
        {"device_id": str(target.id)},
        namespace="/v1/realtime",
        to=f"device:{target.id}",
    )
    return jsonify({"ok": True, "device_id": str(target.id), "state": "revoked"}), 200


@devices_bp.post("/v1/devices/<uuid:device_id>/prekeys")
@require_auth(require_trusted_device=False)
def upload_prekeys(device_id: uuid.UUID):
    """Store signed prekey and one-time prekeys for the caller's own device."""
    if device_id != g.current_device.id:
        return jsonify({"error": "Cannot upload prekeys for another device."}), 403

    data = request.get_json(silent=True) or {}
    dev = g.current_device

    # Sync caller's own Ed25519 identity key when onboarding or unlocking a synced Vault (proven by spk_sig).
    spk = data.get("signed_prekey")
    if data.get("identity_key"):
        try:
            id_key = _b64u_dec(data["identity_key"])
        except Exception:
            return jsonify({"error": "Invalid identity key encoding."}), 400
        if len(id_key) != 32:
            return jsonify({"error": "Identity key must be 32 bytes."}), 400
        if dev.public_identity_key != id_key:
            has_any_pk = db.session.scalar(select(Prekey.id).where(Prekey.device_id == dev.id))
            spk_ok = False
            if spk:
                try:
                    spk_pub = _b64u_dec(spk["public_key"])
                    spk_sig = _b64u_dec(spk["signature"])
                    spk_ok = len(spk_pub) == 32 and _verify_ed25519(id_key, spk_pub, spk_sig)
                except Exception:
                    spk_ok = False
            if dev.state == "pending" or has_any_pk is None or spk_ok:
                dev.public_identity_key = id_key
                log_audit_event(
                    "device_identity_synced",
                    "success",
                    actor_account_id=g.current_account.id,
                    meta={"device_id": str(dev.id)},
                )
    if spk:
        try:
            spk_pub = _b64u_dec(spk["public_key"])
            spk_sig = _b64u_dec(spk["signature"])
        except Exception:
            return jsonify({"error": "Invalid signed prekey format."}), 400
        if len(spk_pub) != 32 or not _verify_ed25519(dev.public_identity_key, spk_pub, spk_sig):
            return jsonify({"error": "Signed prekey signature verification failed."}), 400
        db.session.add(
            Prekey(
                device_id=dev.id,
                key_type="signed",
                public_key=spk_pub,
                signature=spk_sig,
            )
        )

    otpks = data.get("one_time_prekeys") or []
    if len(otpks) > 50:
        return jsonify({"error": "At most 50 one-time prekeys per upload."}), 400
    for raw_b64 in otpks:
        try:
            opub = _b64u_dec(raw_b64)
        except Exception:
            return jsonify({"error": "Invalid one-time prekey encoding."}), 400
        if len(opub) != 32:
            return jsonify({"error": "One-time prekey must be 32 bytes."}), 400
        db.session.add(
            Prekey(
                device_id=dev.id,
                key_type="one_time",
                public_key=opub,
            )
        )

    db.session.commit()
    return jsonify({"ok": True}), 201


@devices_bp.post("/v1/accounts/device-list")
@require_auth(require_trusted_device=True)
def publish_device_list():
    """Append a monotonically increasing signed device list (FR-07)."""
    data = request.get_json(silent=True) or {}
    version = data.get("version")
    try:
        signed_list = _b64u_dec(data.get("signed_list") or "")
        signature = _b64u_dec(data.get("signature") or "")
    except Exception:
        return jsonify({"error": "Invalid signed device list encoding."}), 400

    if not isinstance(version, int) or version < 1:
        return jsonify({"error": "Invalid device list version."}), 400

    latest = db.session.scalar(
        select(DeviceList)
        .where(DeviceList.account_id == g.current_account.id)
        .order_by(DeviceList.version.desc())
    )
    expected_version = 1 if latest is None else latest.version + 1
    if version != expected_version:
        return jsonify({"error": f"Expected version {expected_version}."}), 409

    if not _verify_ed25519(g.current_device.public_identity_key, signed_list, signature):
        return jsonify({"error": "Device list signature verification failed."}), 400

    entry = DeviceList(
        account_id=g.current_account.id,
        version=version,
        signed_list=signed_list,
        signature=signature,
    )
    db.session.add(entry)
    log_audit_event(
        "device_list_published",
        "success",
        actor_account_id=g.current_account.id,
        meta={"version": version},
    )
    db.session.commit()
    return jsonify({"ok": True, "version": version}), 201


@devices_bp.get("/v1/accounts/<uuid:account_id>/devices")
@require_auth(require_trusted_device=True)
def list_account_devices(account_id: uuid.UUID):
    target = db.session.get(Account, account_id)
    if target is None or target.status != "approved":
        return jsonify({"error": "Account not found."}), 404

    devices = db.session.scalars(
        select(Device)
        .where(Device.account_id == target.id)
        .order_by(Device.created_at.asc())
    ).all()
    latest_dl = db.session.scalar(
        select(DeviceList)
        .where(DeviceList.account_id == target.id)
        .order_by(DeviceList.version.desc())
    )
    return jsonify(
        {
            "account_id": str(target.id),
            "display_name": target.display_name,
            "devices": [
                {
                    "id": str(d.id),
                    "state": d.state,
                    "enrollment_method": d.enrollment_method,
                    "public_identity_key": _b64u_enc(d.public_identity_key),
                    "public_device_key": _b64u_enc(d.public_device_key),
                }
                for d in devices
            ],
            "device_list": (
                {
                    "version": latest_dl.version,
                    "signed_list": _b64u_enc(latest_dl.signed_list),
                    "signature": _b64u_enc(latest_dl.signature),
                }
                if latest_dl
                else None
            ),
        }
    )


@devices_bp.get("/v1/accounts/<uuid:account_id>/key-bundle")
@require_auth(require_trusted_device=True)
def get_account_key_bundle(account_id: uuid.UUID):
    """Return trusted devices, signed device list, signed prekeys, and one-time prekeys."""
    target = db.session.get(Account, account_id)
    if target is None or target.status != "approved":
        return jsonify({"error": "Account not found."}), 404

    trusted_devices = db.session.scalars(
        select(Device)
        .where(Device.account_id == target.id, Device.state == "trusted")
        .order_by(Device.created_at.asc())
    ).all()

    now = datetime.now(timezone.utc)
    bundle_devices = []
    for dev in trusted_devices:
        spk = db.session.scalar(
            select(Prekey)
            .where(Prekey.device_id == dev.id, Prekey.key_type == "signed")
            .order_by(Prekey.id.desc())
        )
        otpk = db.session.scalar(
            select(Prekey)
            .where(
                Prekey.device_id == dev.id,
                Prekey.key_type == "one_time",
                Prekey.used_at.is_(None),
            )
            .order_by(Prekey.id.asc())
        )
        if otpk is not None:
            otpk.used_at = now
        bundle_devices.append(
            {
                "device_id": str(dev.id),
                "public_identity_key": _b64u_enc(dev.public_identity_key),
                "public_device_key": _b64u_enc(dev.public_device_key),
                "signed_prekey": (
                    {
                        "id": str(spk.id),
                        "public_key": _b64u_enc(spk.public_key),
                        "signature": _b64u_enc(spk.signature or b""),
                    }
                    if spk
                    else None
                ),
                "one_time_prekey": (
                    {"id": str(otpk.id), "public_key": _b64u_enc(otpk.public_key)}
                    if otpk
                    else None
                ),
            }
        )

    latest_dl = db.session.scalar(
        select(DeviceList)
        .where(DeviceList.account_id == target.id)
        .order_by(DeviceList.version.desc())
    )
    db.session.commit()
    return jsonify(
        {
            "account_id": str(target.id),
            "display_name": target.display_name,
            "devices": bundle_devices,
            "device_list": (
                {
                    "version": latest_dl.version,
                    "signed_list": _b64u_enc(latest_dl.signed_list),
                    "signature": _b64u_enc(latest_dl.signature),
                }
                if latest_dl
                else None
            ),
        }
    )


@devices_bp.get("/v1/sessions")
@require_auth(require_trusted_device=True)
def list_sessions():
    """List active sessions for the caller (or all active sessions if owner)."""
    query = select(Session).where(Session.revoked_at.is_(None))
    if g.current_account.role != "owner":
        query = query.where(Session.account_id == g.current_account.id)
    rows = db.session.scalars(query.order_by(Session.last_seen_at.desc())).all()
    return jsonify(
        {
            "sessions": [
                {
                    "ref": s.id_hash[:12].hex(),
                    "account_id": str(s.account_id),
                    "device_id": str(s.device_id),
                    "is_current": s.id_hash == g.current_session.id_hash,
                    "last_seen_at": _as_utc(s.last_seen_at).isoformat(),
                    "idle_expires_at": _as_utc(s.idle_expires_at).isoformat(),
                }
                for s in rows
            ]
        }
    )


@devices_bp.post("/v1/sessions/<string:session_ref>/revoke")
@require_auth(require_trusted_device=True, require_step_up=True)
def revoke_session_by_ref(session_ref: str):
    """Revoke a session by its non-secret hash prefix (owner can end any; partner own)."""
    query = select(Session).where(Session.revoked_at.is_(None))
    if g.current_account.role != "owner":
        query = query.where(Session.account_id == g.current_account.id)
    target = next(
        (s for s in db.session.scalars(query).all() if s.id_hash[:12].hex() == session_ref),
        None,
    )
    if target is None:
        return jsonify({"error": "Session not found."}), 404

    revoke_session(target, "revoked_by_user")
    log_audit_event(
        "session_revoked",
        "success",
        actor_account_id=g.current_account.id,
        meta={"target_device_id": str(target.device_id)},
    )
    db.session.commit()

    socketio.emit(
        "session.revoked",
        {"device_id": str(target.device_id)},
        namespace="/v1/realtime",
        to=f"device:{target.device_id}",
    )
    return jsonify({"ok": True}), 200
