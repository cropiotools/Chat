"""Authentication blueprint: WebAuthn passkeys, device-bound sessions, logout, setup."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import uuid
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from flask import Blueprint, current_app, g, jsonify, make_response, redirect, render_template, request
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey
from sqlalchemy import func, select
from webauthn import (
    base64url_to_bytes,
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers.structs import (
    AuthenticatorAttachment,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
    AuthenticatorSelectionCriteria,
)

from app.extensions import db, limiter
from app.models.account import Account, AccountVault, Credential, Invitation
from app.models.device import Device
from app.security.audit import log_audit_event
from app.security.challenges import consume_challenge, issue_challenge
from app.security.decorators import require_auth
from app.security.entry_gate import has_valid_entry_gate
from app.security.errors import uniform_404
from app.security.session_auth import (
    clear_session_cookie,
    create_server_session,
    derive_session_csrf_token,
    hash_secret,
    load_active_session,
    record_step_up,
    revoke_session,
    set_session_cookie,
)

auth_bp = Blueprint("auth", __name__)


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64u_decode(val: str) -> bytes:
    pad = "=" * ((4 - len(val) % 4) % 4)
    return base64.urlsafe_b64decode(val + pad)


def _as_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def _current_valid_session():
    cookie_name = current_app.config.get("SESSION_COOKIE_NAME", "__Host-sid")
    sess, _ = load_active_session(request.cookies.get(cookie_name))
    if sess is None:
        return None, None, None
    acc = db.session.get(Account, sess.account_id)
    dev = db.session.get(Device, sess.device_id)
    if acc is None or acc.status != "approved" or dev is None or dev.state == "revoked":
        return None, None, None
    return sess, acc, dev


def _verify_device_signature(public_device_key: bytes, challenge: bytes, sig_b64: str | None) -> bool:
    """Verify Ed25519 (32-byte key) or Web Crypto ECDSA P-256 (65-byte uncompressed key)."""
    if not sig_b64:
        return False
    try:
        sig = _b64u_decode(sig_b64)
        if len(public_device_key) == 32:
            VerifyKey(public_device_key).verify(challenge, sig)
            return True
        if len(public_device_key) == 65 and public_device_key[0] == 0x04 and len(sig) == 64:
            pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public_device_key)
            r = int.from_bytes(sig[:32], "big")
            s = int.from_bytes(sig[32:], "big")
            pub.verify(encode_dss_signature(r, s), challenge, ec.ECDSA(hashes.SHA256()))
            return True
        return False
    except (BadSignatureError, InvalidSignature, ValueError, Exception):
        return False


def _scrypt_digest(secret_bytes: bytes, salt: bytes) -> bytes:
    return hashlib.scrypt(secret_bytes, salt=salt, n=16384, r=8, p=1, dklen=64)


def _verify_or_bind_device(
    acc: Account,
    data: dict,
    expected_challenge: bytes,
    *,
    new_device_state: str = "pending",
    new_device_method: str | None = None,
) -> tuple[Device | None, str | None]:
    """Verify existing device signature or register a new device using the same challenge."""
    device_id_str = data.get("device_id")
    device_sig_b64 = data.get("device_signature")
    if device_id_str:
        try:
            device = db.session.get(Device, uuid.UUID(device_id_str))
        except ValueError:
            device = None
        if device is None or device.account_id != acc.id or device.state == "revoked":
            return None, "device_invalid"
        if not _verify_device_signature(device.public_device_key, expected_challenge, device_sig_b64):
            return None, "device_sig_invalid"
        return device, None

    has_any_device = db.session.scalar(
        select(Device.id).where(Device.account_id == acc.id, Device.state != "revoked")
    )
    pub_id_b64 = data.get("public_identity_key")
    pub_dev_b64 = data.get("public_device_key")
    if not pub_id_b64 or not pub_dev_b64:
        return None, "device_keys_missing"
    try:
        pub_id = _b64u_decode(pub_id_b64)
        pub_dev = _b64u_decode(pub_dev_b64)
    except Exception:
        return None, "device_keys_invalid"
    if not _verify_device_signature(pub_dev, expected_challenge, device_sig_b64):
        return None, "device_sig_invalid"

    method = new_device_method or ("first_device_verified" if has_any_device is None else "paired")
    device = Device(
        account_id=acc.id,
        public_identity_key=pub_id,
        public_device_key=pub_dev,
        state=new_device_state,
        enrollment_method=method,
    )
    db.session.add(device)
    db.session.flush()
    return device, None


def _validate_enrollment_token(raw_token: str | None) -> tuple[Invitation | None, Account | None]:
    if not raw_token:
        return None, None
    inv = db.session.scalar(
        select(Invitation).where(Invitation.token_hash == hash_secret(raw_token))
    )
    if inv is None or inv.revoked_at is not None or inv.consumed_at is not None:
        return None, None
    now = datetime.now(timezone.utc)
    if now >= _as_utc(inv.expires_at):
        return None, None
    if inv.redeemed_by is None or inv.approved_at is None:
        return None, None
    acc = db.session.get(Account, inv.redeemed_by)
    if acc is None or acc.status != "approved":
        return None, None
    return inv, acc


@auth_bp.get("/")
def index():
    if not has_valid_entry_gate():
        return uniform_404()
    sess, acc, dev = _current_valid_session()
    if sess is not None and acc is not None and dev is not None:
        if dev.state == "trusted":
            return redirect("/chat")
        return redirect("/setup")
    return render_template("auth/signin.html")


@auth_bp.get("/signin")
def signin_page():
    if not has_valid_entry_gate():
        return uniform_404()
    state = request.args.get("state", "default")
    return render_template("auth/signin.html", initial_state=state)


@auth_bp.get("/join")
def join_page():
    if not has_valid_entry_gate():
        return uniform_404()
    return render_template("auth/join.html")


@auth_bp.get("/waiting")
def waiting_page():
    if not has_valid_entry_gate():
        return uniform_404()
    return render_template("auth/waiting.html")


@auth_bp.get("/enroll")
def enroll_page():
    if not has_valid_entry_gate():
        return uniform_404()
    return render_template("auth/enroll.html", token=request.args.get("token", ""))


@auth_bp.get("/setup")
@require_auth(require_trusted_device=False)
def setup_page():
    return render_template(
        "auth/setup.html",
        account=g.current_account,
        device=g.current_device,
    )


@auth_bp.get("/states/expired")
def expired_state_page():
    if not has_valid_entry_gate():
        return uniform_404()
    return render_template("auth/signin.html", initial_state="expired")


@auth_bp.post("/v1/auth/passkeys/options")
@limiter.limit("10 per 5 minutes")
def passkey_registration_options():
    if not has_valid_entry_gate():
        return uniform_404()
    data = request.get_json(silent=True) or {}
    raw_token = (data.get("enrollment_token") or "").strip()

    inv = None
    acc = None
    device_enroll = False
    if raw_token:
        dev_chg = consume_challenge("device_enroll", raw_token)
        if dev_chg is not None:
            _raw, dev_payload = dev_chg
            acc = db.session.get(Account, uuid.UUID(dev_payload["account_id"]))
            if acc is None or acc.status != "approved":
                return uniform_404()
            device_enroll = True
        else:
            inv, acc = _validate_enrollment_token(raw_token)
            if acc is None:
                return uniform_404()
            # Bootstrap/enrollment token only works if the account has no passkeys yet.
            existing_cred = db.session.scalar(
                select(Credential).where(Credential.account_id == acc.id)
            )
            if existing_cred is not None:
                return uniform_404()
    else:
        _sess, acc, _dev = _current_valid_session()
        if acc is None:
            return uniform_404()

    exclude = [
        PublicKeyCredentialDescriptor(id=c.credential_id) for c in acc.credentials
    ]
    opts = generate_registration_options(
        rp_id=current_app.config["WEBAUTHN_RP_ID"],
        rp_name=current_app.config["WEBAUTHN_RP_NAME"],
        user_id=acc.id.bytes,
        user_name=acc.display_name,
        user_display_name=acc.display_name,
        exclude_credentials=exclude,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
    )
    challenge_id, _ = issue_challenge(
        "webauthn_reg",
        {
            "account_id": str(acc.id),
            "invitation_id": str(inv.id) if inv else None,
            "device_enroll": device_enroll,
            "challenge_b64": _b64u_encode(opts.challenge),
        },
    )
    return jsonify(
        {
            "challenge_id": challenge_id,
            "options": json.loads(options_to_json(opts)),
        }
    )


@auth_bp.post("/v1/auth/passkeys")
@limiter.limit("10 per 5 minutes")
def register_passkey():
    if not has_valid_entry_gate():
        return uniform_404()
    data = request.get_json(silent=True) or {}
    chg = consume_challenge("webauthn_reg", data.get("challenge_id"))
    if chg is None:
        return jsonify({"error": "Passkey registration expired. Try again."}), 400
    _chg_bytes, payload = chg

    acc = db.session.get(Account, uuid.UUID(payload["account_id"]))
    if acc is None or acc.status != "approved":
        return uniform_404()

    sess, sess_acc, _ = _current_valid_session()
    inv_id = payload.get("invitation_id")
    if inv_id:
        inv = db.session.get(Invitation, uuid.UUID(inv_id))
        if inv is None or inv.consumed_at is not None or inv.revoked_at is not None:
            return uniform_404()
    elif payload.get("device_enroll"):
        pass
    elif sess is None or sess_acc is None or sess_acc.id != acc.id:
        return uniform_404()

    try:
        verified = verify_registration_response(
            credential=data.get("credential"),
            expected_challenge=_b64u_decode(payload["challenge_b64"]),
            expected_rp_id=current_app.config["WEBAUTHN_RP_ID"],
            expected_origin=current_app.config["WEBAUTHN_ORIGIN"],
            require_user_verification=True,
        )
    except Exception:
        log_audit_event(
            "passkey_register_failed",
            "failure",
            actor_account_id=acc.id,
            commit=True,
        )
        return jsonify({"error": "Could not verify passkey."}), 400

    cred = Credential(
        account_id=acc.id,
        credential_id=verified.credential_id,
        public_key=verified.credential_public_key,
        sign_count=verified.sign_count,
    )
    db.session.add(cred)
    if inv_id:
        inv = db.session.get(Invitation, uuid.UUID(inv_id))
        if inv is not None:
            inv.consumed_at = datetime.now(timezone.utc)

    log_audit_event("passkey_registered", "success", actor_account_id=acc.id)
    db.session.commit()
    return jsonify(
        {
            "ok": True,
            "credential_id": _b64u_encode(cred.credential_id),
            "display_name": acc.display_name,
        }
    ), 201


@auth_bp.post("/v1/auth/login/options")
@limiter.limit("10 per 5 minutes")
def login_options():
    if not has_valid_entry_gate():
        return uniform_404()
    data = request.get_json(silent=True) or {}
    display_name = (data.get("display_name") or "").strip()

    acc = None
    if display_name:
        acc = db.session.scalar(
            select(Account).where(
                func.lower(Account.display_name) == display_name.lower(),
                Account.status == "approved",
            )
        )

    # Do not reveal whether display_name exists or is pending.
    allow = []
    if acc is not None and acc.credentials:
        allow = [PublicKeyCredentialDescriptor(id=c.credential_id) for c in acc.credentials]

    opts = generate_authentication_options(
        rp_id=current_app.config["WEBAUTHN_RP_ID"],
        allow_credentials=allow,
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    challenge_id, _ = issue_challenge(
        "webauthn_auth",
        {
            "account_id": str(acc.id) if acc else None,
            "challenge_b64": _b64u_encode(opts.challenge),
        },
    )
    return jsonify(
        {
            "challenge_id": challenge_id,
            "options": json.loads(options_to_json(opts)),
        }
    )


@auth_bp.post("/v1/auth/login")
@limiter.limit("5 per 5 minutes")
def login():
    if not has_valid_entry_gate():
        return uniform_404()
    data = request.get_json(silent=True) or {}
    generic_err = {"error": "We could not sign you in. Check your name and try again."}

    chg = consume_challenge("webauthn_auth", data.get("challenge_id"))
    if chg is None:
        return jsonify(generic_err), 401
    _chg_bytes, payload = chg

    acc_id = payload.get("account_id")
    acc = db.session.get(Account, uuid.UUID(acc_id)) if acc_id else None
    if acc is None or acc.status != "approved":
        log_audit_event("login_failed", "failure", meta={"reason": "invalid_or_pending"}, commit=True)
        return jsonify(generic_err), 401

    credential_payload = data.get("credential") or {}
    raw_cred_id_b64 = credential_payload.get("rawId") or credential_payload.get("id") or ""
    try:
        raw_cred_id = base64url_to_bytes(raw_cred_id_b64)
    except Exception:
        return jsonify(generic_err), 401

    cred = db.session.scalar(
        select(Credential).where(
            Credential.account_id == acc.id,
            Credential.credential_id == raw_cred_id,
        )
    )
    if cred is None:
        log_audit_event("login_failed", "failure", actor_account_id=acc.id, commit=True)
        return jsonify(generic_err), 401

    expected_challenge = _b64u_decode(payload["challenge_b64"])
    try:
        verified = verify_authentication_response(
            credential=credential_payload,
            expected_challenge=expected_challenge,
            expected_rp_id=current_app.config["WEBAUTHN_RP_ID"],
            expected_origin=current_app.config["WEBAUTHN_ORIGIN"],
            credential_public_key=cred.public_key,
            credential_current_sign_count=cred.sign_count,
            require_user_verification=True,
        )
    except Exception:
        log_audit_event("login_failed", "failure", actor_account_id=acc.id, commit=True)
        return jsonify(generic_err), 401

    # Device binding check (FR-06): verify Ed25519 signature over the same server challenge.
    device, dev_err = _verify_or_bind_device(acc, data, expected_challenge)
    if device is None:
        log_audit_event(
            "login_failed",
            "failure",
            actor_account_id=acc.id,
            meta={"reason": dev_err or "device_invalid"},
            commit=True,
        )
        return jsonify(generic_err), 401

    cred.sign_count = verified.new_sign_count
    cred.last_used_at = datetime.now(timezone.utc)

    raw_sid, raw_csrf, sess = create_server_session(acc.id, device.id)
    log_audit_event(
        "login_success",
        "success",
        actor_account_id=acc.id,
        meta={"device_id": str(device.id)},
    )
    db.session.commit()

    if device.state == "trusted":
        redirect_to = "/chat"
    elif device.enrollment_method == "paired":
        redirect_to = "/devices/add"
    else:
        redirect_to = "/setup"
    resp = make_response(
        jsonify(
            {
                "ok": True,
                "redirect": redirect_to,
                "device_id": str(device.id),
                "device_state": device.state,
                "csrf_token": raw_csrf,
            }
        ),
        200,
    )
    set_session_cookie(resp, raw_sid)
    return resp


@auth_bp.post("/v1/devices/first")
@require_auth(require_trusted_device=False)
def complete_first_device_setup():
    """Complete S05 first-device setup for an approved account's initial device."""
    device = g.current_device
    account = g.current_account

    other_trusted = db.session.scalar(
        select(Device.id).where(
            Device.account_id == account.id,
            Device.id != device.id,
            Device.state == "trusted",
        )
    )
    if other_trusted is not None:
        return jsonify({"error": "First device already exists; use device pairing."}), 409

    if device.state != "trusted":
        device.state = "trusted"
        log_audit_event(
            "first_device_trusted",
            "success",
            actor_account_id=account.id,
            meta={"device_id": str(device.id)},
        )
        db.session.commit()

    return jsonify({"ok": True, "device_state": device.state, "redirect": "/chat"}), 200


@auth_bp.post("/v1/auth/logout")
@require_auth(require_trusted_device=False, allow_locked=True)
def logout():
    from app.messages.routes import mark_account_device_offline

    g.current_account.last_seen_at = datetime.now(timezone.utc)
    mark_account_device_offline(g.current_account.id, g.current_device.id)
    revoke_session(g.current_session, "logout")
    log_audit_event(
        "logout",
        "success",
        actor_account_id=g.current_account.id,
        meta={"device_id": str(g.current_device.id)},
    )
    db.session.commit()
    resp = make_response(jsonify({"ok": True, "redirect": "/signin"}), 200)
    clear_session_cookie(resp)
    return resp


@auth_bp.get("/v1/auth/session")
@require_auth(require_trusted_device=False, touch_idle=False, allow_locked=True)
def session_status():
    sess = g.current_session
    acc = g.current_account
    dev = g.current_device
    return jsonify(
        {
            "account": {
                "id": str(acc.id),
                "display_name": acc.display_name,
                "role": acc.role,
                "status": acc.status,
            },
            "device": {
                "id": str(dev.id),
                "state": dev.state,
            },
            "locked": sess.locked_at is not None,
            "idle_expires_at": _as_utc(sess.idle_expires_at).isoformat(),
            "absolute_expires_at": _as_utc(sess.absolute_expires_at).isoformat(),
            "csrf_token": g.csrf_token or derive_session_csrf_token(sess.id_hash),
        }
    )


@auth_bp.post("/v1/auth/lock")
@require_auth(require_trusted_device=False, touch_idle=False, allow_locked=True)
def lock_session():
    """Lock the current server-side session so Back/Forward navigation cannot view protected pages."""
    from app.messages.routes import mark_account_device_offline

    if g.current_session.locked_at is None:
        g.current_session.locked_at = datetime.now(timezone.utc)
    g.current_account.last_seen_at = datetime.now(timezone.utc)
    mark_account_device_offline(g.current_account.id, g.current_device.id)
    db.session.commit()
    return jsonify({"ok": True, "locked": True}), 200


@auth_bp.post("/v1/auth/step-up/options")
@require_auth(require_trusted_device=False, allow_locked=True)
def step_up_options():
    acc = g.current_account
    allow = [PublicKeyCredentialDescriptor(id=c.credential_id) for c in acc.credentials]
    opts = generate_authentication_options(
        rp_id=current_app.config["WEBAUTHN_RP_ID"],
        allow_credentials=allow,
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    challenge_id, _ = issue_challenge(
        "webauthn_stepup",
        {
            "account_id": str(acc.id),
            "session_ref": g.current_session.id_hash[:8].hex(),
            "challenge_b64": _b64u_encode(opts.challenge),
        },
    )
    return jsonify({"challenge_id": challenge_id, "options": json.loads(options_to_json(opts))})


@auth_bp.post("/v1/auth/step-up")
@require_auth(require_trusted_device=False, allow_locked=True)
def step_up_verify():
    data = request.get_json(silent=True) or {}
    chg = consume_challenge("webauthn_stepup", data.get("challenge_id"))
    if chg is None:
        return jsonify({"error": "Step-up verification expired."}), 401
    _chg_bytes, payload = chg
    if payload.get("account_id") != str(g.current_account.id) or payload.get("session_ref") != g.current_session.id_hash[:8].hex():
        return jsonify({"error": "Step-up mismatch."}), 403

    cred_payload = data.get("credential") or {}
    raw_id_b64 = cred_payload.get("rawId") or cred_payload.get("id") or ""
    try:
        raw_id = base64url_to_bytes(raw_id_b64)
    except Exception:
        return jsonify({"error": "Invalid passkey."}), 401

    cred = db.session.scalar(
        select(Credential).where(
            Credential.account_id == g.current_account.id,
            Credential.credential_id == raw_id,
        )
    )
    if cred is None:
        return jsonify({"error": "Invalid passkey."}), 401

    try:
        verified = verify_authentication_response(
            credential=cred_payload,
            expected_challenge=_b64u_decode(payload["challenge_b64"]),
            expected_rp_id=current_app.config["WEBAUTHN_RP_ID"],
            expected_origin=current_app.config["WEBAUTHN_ORIGIN"],
            credential_public_key=cred.public_key,
            credential_current_sign_count=cred.sign_count,
            require_user_verification=True,
        )
    except Exception:
        log_audit_event("step_up_failed", "failure", actor_account_id=g.current_account.id, commit=True)
        return jsonify({"error": "Passkey verification failed."}), 401

    cred.sign_count = verified.new_sign_count
    cred.last_used_at = datetime.now(timezone.utc)
    g.current_session.locked_at = None
    record_step_up(g.current_account.id, g.current_session)
    db.session.commit()
    return jsonify({"ok": True}), 200


@auth_bp.get("/v1/vault")
@require_auth(require_trusted_device=True)
def get_account_vault():
    """Return the caller's client-encrypted key vault (never contains plain passphrase)."""
    vault = db.session.get(AccountVault, g.current_account.id)
    if vault is None:
        return jsonify({"vault": None}), 200
    return jsonify(
        {
            "vault": {
                "kdf_salt": _b64u_encode(vault.kdf_salt),
                "encrypted_vault": _b64u_encode(vault.encrypted_vault),
                "updated_at": _as_utc(vault.updated_at).isoformat(),
            }
        }
    ), 200


@auth_bp.post("/v1/vault")
@require_auth(require_trusted_device=True, require_step_up=True)
@limiter.limit("10 per 5 minutes")
def save_account_vault():
    """Create or rotate the account's HKDF-split login verifier + encrypted E2EE vault."""
    data = request.get_json(silent=True) or {}
    try:
        kdf_salt = _b64u_decode(data.get("kdf_salt") or "")
        auth_proof = _b64u_decode(data.get("auth_proof") or "")
        encrypted_vault = _b64u_decode(data.get("encrypted_vault") or "")
    except (ValueError, TypeError):
        return jsonify({"error": "Invalid vault encoding."}), 400

    if len(kdf_salt) != 16 or len(auth_proof) != 32 or not (32 <= len(encrypted_vault) <= 65_536):
        return jsonify({"error": "Invalid vault parameters."}), 400

    auth_salt = secrets.token_bytes(16)
    auth_hash = _scrypt_digest(auth_proof, auth_salt)
    now = datetime.now(timezone.utc)
    vault = db.session.get(AccountVault, g.current_account.id)
    if vault is None:
        vault = AccountVault(
            account_id=g.current_account.id,
            kdf_salt=kdf_salt,
            auth_salt=auth_salt,
            auth_hash=auth_hash,
            encrypted_vault=encrypted_vault,
            updated_at=now,
        )
        db.session.add(vault)
    else:
        vault.kdf_salt = kdf_salt
        vault.auth_salt = auth_salt
        vault.auth_hash = auth_hash
        vault.encrypted_vault = encrypted_vault
        vault.updated_at = now

    log_audit_event("account_vault_saved", "success", actor_account_id=g.current_account.id)
    db.session.commit()
    return jsonify({"ok": True}), 201


@auth_bp.post("/v1/auth/passphrase/params")
@limiter.limit("20 per 5 minutes")
def passphrase_login_params():
    """Return KDF salt and challenge for passphrase sign-in without user enumeration."""
    if not has_valid_entry_gate():
        return uniform_404()
    data = request.get_json(silent=True) or {}
    display_name = (data.get("display_name") or "").strip()

    acc = None
    vault = None
    if display_name:
        acc = db.session.scalar(
            select(Account).where(
                func.lower(Account.display_name) == display_name.lower(),
                Account.status == "approved",
            )
        )
        if acc is not None:
            vault = db.session.get(AccountVault, acc.id)

    if acc is not None and vault is not None:
        salt = vault.kdf_salt
        acc_id_str = str(acc.id)
    else:
        secret = str(current_app.config.get("SECRET_KEY", "")).encode("utf-8")
        salt = hmac.new(secret, f"fake-kdf:{display_name.lower()}".encode("utf-8"), hashlib.sha256).digest()[:16]
        acc_id_str = None

    challenge_raw = secrets.token_bytes(32)
    challenge_id, _ = issue_challenge(
        "passphrase_login",
        {"account_id": acc_id_str, "challenge_b64": _b64u_encode(challenge_raw)},
        ttl_seconds=120,
    )
    return jsonify(
        {
            "challenge_id": challenge_id,
            "challenge": _b64u_encode(challenge_raw),
            "kdf_salt": _b64u_encode(salt),
        }
    ), 200


@auth_bp.post("/v1/auth/passphrase")
@limiter.limit("5 per 5 minutes")
def passphrase_login():
    """Sign in via HKDF auth_proof (Office/any-device chat) and return encrypted key vault."""
    if not has_valid_entry_gate():
        return uniform_404()
    data = request.get_json(silent=True) or {}
    generic_err = {"error": "We could not sign you in. Check your name and passphrase."}

    chg = consume_challenge("passphrase_login", data.get("challenge_id"))
    if chg is None:
        return jsonify(generic_err), 401
    _chg_bytes, payload = chg

    try:
        auth_proof = _b64u_decode(data.get("auth_proof") or "")
    except Exception:
        auth_proof = b""
    if len(auth_proof) != 32:
        # Constant-time work even on malformed auth_proof.
        _scrypt_digest(b"\x00" * 32, b"\x00" * 16)
        return jsonify(generic_err), 401

    acc_id = payload.get("account_id")
    acc = db.session.get(Account, uuid.UUID(acc_id)) if acc_id else None
    vault = db.session.get(AccountVault, acc.id) if (acc is not None and acc.status == "approved") else None

    if acc is None or vault is None:
        _scrypt_digest(auth_proof, b"\x00" * 16)
        log_audit_event("passphrase_login_failed", "failure", meta={"reason": "invalid_or_missing_vault"}, commit=True)
        return jsonify(generic_err), 401

    computed_hash = _scrypt_digest(auth_proof, vault.auth_salt)
    if not secrets.compare_digest(computed_hash, vault.auth_hash):
        log_audit_event("passphrase_login_failed", "failure", actor_account_id=acc.id, meta={"reason": "bad_proof"}, commit=True)
        return jsonify(generic_err), 401

    expected_challenge = _b64u_decode(payload["challenge_b64"])
    device, dev_err = _verify_or_bind_device(
        acc,
        data,
        expected_challenge,
        new_device_state="trusted",
        new_device_method="passphrase",
    )
    if device is None:
        log_audit_event(
            "passphrase_login_failed",
            "failure",
            actor_account_id=acc.id,
            meta={"reason": dev_err or "device_invalid"},
            commit=True,
        )
        return jsonify(generic_err), 401

    raw_sid, raw_csrf, _sess = create_server_session(acc.id, device.id)
    log_audit_event(
        "passphrase_login_success",
        "success",
        actor_account_id=acc.id,
        meta={"device_id": str(device.id), "method": "passphrase"},
    )
    db.session.commit()

    resp = make_response(
        jsonify(
            {
                "ok": True,
                "redirect": "/chat",
                "device_id": str(device.id),
                "device_state": device.state,
                "csrf_token": raw_csrf,
                "encrypted_vault": _b64u_encode(vault.encrypted_vault),
            }
        ),
        200,
    )
    set_session_cookie(resp, raw_sid)
    return resp


@auth_bp.post("/v1/auth/unlock/params")
@require_auth(require_trusted_device=False, allow_locked=True)
@limiter.limit("10 per minute")
def unlock_passphrase_params():
    """Return current account's KDF salt so /lock can derive auth_proof in the browser."""
    vault = db.session.get(AccountVault, g.current_account.id)
    if vault is None:
        return jsonify({"has_vault": False}), 200
    return jsonify({"has_vault": True, "kdf_salt": _b64u_encode(vault.kdf_salt)}), 200


@auth_bp.post("/v1/auth/unlock/passphrase")
@require_auth(require_trusted_device=False, allow_locked=True)
@limiter.limit("5 per 5 minutes")
def unlock_passphrase():
    """Verify master passphrase on the lock screen (does NOT grant WebAuthn step-up)."""
    data = request.get_json(silent=True) or {}
    vault = db.session.get(AccountVault, g.current_account.id)
    if vault is None:
        return jsonify({"error": "Passphrase unlock is not set up."}), 400

    try:
        auth_proof = _b64u_decode(data.get("auth_proof") or "")
    except Exception:
        auth_proof = b""
    if len(auth_proof) != 32:
        _scrypt_digest(b"\x00" * 32, b"\x00" * 16)
        return jsonify({"error": "Passphrase did not match."}), 401

    computed_hash = _scrypt_digest(auth_proof, vault.auth_salt)
    if not secrets.compare_digest(computed_hash, vault.auth_hash):
        log_audit_event(
            "unlock_passphrase_failed",
            "failure",
            actor_account_id=g.current_account.id,
            commit=True,
        )
        return jsonify({"error": "Passphrase did not match."}), 401

    g.current_session.locked_at = None
    log_audit_event(
        "unlock_passphrase_success",
        "success",
        actor_account_id=g.current_account.id,
        commit=True,
    )
    return jsonify({"ok": True, "redirect": "/chat"}), 200
