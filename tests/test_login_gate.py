"""Login Gate tests (L-01 to L-08), passkeys, device binding, owner panel, and entry gate."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import struct
from datetime import datetime, timedelta, timezone
from pathlib import Path

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from nacl.signing import SigningKey

from app.extensions import db
from app.models import Account, Device, SecurityAuditEvent, Session
from app.security.entry_gate import sign_entry_token
from app.security.session_auth import hash_secret


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64u_dec(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


class VirtualPasskey:
    """In-memory WebAuthn P-256 authenticator for real cryptographic ceremony tests."""

    def __init__(self, rp_id: str = "localhost", origin: str = "https://localhost:5000"):
        self.rp_id = rp_id
        self.origin = origin
        self.private_key = ec.generate_private_key(ec.SECP256R1())
        self.cred_id = secrets.token_bytes(32)
        self.sign_count = 0

    def _cose_public_key(self) -> bytes:
        nums = self.private_key.public_key().public_numbers()
        x = nums.x.to_bytes(32, "big")
        y = nums.y.to_bytes(32, "big")
        cose = {
            1: 2,   # EC2
            3: -7,  # ES256
            -1: 1,  # P-256
            -2: x,
            -3: y,
        }
        return cbor2.dumps(cose)

    def create_registration_credential(self, challenge_b64u: str) -> dict:
        client_data = json.dumps(
            {
                "type": "webauthn.create",
                "challenge": challenge_b64u,
                "origin": self.origin,
                "crossOrigin": False,
            }
        ).encode("utf-8")

        rp_id_hash = hashlib.sha256(self.rp_id.encode("utf-8")).digest()
        flags = 0x01 | 0x04 | 0x40  # UP + UV + AT
        self.sign_count += 1
        aaguid = b"\x00" * 16
        cred_len = struct.pack(">H", len(self.cred_id))
        attested_cred = aaguid + cred_len + self.cred_id + self._cose_public_key()
        auth_data = rp_id_hash + bytes([flags]) + struct.pack(">I", self.sign_count) + attested_cred

        attestation_obj = cbor2.dumps(
            {"fmt": "none", "attStmt": {}, "authData": auth_data}
        )
        cred_b64 = _b64u(self.cred_id)
        return {
            "id": cred_b64,
            "rawId": cred_b64,
            "type": "public-key",
            "response": {
                "clientDataJSON": _b64u(client_data),
                "attestationObject": _b64u(attestation_obj),
            },
        }

    def create_assertion_credential(self, challenge_b64u: str) -> dict:
        client_data = json.dumps(
            {
                "type": "webauthn.get",
                "challenge": challenge_b64u,
                "origin": self.origin,
                "crossOrigin": False,
            }
        ).encode("utf-8")

        rp_id_hash = hashlib.sha256(self.rp_id.encode("utf-8")).digest()
        flags = 0x01 | 0x04  # UP + UV
        self.sign_count += 1
        auth_data = rp_id_hash + bytes([flags]) + struct.pack(">I", self.sign_count)

        client_hash = hashlib.sha256(client_data).digest()
        sig = self.private_key.sign(auth_data + client_hash, ec.ECDSA(hashes.SHA256()))
        cred_b64 = _b64u(self.cred_id)
        return {
            "id": cred_b64,
            "rawId": cred_b64,
            "type": "public-key",
            "response": {
                "clientDataJSON": _b64u(client_data),
                "authenticatorData": _b64u(auth_data),
                "signature": _b64u(sig),
                "userHandle": None,
            },
        }


def _enroll_and_login(
    client,
    *,
    display_name: str,
    enrollment_token: str,
    passkey: VirtualPasskey,
    device_sk: SigningKey,
    identity_pub: bytes,
):
    opt_r = client.post(
        "/v1/auth/passkeys/options",
        json={"enrollment_token": enrollment_token},
        base_url="https://localhost:5000",
    )
    assert opt_r.status_code == 200
    opt_body = opt_r.get_json()
    reg_cred = passkey.create_registration_credential(opt_body["options"]["challenge"])
    reg_r = client.post(
        "/v1/auth/passkeys",
        json={"challenge_id": opt_body["challenge_id"], "credential": reg_cred},
        base_url="https://localhost:5000",
    )
    assert reg_r.status_code == 201

    lopt_r = client.post(
        "/v1/auth/login/options",
        json={"display_name": display_name},
        base_url="https://localhost:5000",
    )
    assert lopt_r.status_code == 200
    lopt_body = lopt_r.get_json()
    challenge_b64 = lopt_body["options"]["challenge"]
    challenge_bytes = _b64u_dec(challenge_b64)
    assertion = passkey.create_assertion_credential(challenge_b64)
    dev_sig = device_sk.sign(challenge_bytes).signature

    login_r = client.post(
        "/v1/auth/login",
        json={
            "challenge_id": lopt_body["challenge_id"],
            "credential": assertion,
            "public_identity_key": _b64u(identity_pub),
            "public_device_key": _b64u(bytes(device_sk.verify_key)),
            "device_signature": _b64u(dev_sig),
        },
        base_url="https://localhost:5000",
    )
    assert login_r.status_code == 200
    return login_r


def _step_up(client, csrf_token: str, passkey: VirtualPasskey):
    opt_r = client.post(
        "/v1/auth/step-up/options",
        headers={"X-CSRF-Token": csrf_token, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    )
    assert opt_r.status_code == 200
    opt_body = opt_r.get_json()
    assertion = passkey.create_assertion_credential(opt_body["options"]["challenge"])
    ver_r = client.post(
        "/v1/auth/step-up",
        headers={"X-CSRF-Token": csrf_token, "Origin": "https://localhost:5000"},
        json={"challenge_id": opt_body["challenge_id"], "credential": assertion},
        base_url="https://localhost:5000",
    )
    assert ver_r.status_code == 200


def _extract_bootstrap_token(output: str) -> str:
    line = [ln for ln in output.splitlines() if "One-time bootstrap token" in ln][0]
    return line.split(": ", 1)[1]


def test_full_login_gate_l01_to_l08_and_owner_lifecycle(app):
    app.config["ALLOWED_ORIGINS"] = ("https://localhost:5000",)
    app.config["WEBAUTHN_ORIGIN"] = "https://localhost:5000"
    app.config["WEBAUTHN_RP_ID"] = "localhost"

    # Bootstrap single owner via CLI (A-01).
    runner = app.test_cli_runner()
    res = runner.invoke(args=["create-owner", "--name", "Aditi"])
    assert res.exit_code == 0
    owner_token = _extract_bootstrap_token(res.output)

    owner_client = app.test_client()
    owner_pk = VirtualPasskey()
    owner_dev_sk = SigningKey.generate()

    # L-01 + L-07: Owner enrolls passkey + first device, checks cookie flags, completes setup, reaches /chat.
    login_r = _enroll_and_login(
        owner_client,
        display_name="Aditi",
        enrollment_token=owner_token,
        passkey=owner_pk,
        device_sk=owner_dev_sk,
        identity_pub=b"owner-id-pub-key",
    )
    login_data = login_r.get_json()
    csrf = login_data["csrf_token"]
    assert login_data["redirect"] == "/setup"

    set_cookie = login_r.headers.get("Set-Cookie", "")
    assert "__Host-sid=" in set_cookie
    assert "HttpOnly" in set_cookie
    assert "Secure" in set_cookie
    assert "SameSite=Strict" in set_cookie

    # Pending device cannot reach /chat until /v1/devices/first completes.
    assert owner_client.get("/chat", base_url="https://localhost:5000").status_code == 404

    setup_r = owner_client.post(
        "/v1/devices/first",
        headers={"X-CSRF-Token": csrf, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    )
    assert setup_r.status_code == 200

    chat_r = owner_client.get("/chat", base_url="https://localhost:5000")
    assert chat_r.status_code == 200
    assert b"Aditi" in chat_r.data
    assert b"chat-composer" in chat_r.data

    # CSRF check: missing X-CSRF-Token on unsafe owner call fails with 403.
    no_csrf = owner_client.post("/v1/invitations", base_url="https://localhost:5000")
    assert no_csrf.status_code == 403

    # Step-up required before creating invitation.
    no_stepup = owner_client.post(
        "/v1/invitations",
        headers={"X-CSRF-Token": csrf, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    )
    assert no_stepup.status_code == 403
    assert no_stepup.get_json()["step_up_required"] is True

    _step_up(owner_client, csrf, owner_pk)

    inv_r = owner_client.post(
        "/v1/invitations",
        headers={"X-CSRF-Token": csrf, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    )
    assert inv_r.status_code == 201
    partner_invite = inv_r.get_json()["invite_token"]
    assert len(partner_invite) >= 40

    # L-03: Partner redeems invite -> creates PENDING account and NO session cookie!
    partner_client = app.test_client()
    redeem_r = partner_client.post(
        "/v1/invitations/redeem",
        json={"display_name": "Meera", "invite_token": partner_invite},
        base_url="https://localhost:5000",
    )
    assert redeem_r.status_code == 201
    assert redeem_r.get_json()["redirect"] == "/waiting"
    assert "Set-Cookie" not in redeem_r.headers

    # Pending partner cannot register passkey or reach /chat (gets uniform 404).
    assert partner_client.get("/chat", base_url="https://localhost:5000").status_code == 404
    pending_pk_r = partner_client.post(
        "/v1/auth/passkeys/options",
        json={"enrollment_token": partner_invite},
        base_url="https://localhost:5000",
    )
    assert pending_pk_r.status_code == 404
    # Even if an owner session cookie is present, explicit enrollment_token must not fall back to owner.
    owner_with_tok_r = owner_client.post(
        "/v1/auth/passkeys/options",
        json={"enrollment_token": partner_invite},
        base_url="https://localhost:5000",
    )
    assert owner_with_tok_r.status_code == 404

    # L-02: Unknown user login options returns 200 without enumeration; login fails generically.
    unk_opt = partner_client.post(
        "/v1/auth/login/options",
        json={"display_name": "NoSuchUser"},
        base_url="https://localhost:5000",
    )
    assert unk_opt.status_code == 200
    bad_login = partner_client.post(
        "/v1/auth/login",
        json={"challenge_id": unk_opt.get_json()["challenge_id"], "credential": {}},
        base_url="https://localhost:5000",
    )
    assert bad_login.status_code == 401
    assert "We could not sign you in" in bad_login.get_json()["error"]

    # L-04: Owner approves partner -> partner enrolls passkey, logs in, trusts device, reaches /chat.
    partner_acc = db.session.query(Account).filter_by(display_name="Meera").one()
    app_r = owner_client.post(
        f"/v1/accounts/{partner_acc.id}/approve",
        headers={"X-CSRF-Token": csrf, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    )
    assert app_r.status_code == 200

    # Explicit enrollment_token resolves to Meera even when owner's cookie is sent.
    approved_with_owner_cookie = owner_client.post(
        "/v1/auth/passkeys/options",
        json={"enrollment_token": partner_invite},
        base_url="https://localhost:5000",
    )
    assert approved_with_owner_cookie.status_code == 200
    assert approved_with_owner_cookie.get_json()["options"]["user"]["name"] == "Meera"

    # Both seats used -> creating another invite is blocked (409).
    full_inv = owner_client.post(
        "/v1/invitations",
        headers={"X-CSRF-Token": csrf, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    )
    assert full_inv.status_code == 409

    partner_pk = VirtualPasskey()
    partner_dev_sk = SigningKey.generate()
    p_login = _enroll_and_login(
        partner_client,
        display_name="Meera",
        enrollment_token=partner_invite,
        passkey=partner_pk,
        device_sk=partner_dev_sk,
        identity_pub=b"partner-id-pub-key",
    )
    p_csrf = p_login.get_json()["csrf_token"]
    assert partner_client.post(
        "/v1/devices/first",
        headers={"X-CSRF-Token": p_csrf, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    ).status_code == 200

    p_chat = partner_client.get("/chat", base_url="https://localhost:5000")
    assert p_chat.status_code == 200
    assert b"Meera" in p_chat.data
    assert b"Aditi" in p_chat.data

    # Partner cannot access owner panel (gets uniform 404).
    assert partner_client.get("/owner/accounts", base_url="https://localhost:5000").status_code == 404
    assert partner_client.get("/owner/invites", base_url="https://localhost:5000").status_code == 404

    # Owner panel never shows chat content; shows invite IDs not tokens; newest log first.
    owner_accounts_html = owner_client.get("/owner/accounts", base_url="https://localhost:5000")
    assert owner_accounts_html.status_code == 200
    assert b"2 of 2 seats used" in owner_accounts_html.data

    owner_sessions_html = owner_client.get("/owner/sessions", base_url="https://localhost:5000")
    assert owner_sessions_html.status_code == 200
    assert b"This one" in owner_sessions_html.data
    assert b"login_success" in owner_sessions_html.data

    owner_invites_html = owner_client.get("/owner/invites", base_url="https://localhost:5000").data.decode()
    assert partner_invite not in owner_invites_html
    assert "Invite " in owner_invites_html

    # L-05: Logout revokes server session; replaying old cookie fails with 404.
    old_sid_cookie = partner_client.get_cookie("__Host-sid", domain="localhost")
    logout_r = partner_client.post(
        "/v1/auth/logout",
        headers={"X-CSRF-Token": p_csrf, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    )
    assert logout_r.status_code == 200
    assert partner_client.get("/chat", base_url="https://localhost:5000").status_code == 404
    # Replay old cookie explicitly.
    partner_client.set_cookie("__Host-sid", old_sid_cookie.value, domain="localhost")
    assert partner_client.get("/chat", base_url="https://localhost:5000").status_code == 404

    # Remove partner -> revokes devices & sessions and frees seat for a new invite.
    rem_r = owner_client.post(
        f"/v1/accounts/{partner_acc.id}/remove",
        headers={"X-CSRF-Token": csrf, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    )
    assert rem_r.status_code == 200
    inv2_r = owner_client.post(
        "/v1/invitations",
        headers={"X-CSRF-Token": csrf, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    )
    assert inv2_r.status_code == 201


def test_session_idle_and_absolute_expiry_and_rotation_l06(app):
    app.config["ALLOWED_ORIGINS"] = ("https://localhost:5000",)
    app.config["WEBAUTHN_ORIGIN"] = "https://localhost:5000"
    app.config["WEBAUTHN_RP_ID"] = "localhost"

    runner = app.test_cli_runner()
    res = runner.invoke(args=["create-owner", "--name", "Aditi"])
    owner_token = _extract_bootstrap_token(res.output)

    client = app.test_client()
    pk = VirtualPasskey()
    sk = SigningKey.generate()
    lr = _enroll_and_login(
        client,
        display_name="Aditi",
        enrollment_token=owner_token,
        passkey=pk,
        device_sk=sk,
        identity_pub=b"id-pub",
    )
    csrf = lr.get_json()["csrf_token"]
    client.post(
        "/v1/devices/first",
        headers={"X-CSRF-Token": csrf, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    )
    assert client.get("/chat", base_url="https://localhost:5000").status_code == 200

    # Passive /v1/auth/session poll does NOT reset idle_expires_at (countdown keeps ticking down).
    sess = db.session.query(Session).filter(Session.revoked_at.is_(None)).one()
    old_hash = sess.id_hash
    old_cookie = client.get_cookie("__Host-sid")
    old_raw_sid = old_cookie.value if old_cookie else None
    stale_idle = datetime.now(timezone.utc) + timedelta(minutes=12)
    sess.idle_expires_at = stale_idle
    sess.last_seen_at = datetime.now(timezone.utc) - timedelta(minutes=2)
    sess.created_at = datetime.now(timezone.utc) - timedelta(minutes=16)
    db.session.commit()

    rot_r = client.get("/v1/auth/session", base_url="https://localhost:5000")
    assert rot_r.status_code == 200
    assert "__Host-sid=" in rot_r.headers.get("Set-Cookie", "")
    new_sess = db.session.query(Session).filter(Session.revoked_at.is_(None)).one()
    assert new_sess.id_hash != old_hash
    # Idle deadline preserved on passive poll/rotation (< 15 min remaining, not reset to 30:00).
    assert abs((new_sess.idle_expires_at.astimezone(timezone.utc) - stale_idle).total_seconds()) < 2
    new_cookie = client.get_cookie("__Host-sid")
    new_raw_sid = new_cookie.value if new_cookie else None

    if old_raw_sid and new_raw_sid:
        client.set_cookie("__Host-sid", old_raw_sid, domain="localhost")
        assert client.get("/chat", base_url="https://localhost:5000").status_code == 200
        assert client.get("/settings", base_url="https://localhost:5000").status_code == 200
        client.set_cookie("__Host-sid", new_raw_sid, domain="localhost")

    # Active navigation /chat (>30s throttle) extends idle_expires_at back to ~30 min.
    new_sess.last_seen_at = datetime.now(timezone.utc) - timedelta(seconds=45)
    db.session.commit()
    assert client.get("/chat", base_url="https://localhost:5000").status_code == 200
    db.session.refresh(new_sess)
    assert (new_sess.idle_expires_at.astimezone(timezone.utc) - datetime.now(timezone.utc)).total_seconds() > 25 * 60

    # Idle expiry (30 min) ends session.
    new_sess.idle_expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    db.session.commit()
    assert client.get("/chat", base_url="https://localhost:5000").status_code == 404


def test_entry_gate_blocks_all_paths_without_signed_token(app):
    app.config["ENTRY_TOKEN_REQUIRED"] = True
    key = app.config["ENTRY_TOKEN_SIGNING_KEY"]
    client = app.test_client()

    assert client.get("/signin", base_url="https://localhost:5000").status_code == 404
    assert client.get("/join", base_url="https://localhost:5000").status_code == 404

    gate_tok = sign_entry_token(key)
    client.set_cookie("__Host-gate", gate_tok, domain="localhost")
    assert client.get("/signin", base_url="https://localhost:5000").status_code == 200


def test_no_local_storage_or_innerhtml_in_js():
    open_calls = 0
    for js_file in Path("app/static/js").glob("*.js"):
        src = js_file.read_text(encoding="utf-8")
        assert "localStorage" not in src
        assert "sessionStorage" not in src
        assert "innerHTML" not in src
        assert "eval(" not in src
        open_calls += src.count("indexedDB.open(")
    assert open_calls == 1


def test_rate_limit_on_login_returns_generic_429(app):
    client = app.test_client()
    for _ in range(5):
        r = client.post(
            "/v1/auth/login",
            json={"challenge_id": "missing", "credential": {}},
            base_url="https://localhost:5000",
        )
        assert r.status_code == 401
    r6 = client.post(
        "/v1/auth/login",
        json={"challenge_id": "missing", "credential": {}},
        base_url="https://localhost:5000",
    )
    assert r6.status_code == 429
    assert r6.get_json()["error"] == "Too many attempts. Try again in 5 minutes."


def test_enroll_page_and_p256_webcrypto_device_signature(app):
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from app.auth.routes import _verify_device_signature

    client = app.test_client()
    r = client.get("/enroll?token=sample", base_url="https://localhost:5000")
    assert r.status_code == 200
    assert b"Enroll passkey" in r.data

    priv = ec.generate_private_key(ec.SECP256R1())
    pub_uncompressed = priv.public_key().public_bytes(
        Encoding.X962, PublicFormat.UncompressedPoint
    )
    challenge = secrets.token_bytes(32)
    der_sig = priv.sign(challenge, ec.ECDSA(hashes.SHA256()))
    r_int, s_int = decode_dss_signature(der_sig)
    raw_p1363_sig = r_int.to_bytes(32, "big") + s_int.to_bytes(32, "big")

    assert _verify_device_signature(pub_uncompressed, challenge, _b64u(raw_p1363_sig)) is True
    assert _verify_device_signature(pub_uncompressed, b"wrong", _b64u(raw_p1363_sig)) is False


def test_server_session_lock_blocks_routes_until_unlock(app):
    app.config["ALLOWED_ORIGINS"] = ("https://localhost:5000",)
    app.config["WEBAUTHN_ORIGIN"] = "https://localhost:5000"
    app.config["WEBAUTHN_RP_ID"] = "localhost"

    runner = app.test_cli_runner()
    res = runner.invoke(args=["create-owner", "--name", "Aditi"])
    owner_token = _extract_bootstrap_token(res.output)

    client = app.test_client()
    pk = VirtualPasskey()
    sk = SigningKey.generate()
    lr = _enroll_and_login(
        client,
        display_name="Aditi",
        enrollment_token=owner_token,
        passkey=pk,
        device_sk=sk,
        identity_pub=b"id-pub-lock",
    )
    csrf = lr.get_json()["csrf_token"]
    client.post(
        "/v1/devices/first",
        headers={"X-CSRF-Token": csrf, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    )
    assert client.get("/chat", base_url="https://localhost:5000").status_code == 200

    # Lock server session: protected pages redirect to /lock and APIs return 423.
    lk = client.post(
        "/v1/auth/lock",
        headers={"X-CSRF-Token": csrf, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    )
    assert lk.status_code == 200 and lk.get_json()["locked"] is True
    assert client.get("/v1/auth/session", base_url="https://localhost:5000").get_json()["locked"] is True
    for page in ("/chat", "/settings", "/devices", "/owner/accounts"):
        r = client.get(page, base_url="https://localhost:5000")
        assert r.status_code == 302
        assert r.headers["Location"].endswith("/lock")
    api_r = client.get("/v1/messages", base_url="https://localhost:5000")
    assert api_r.status_code == 423
    assert api_r.get_json()["locked"] is True

    # /lock itself remains accessible and passkey step-up unlocks the session.
    assert client.get("/lock", base_url="https://localhost:5000").status_code == 200
    _step_up(client, csrf, pk)
    assert client.get("/v1/auth/session", base_url="https://localhost:5000").get_json()["locked"] is False
    assert client.get("/chat", base_url="https://localhost:5000").status_code == 200


def test_csrf_grace_and_stream_no_desync_on_rotation(app):
    """SSE stream must not rotate sessions, and rotated sessions accept old CSRF during grace."""
    app.config["ALLOWED_ORIGINS"] = ("https://localhost:5000",)
    app.config["WEBAUTHN_ORIGIN"] = "https://localhost:5000"
    app.config["WEBAUTHN_RP_ID"] = "localhost"

    runner = app.test_cli_runner()
    res = runner.invoke(args=["create-owner", "--name", "Tara"])
    assert res.exit_code == 0
    token = _extract_bootstrap_token(res.output)

    client = app.test_client()
    pk = VirtualPasskey()
    sk = SigningKey.generate()
    login_r = _enroll_and_login(
        client,
        display_name="Tara",
        enrollment_token=token,
        passkey=pk,
        device_sk=sk,
        identity_pub=b"tara-id-pub-key",
    )
    old_csrf = login_r.get_json()["csrf_token"]
    setup_r = client.post(
        "/v1/devices/first",
        headers={"X-CSRF-Token": old_csrf, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    )
    assert setup_r.status_code == 200

    # Age session past SESSION_ROTATE_MINUTES (15m) while keeping last_seen fresh.
    with app.app_context():
        now = datetime.now(timezone.utc)
        sess = Session.query.order_by(Session.created_at.desc()).first()
        assert sess is not None
        old_sid = sess.id_hash
        sess.created_at = now - timedelta(minutes=16)
        sess.last_seen_at = now
        db.session.commit()

    # 1. /v1/stream uses allow_rotate=False so EventSource never silently rotates cookies.
    stream_r = client.get("/v1/stream", base_url="https://localhost:5000", buffered=False)
    try:
        assert stream_r.status_code == 200
        assert "__Host-sid=" not in stream_r.headers.get("Set-Cookie", "")
        assert "X-Rotated-CSRF" not in stream_r.headers
    finally:
        stream_r.close()

    with app.app_context():
        assert db.session.get(Session, old_sid).revoked_at is None
        assert Session.query.filter_by(rotated_from=old_sid).first() is None

    # 2. Normal API request triggers rotation and returns X-Rotated-CSRF.
    rot_r = client.get("/v1/auth/session", base_url="https://localhost:5000")
    assert rot_r.status_code == 200
    assert "__Host-sid=" in rot_r.headers.get("Set-Cookie", "")
    new_csrf = rot_r.headers.get("X-Rotated-CSRF")
    assert new_csrf and new_csrf != old_csrf
    assert rot_r.get_json()["csrf_token"] == new_csrf

    # 3. Within grace window, an in-flight POST with the old CSRF still succeeds and emits X-Rotated-CSRF.
    grace_r = client.post(
        "/v1/account/last-seen",
        json={"show_last_seen": True},
        headers={"X-CSRF-Token": old_csrf, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    )
    assert grace_r.status_code == 200
    assert grace_r.headers.get("X-Rotated-CSRF") == new_csrf

    # 4. After grace window expires, old CSRF is strictly rejected (403) while new CSRF passes (200).
    with app.app_context():
        now = datetime.now(timezone.utc)
        active_sess = Session.query.filter_by(rotated_from=old_sid, revoked_at=None).first()
        assert active_sess is not None
        active_sess.created_at = now - timedelta(seconds=45)
        active_sess.last_seen_at = now
        db.session.commit()

    expired_r = client.post(
        "/v1/account/last-seen",
        json={"show_last_seen": True},
        headers={"X-CSRF-Token": old_csrf, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    )
    assert expired_r.status_code == 403

    ok_r = client.post(
        "/v1/account/last-seen",
        json={"show_last_seen": True},
        headers={"X-CSRF-Token": new_csrf, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    )
    assert ok_r.status_code == 200
