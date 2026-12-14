"""Phase 2 tests: prekeys, signed device lists, fan-out ciphertext relay, lock/panic privacy."""

from __future__ import annotations

import base64
import json

from nacl.signing import SigningKey

from app.extensions import db
from app.models import Account, Device, MessageEnvelope
from tests.test_login_gate import VirtualPasskey, _enroll_and_login, _extract_bootstrap_token, _step_up


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _setup_two_users_with_ed25519(app):
    app.config["ALLOWED_ORIGINS"] = ("https://localhost:5000",)
    app.config["WEBAUTHN_ORIGIN"] = "https://localhost:5000"
    app.config["WEBAUTHN_RP_ID"] = "localhost"

    runner = app.test_cli_runner()
    res = runner.invoke(args=["create-owner", "--name", "Aditi"])
    owner_tok = _extract_bootstrap_token(res.output)

    owner_c = app.test_client()
    owner_pk = VirtualPasskey()
    owner_id_sk = SigningKey.generate()
    owner_dev_sk = SigningKey.generate()
    lr = _enroll_and_login(
        owner_c,
        display_name="Aditi",
        enrollment_token=owner_tok,
        passkey=owner_pk,
        device_sk=owner_dev_sk,
        identity_pub=bytes(owner_id_sk.verify_key),
    )
    o_csrf = lr.get_json()["csrf_token"]
    o_dev_id = lr.get_json()["device_id"]
    assert owner_c.post(
        "/v1/devices/first",
        headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    ).status_code == 200

    _step_up(owner_c, o_csrf, owner_pk)
    inv_tok = owner_c.post(
        "/v1/invitations",
        headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    ).get_json()["invite_token"]

    partner_c = app.test_client()
    assert partner_c.post(
        "/v1/invitations/redeem",
        json={"display_name": "Meera", "invite_token": inv_tok},
        base_url="https://localhost:5000",
    ).status_code == 201
    p_acc = db.session.query(Account).filter_by(display_name="Meera").one()
    assert owner_c.post(
        f"/v1/accounts/{p_acc.id}/approve",
        headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    ).status_code == 200

    partner_pk = VirtualPasskey()
    partner_id_sk = SigningKey.generate()
    partner_dev_sk = SigningKey.generate()
    plr = _enroll_and_login(
        partner_c,
        display_name="Meera",
        enrollment_token=inv_tok,
        passkey=partner_pk,
        device_sk=partner_dev_sk,
        identity_pub=bytes(partner_id_sk.verify_key),
    )
    p_csrf = plr.get_json()["csrf_token"]
    p_dev_id = plr.get_json()["device_id"]
    assert partner_c.post(
        "/v1/devices/first",
        headers={"X-CSRF-Token": p_csrf, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    ).status_code == 200

    return {
        "owner": {"client": owner_c, "csrf": o_csrf, "dev_id": o_dev_id, "id_sk": owner_id_sk, "pk": owner_pk},
        "partner": {"client": partner_c, "csrf": p_csrf, "dev_id": p_dev_id, "id_sk": partner_id_sk, "pk": partner_pk, "acc_id": str(p_acc.id)},
    }


def test_prekeys_signed_device_list_and_fanout_ciphertext_relay(app):
    ctx = _setup_two_users_with_ed25519(app)
    oc = ctx["owner"]["client"]
    pc = ctx["partner"]["client"]

    # Upload signed prekey + 2 OTPKs for partner.
    spk_pub = b"s" * 32
    spk_sig = ctx["partner"]["id_sk"].sign(spk_pub).signature
    r_pk = pc.post(
        f"/v1/devices/{ctx['partner']['dev_id']}/prekeys",
        headers={"X-CSRF-Token": ctx["partner"]["csrf"], "Origin": "https://localhost:5000"},
        json={
            "signed_prekey": {"public_key": _b64u(spk_pub), "signature": _b64u(spk_sig)},
            "one_time_prekeys": [_b64u(b"1" * 32), _b64u(b"2" * 32)],
        },
        base_url="https://localhost:5000",
    )
    assert r_pk.status_code == 201

    # Tampered signed prekey signature is rejected.
    bad_pk = pc.post(
        f"/v1/devices/{ctx['partner']['dev_id']}/prekeys",
        headers={"X-CSRF-Token": ctx["partner"]["csrf"], "Origin": "https://localhost:5000"},
        json={"signed_prekey": {"public_key": _b64u(spk_pub), "signature": _b64u(b"x" * 64)}},
        base_url="https://localhost:5000",
    )
    assert bad_pk.status_code == 400

    # Signed device list publish + downgrade/forged signature rejection.
    dl_bytes = json.dumps({"version": 1, "devices": [{"id": ctx["partner"]["dev_id"]}]}).encode()
    dl_sig = ctx["partner"]["id_sk"].sign(dl_bytes).signature
    assert pc.post(
        "/v1/accounts/device-list",
        headers={"X-CSRF-Token": ctx["partner"]["csrf"], "Origin": "https://localhost:5000"},
        json={"version": 1, "signed_list": _b64u(dl_bytes), "signature": _b64u(dl_sig)},
        base_url="https://localhost:5000",
    ).status_code == 201

    # Replaying version=1 is rejected (409).
    assert pc.post(
        "/v1/accounts/device-list",
        headers={"X-CSRF-Token": ctx["partner"]["csrf"], "Origin": "https://localhost:5000"},
        json={"version": 1, "signed_list": _b64u(dl_bytes), "signature": _b64u(dl_sig)},
        base_url="https://localhost:5000",
    ).status_code == 409

    # Key bundle pops 1 OTPK at a time.
    kb1 = oc.get(f"/v1/accounts/{ctx['partner']['acc_id']}/key-bundle", base_url="https://localhost:5000").get_json()
    kb2 = oc.get(f"/v1/accounts/{ctx['partner']['acc_id']}/key-bundle", base_url="https://localhost:5000").get_json()
    assert kb1["devices"][0]["one_time_prekey"]["public_key"] != kb2["devices"][0]["one_time_prekey"]["public_key"]

    # Send per-device ciphertext fan-out from owner -> both devices.
    conv = oc.get("/v1/conversations/current", base_url="https://localhost:5000").get_json()
    conv_id = conv["conversation_id"]
    send_r = oc.post(
        "/v1/messages",
        headers={"X-CSRF-Token": ctx["owner"]["csrf"], "Origin": "https://localhost:5000"},
        json={
            "conversation_id": conv_id,
            "idempotency_key": "msg-1",
            "protocol_version": 1,
            "envelopes": [
                {"recipient_device_id": ctx["partner"]["dev_id"], "ciphertext": _b64u(b"cipher-for-meera")},
                {"recipient_device_id": ctx["owner"]["dev_id"], "ciphertext": _b64u(b"cipher-for-aditi")},
            ],
        },
        base_url="https://localhost:5000",
    )
    assert send_r.status_code == 201

    # Idempotent retry does not duplicate rows.
    retry_r = oc.post(
        "/v1/messages",
        headers={"X-CSRF-Token": ctx["owner"]["csrf"], "Origin": "https://localhost:5000"},
        json={
            "conversation_id": conv_id,
            "idempotency_key": "msg-1",
            "protocol_version": 1,
            "envelopes": [
                {"recipient_device_id": ctx["partner"]["dev_id"], "ciphertext": _b64u(b"cipher-for-meera")},
            ],
        },
        base_url="https://localhost:5000",
    )
    assert retry_r.status_code == 201
    assert db.session.query(MessageEnvelope).count() == 2

    # Partner fetches their device inbox with server-sourced sender_display_name.
    inbox = pc.get("/v1/messages?cursor=0", base_url="https://localhost:5000").get_json()
    assert len(inbox["messages"]) == 1
    assert inbox["messages"][0]["sender_display_name"] == "Aditi"
    assert inbox["messages"][0]["ciphertext"] == _b64u(b"cipher-for-meera")

    # Partner cannot delete owner's server message envelopes.
    p_del = pc.post(
        "/v1/messages/delete",
        headers={"X-CSRF-Token": ctx["partner"]["csrf"], "Origin": "https://localhost:5000"},
        json={"conversation_id": conv_id, "idempotency_key": "msg-1"},
        base_url="https://localhost:5000",
    )
    assert p_del.status_code == 200
    assert p_del.get_json()["deleted"] == 0

    # Owner deletes their own message envelopes across all recipient devices.
    o_del = oc.post(
        "/v1/messages/delete",
        headers={"X-CSRF-Token": ctx["owner"]["csrf"], "Origin": "https://localhost:5000"},
        json={"conversation_id": conv_id, "idempotency_key": "msg-1"},
        base_url="https://localhost:5000",
    )
    assert o_del.status_code == 200
    assert o_del.get_json()["deleted"] == 2
    assert db.session.query(MessageEnvelope).count() == 0


def test_phase2_screens_and_lock_panic_privacy(app):
    ctx = _setup_two_users_with_ed25519(app)
    oc = ctx["owner"]["client"]

    for path in ("/chat", "/verify", "/settings", "/states/key_changed"):
        r = oc.get(path, base_url="https://localhost:5000")
        assert r.status_code == 200
        assert b"<title>Duet</title>" in r.data
        assert b"favicon.svg" in r.data

    # PWA manifest exposes Web Share Target + CSP allows manifest-src 'self'.
    mf = oc.get("/manifest.webmanifest", base_url="https://localhost:5000")
    assert mf.status_code == 200
    assert "manifest-src 'self'" in mf.headers["Content-Security-Policy"]
    mf_json = mf.get_json()
    assert mf_json["share_target"]["action"] == "/chat"
    assert mf_json["share_target"]["params"]["url"] == "share_url"
    assert oc.get("/chat?share_url=https://www.instagram.com/reel/abc/", base_url="https://localhost:5000").status_code == 200

    # Lock and panic screens must contain no product name and no user names, and lock the active session.
    lock_r = oc.get("/lock", base_url="https://localhost:5000")
    assert lock_r.status_code == 200
    assert b"<title>Untitled</title>" in lock_r.data
    assert b"favicon.svg" not in lock_r.data
    assert b"manifest.webmanifest" not in lock_r.data
    assert b"Duet" not in lock_r.data
    assert b"Aditi" not in lock_r.data
    assert b"Meera" not in lock_r.data

    panic_r = oc.get("/panic", base_url="https://localhost:5000")
    assert panic_r.status_code == 200
    assert b"<title>Untitled</title>" in panic_r.data
    assert b"favicon.svg" not in panic_r.data
    assert b"manifest.webmanifest" not in panic_r.data
    assert b"Untitled note" in panic_r.data
    assert b"Duet" not in panic_r.data
    assert b"Aditi" not in panic_r.data
    assert oc.get("/chat", base_url="https://localhost:5000").status_code == 302

    # Unauthenticated client gets uniform 404 on chat/verify/settings/messages.
    anon = app.test_client()
    for hidden in ("/chat", "/verify", "/settings", "/v1/messages", "/v1/conversations/current"):
        assert anon.get(hidden, base_url="https://localhost:5000").status_code == 404

    # Static .mjs vendor modules must serve JavaScript MIME type for strict browser module checks.
    for mod in (
        "/static/vendor/sodium/libsodium-wrappers.mjs",
        "/static/vendor/sodium/libsodium.mjs",
    ):
        mr = anon.get(mod, base_url="https://localhost:5000")
        assert mr.status_code == 200
        assert "javascript" in mr.headers["Content-Type"].lower()
