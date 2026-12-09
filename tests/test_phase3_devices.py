"""Phase 3 tests: 2nd-device QR/code pairing, device revocation, session revocation."""

from __future__ import annotations

import base64

from nacl.signing import SigningKey

from tests.test_login_gate import VirtualPasskey, _b64u_dec, _step_up
from tests.test_phase2_e2ee import _setup_two_users_with_ed25519


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def test_paired_second_device_flow_and_revocation(app):
    ctx = _setup_two_users_with_ed25519(app)
    oc = ctx["owner"]["client"]
    o_csrf = ctx["owner"]["csrf"]
    o_pk = ctx["owner"]["pk"]

    # Second device logs in with owner's passkey + new device key.
    dev2_client = app.test_client()
    dev2_sk = SigningKey.generate()

    lopt = dev2_client.post(
        "/v1/auth/login/options",
        json={"display_name": "Aditi"},
        base_url="https://localhost:5000",
    ).get_json()
    chal_bytes = base64.urlsafe_b64decode(
        lopt["options"]["challenge"] + "=" * ((4 - len(lopt["options"]["challenge"]) % 4) % 4)
    )
    assertion = o_pk.create_assertion_credential(lopt["options"]["challenge"])
    dev2_sig = dev2_sk.sign(chal_bytes).signature

    lr2 = dev2_client.post(
        "/v1/auth/login",
        json={
            "challenge_id": lopt["challenge_id"],
            "credential": assertion,
            "public_identity_key": _b64u(bytes(ctx["owner"]["id_sk"].verify_key)),
            "public_device_key": _b64u(bytes(dev2_sk.verify_key)),
            "device_signature": _b64u(dev2_sig),
        },
        base_url="https://localhost:5000",
    )
    assert lr2.status_code == 200
    d2_data = lr2.get_json()
    assert d2_data["redirect"] == "/devices/add"
    assert d2_data["device_state"] == "pending"
    d2_csrf = d2_data["csrf_token"]
    d2_id = d2_data["device_id"]

    # Pending 2nd device cannot reach /chat (404), can view /devices/add (200).
    assert dev2_client.get("/chat", base_url="https://localhost:5000").status_code == 404
    assert dev2_client.get("/devices/add", base_url="https://localhost:5000").status_code == 200

    pair_r = dev2_client.post(
        "/v1/devices/pairing",
        headers={"X-CSRF-Token": d2_csrf, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    )
    assert pair_r.status_code == 201
    code = pair_r.get_json()["code"]

    # Wrong code is rejected.
    _step_up(oc, o_csrf, o_pk)
    bad = oc.post(
        "/v1/devices/pairing/approve",
        headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
        json={"code": "000000" if code != "000000" else "999999"},
        base_url="https://localhost:5000",
    )
    assert bad.status_code == 400

    # Correct 6-digit code approves 2nd device.
    good = oc.post(
        "/v1/devices/pairing/approve",
        headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
        json={"code": code},
        base_url="https://localhost:5000",
    )
    assert good.status_code == 200
    assert good.get_json()["state"] == "trusted"

    # Now 2nd device can reach /chat and /devices!
    assert dev2_client.get("/chat", base_url="https://localhost:5000").status_code == 200
    assert oc.get("/devices", base_url="https://localhost:5000").status_code == 200

    # Revoking 2nd device terminates its session immediately.
    rev = oc.post(
        f"/v1/devices/{d2_id}/revoke",
        headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    )
    assert rev.status_code == 200
    assert dev2_client.get("/chat", base_url="https://localhost:5000").status_code == 404


def test_list_and_revoke_session_endpoint(app):
    ctx = _setup_two_users_with_ed25519(app)
    oc = ctx["owner"]["client"]
    pc = ctx["partner"]["client"]
    o_csrf = ctx["owner"]["csrf"]

    sess_list = oc.get("/v1/sessions", base_url="https://localhost:5000").get_json()["sessions"]
    partner_sess = next(s for s in sess_list if s["device_id"] == ctx["partner"]["dev_id"])

    _step_up(oc, o_csrf, ctx["owner"]["pk"])
    r = oc.post(
        f"/v1/sessions/{partner_sess['ref']}/revoke",
        headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    )
    assert r.status_code == 200
    assert pc.get("/chat", base_url="https://localhost:5000").status_code == 404


def test_device_passkey_link_without_cloud_sync(app):
    ctx = _setup_two_users_with_ed25519(app)
    pc = ctx["partner"]["client"]
    p_csrf = ctx["partner"]["csrf"]

    # Step-up required to mint a 5-min setup link.
    no_su = pc.post(
        "/v1/devices/passkey-link",
        headers={"X-CSRF-Token": p_csrf, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    )
    assert no_su.status_code == 403
    assert no_su.get_json()["step_up_required"] is True

    _step_up(pc, p_csrf, ctx["partner"]["pk"])
    link_r = pc.post(
        "/v1/devices/passkey-link",
        headers={"X-CSRF-Token": p_csrf, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    )
    assert link_r.status_code == 201
    setup_token = link_r.get_json()["token"]
    assert setup_token in link_r.get_json()["enroll_url"]

    # Phone / Office PC registers its own local passkey using the 5-min token.
    office_client = app.test_client()
    office_pk = VirtualPasskey()
    office_dev_sk = SigningKey.generate()
    office_id_sk = SigningKey.generate()

    opt_r = office_client.post(
        "/v1/auth/passkeys/options",
        json={"enrollment_token": setup_token},
        base_url="https://localhost:5000",
    )
    assert opt_r.status_code == 200
    opt_body = opt_r.get_json()

    # Single-use token cannot be reused.
    assert (
        office_client.post(
            "/v1/auth/passkeys/options",
            json={"enrollment_token": setup_token},
            base_url="https://localhost:5000",
        ).status_code
        == 404
    )

    reg_cred = office_pk.create_registration_credential(opt_body["options"]["challenge"])
    reg_r = office_client.post(
        "/v1/auth/passkeys",
        json={"challenge_id": opt_body["challenge_id"], "credential": reg_cred},
        base_url="https://localhost:5000",
    )
    assert reg_r.status_code == 201
    assert reg_r.get_json()["display_name"] == "Meera"

    # Office PC logs in with its new local passkey -> pending device -> /devices/add.
    lo = office_client.post(
        "/v1/auth/login/options",
        json={"display_name": "Meera"},
        base_url="https://localhost:5000",
    ).get_json()
    chal_raw = _b64u_dec(lo["options"]["challenge"])
    login_r = office_client.post(
        "/v1/auth/login",
        json={
            "challenge_id": lo["challenge_id"],
            "credential": office_pk.create_assertion_credential(lo["options"]["challenge"]),
            "public_identity_key": _b64u(bytes(office_id_sk.verify_key)),
            "public_device_key": _b64u(bytes(office_dev_sk.verify_key)),
            "device_signature": _b64u(office_dev_sk.sign(chal_raw).signature),
        },
        base_url="https://localhost:5000",
    )
    assert login_r.status_code == 200
    assert login_r.get_json()["redirect"] == "/devices/add"
    office_csrf = login_r.get_json()["csrf_token"]

    # Pairing code still required before reaching /chat.
    assert office_client.get("/chat", base_url="https://localhost:5000").status_code == 404
    pair_r = office_client.post(
        "/v1/devices/pairing",
        headers={"X-CSRF-Token": office_csrf, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    )
    assert pair_r.status_code == 201
    code = pair_r.get_json()["code"]

    good = pc.post(
        "/v1/devices/pairing/approve",
        headers={"X-CSRF-Token": p_csrf, "Origin": "https://localhost:5000"},
        json={"code": code},
        base_url="https://localhost:5000",
    )
    assert good.status_code == 200
    assert office_client.get("/chat", base_url="https://localhost:5000").status_code == 200
