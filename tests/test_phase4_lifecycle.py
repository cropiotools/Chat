"""Phase 4 tests: encrypted attachments (100 MB cap), backups, disappearing messages, export & delete."""

from __future__ import annotations

import base64
import hashlib
import uuid
from datetime import datetime, timedelta, timezone

from app.extensions import db
from app.models import Account, BackupVersion, MessageEnvelope
from tests.test_login_gate import _step_up
from tests.test_phase2_e2ee import _setup_two_users_with_ed25519


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def test_encrypted_attachment_upload_download_and_100mb_cap(app, tmp_path):
    app.instance_path = str(tmp_path)
    ctx = _setup_two_users_with_ed25519(app)
    oc = ctx["owner"]["client"]
    pc = ctx["partner"]["client"]
    o_csrf = ctx["owner"]["csrf"]

    conv = oc.get("/v1/conversations/current", base_url="https://localhost:5000").get_json()
    conv_id = conv["conversation_id"]

    # Reject > 100 MB (104,857,600 bytes).
    too_big = oc.post(
        "/v1/attachments/init",
        headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
        json={
            "conversation_id": conv_id,
            "encrypted_manifest": _b64u(b"manifest"),
            "expected_ciphertext_bytes": 104_857_601,
        },
        base_url="https://localhost:5000",
    )
    assert too_big.status_code == 413
    assert too_big.get_json()["error"] == "This file is over 100 MB."

    # Valid chunked ciphertext upload -> partner downloads; anonymous gets 404.
    cipher_chunk = b"\x01\x02\x03ciphertext-bytes"
    init_r = oc.post(
        "/v1/attachments/init",
        headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
        json={
            "conversation_id": conv_id,
            "encrypted_manifest": _b64u(b'{"chunks":1}'),
            "expected_ciphertext_bytes": len(cipher_chunk),
        },
        base_url="https://localhost:5000",
    )
    assert init_r.status_code == 201
    att_id = init_r.get_json()["attachment_id"]
    up_tok = init_r.get_json()["upload_token"]

    put_r = oc.put(
        f"/v1/attachments/{att_id}/chunk",
        headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
        data=cipher_chunk,
        base_url="https://localhost:5000",
    )
    assert put_r.status_code == 200

    comp_r = oc.post(
        "/v1/attachments/complete",
        headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
        json={"upload_token": up_tok},
        base_url="https://localhost:5000",
    )
    assert comp_r.status_code == 201

    dl_r = pc.get(f"/v1/attachments/{att_id}", base_url="https://localhost:5000")
    assert dl_r.status_code == 200
    assert dl_r.data == cipher_chunk
    assert "no-store" in dl_r.headers["Cache-Control"]

    from datetime import datetime, timedelta, timezone
    from app.models.messaging import Attachment

    att_row = db.session.get(Attachment, uuid.UUID(att_id))
    assert att_row is not None
    assert att_row.ciphertext_blob == cipher_chunk
    assert att_row.retention_until is not None
    assert "retention_until" in comp_r.get_json()

    anon = app.test_client()
    assert anon.get(f"/v1/attachments/{att_id}", base_url="https://localhost:5000").status_code == 404

    # Expired attachment (past 3-day retention) returns 404 and removes itself from DB.
    att_row.retention_until = datetime.now(timezone.utc) - timedelta(seconds=5)
    db.session.commit()
    assert pc.get(f"/v1/attachments/{att_id}", base_url="https://localhost:5000").status_code == 404
    assert db.session.get(Attachment, uuid.UUID(att_id)) is None


def test_disappearing_messages_and_purge_cli(app):
    ctx = _setup_two_users_with_ed25519(app)
    oc = ctx["owner"]["client"]
    o_csrf = ctx["owner"]["csrf"]

    conv = oc.get("/v1/conversations/current", base_url="https://localhost:5000").get_json()
    conv_id = conv["conversation_id"]

    # Invalid duration rejected.
    bad = oc.post(
        f"/v1/conversations/{conv_id}/disappearing",
        headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
        json={"disappear_after_seconds": 42},
        base_url="https://localhost:5000",
    )
    assert bad.status_code == 400

    # Set 1 hour disappearing timer.
    ok = oc.post(
        f"/v1/conversations/{conv_id}/disappearing",
        headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
        json={"disappear_after_seconds": 3600},
        base_url="https://localhost:5000",
    )
    assert ok.status_code == 200

    # Chat page displays disappearing badge.
    chat_html = oc.get("/chat", base_url="https://localhost:5000").data
    assert b"1 hour" in chat_html

    # New message gets expires_at set.
    oc.post(
        "/v1/messages",
        headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
        json={
            "conversation_id": conv_id,
            "idempotency_key": "exp-1",
            "protocol_version": 1,
            "envelopes": [
                {"recipient_device_id": ctx["partner"]["dev_id"], "ciphertext": _b64u(b"ct")},
            ],
        },
        base_url="https://localhost:5000",
    )
    env = db.session.query(MessageEnvelope).one()
    assert env.expires_at is not None

    # Expire it and run flask purge-expired -> server deletes ciphertext.
    env.expires_at = datetime.now(timezone.utc) - timedelta(seconds=5)
    db.session.commit()
    runner = app.test_cli_runner()
    res = runner.invoke(args=["purge-expired"])
    assert res.exit_code == 0
    assert db.session.query(MessageEnvelope).count() == 0


def test_encrypted_backups_standalone_restore_export_and_self_delete(app, tmp_path):
    app.instance_path = str(tmp_path)
    ctx = _setup_two_users_with_ed25519(app)
    oc = ctx["owner"]["client"]
    pc = ctx["partner"]["client"]
    o_csrf = ctx["owner"]["csrf"]
    p_csrf = ctx["partner"]["csrf"]

    # Standalone restore S16b is accessible signed out; S16 & S17 require auth.
    assert app.test_client().get("/restore", base_url="https://localhost:5000").status_code == 200
    assert oc.get("/settings/recovery", base_url="https://localhost:5000").status_code == 200
    assert oc.get("/settings/account", base_url="https://localhost:5000").status_code == 200

    # Backup upload rejects digest mismatch, accepts valid digest.
    blob = b"encrypted-backup-payload"
    digest = hashlib.sha256(blob).digest()
    assert pc.post(
        "/v1/backups",
        headers={"X-CSRF-Token": p_csrf, "Origin": "https://localhost:5000"},
        json={"encrypted_blob": _b64u(blob), "ciphertext_digest": _b64u(b"bad" * 10)},
        base_url="https://localhost:5000",
    ).status_code == 400

    assert pc.post(
        "/v1/backups",
        headers={"X-CSRF-Token": p_csrf, "Origin": "https://localhost:5000"},
        json={"encrypted_blob": _b64u(blob), "ciphertext_digest": _b64u(digest)},
        base_url="https://localhost:5000",
    ).status_code == 201

    got_b = pc.get("/v1/backups", base_url="https://localhost:5000").get_json()["backup"]
    assert got_b["version"] == 1
    assert got_b["encrypted_blob"] == _b64u(blob)

    # Export requires step-up and contains honest note + zero plaintext messages.
    _step_up(pc, p_csrf, ctx["partner"]["pk"])
    exp_r = pc.post(
        "/v1/export",
        headers={"X-CSRF-Token": p_csrf, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    )
    assert exp_r.status_code == 200
    assert "encrypted on your devices" in exp_r.get_json()["note"]

    # Partner deletes own account -> sessions/devices/backups removed; owner stays active.
    del_r = pc.delete(
        f"/v1/accounts/{ctx['partner']['acc_id']}",
        headers={"X-CSRF-Token": p_csrf, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    )
    assert del_r.status_code == 200
    assert pc.get("/chat", base_url="https://localhost:5000").status_code == 404
    assert db.session.query(BackupVersion).count() == 0
    assert oc.get("/chat", base_url="https://localhost:5000").status_code == 200
    assert db.session.get(Account, ctx["partner"]["acc_id"]).status == "removed"


def test_account_vault_passphrase_office_login_and_db_backups(app):
    from nacl.signing import SigningKey
    from app.models import AccountVault, Device
    from tests.test_login_gate import _b64u_dec

    ctx = _setup_two_users_with_ed25519(app)
    oc = ctx["owner"]["client"]
    o_csrf = ctx["owner"]["csrf"]
    pc = ctx["partner"]["client"]
    p_csrf = ctx["partner"]["csrf"]

    kdf_salt = b"S" * 16
    auth_proof = b"A" * 32
    enc_vault = b"encrypted-vault-ciphertext-payload-bytes"

    # Saving vault requires Passkey step-up (use partner who has not stepped up yet).
    no_su = pc.post(
        "/v1/vault",
        headers={"X-CSRF-Token": p_csrf, "Origin": "https://localhost:5000"},
        json={
            "kdf_salt": _b64u(kdf_salt),
            "auth_proof": _b64u(auth_proof),
            "encrypted_vault": _b64u(enc_vault),
        },
        base_url="https://localhost:5000",
    )
    assert no_su.status_code == 403
    assert no_su.get_json()["step_up_required"] is True

    _step_up(pc, p_csrf, ctx["partner"]["pk"])
    save_v = pc.post(
        "/v1/vault",
        headers={"X-CSRF-Token": p_csrf, "Origin": "https://localhost:5000"},
        json={
            "kdf_salt": _b64u(kdf_salt),
            "auth_proof": _b64u(auth_proof),
            "encrypted_vault": _b64u(enc_vault),
        },
        base_url="https://localhost:5000",
    )
    assert save_v.status_code == 201
    assert db.session.get(AccountVault, ctx["partner"]["acc_id"]) is not None

    # Upload 4 vault backups (stored in DB BYTEA) -> only latest 3 kept, separate from manual.
    for idx in range(4):
        v_blob = f"vault-history-snapshot-{idx}".encode("utf-8")
        v_dig = hashlib.sha256(v_blob).digest()
        r = pc.post(
            "/v1/backups",
            headers={"X-CSRF-Token": p_csrf, "Origin": "https://localhost:5000"},
            json={
                "kind": "vault",
                "encrypted_blob": _b64u(v_blob),
                "ciphertext_digest": _b64u(v_dig),
            },
            base_url="https://localhost:5000",
        )
        assert r.status_code == 201

    vault_rows = (
        db.session.query(BackupVersion)
        .filter_by(account_id=ctx["partner"]["acc_id"], kind="vault")
        .all()
    )
    assert len(vault_rows) == 3
    assert all(row.ciphertext_blob is not None for row in vault_rows)

    # Anti-enumeration: unknown user params returns 200 with deterministic salt.
    unk_p = app.test_client().post(
        "/v1/auth/passphrase/params",
        json={"display_name": "UnknownUser"},
        base_url="https://localhost:5000",
    )
    assert unk_p.status_code == 200
    assert len(_b64u_dec(unk_p.get_json()["kdf_salt"])) == 16

    # Also save vault for Owner so we can verify Passkey-only protection on sensitive actions.
    _step_up(oc, o_csrf, ctx["owner"]["pk"])
    assert (
        oc.post(
            "/v1/vault",
            headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
            json={
                "kdf_salt": _b64u(kdf_salt),
                "auth_proof": _b64u(auth_proof),
                "encrypted_vault": _b64u(enc_vault),
            },
            base_url="https://localhost:5000",
        ).status_code
        == 201
    )

    # Office browser (NO phone, NO Windows Hello, NO Google) signs in as Owner with passphrase.
    office = app.test_client()
    params_r = office.post(
        "/v1/auth/passphrase/params",
        json={"display_name": "Aditi"},
        base_url="https://localhost:5000",
    )
    assert params_r.status_code == 200
    p_body = params_r.get_json()
    assert _b64u_dec(p_body["kdf_salt"]) == kdf_salt

    office_dev_sk = SigningKey.generate()
    office_id_sk = SigningKey.generate()
    chal = _b64u_dec(p_body["challenge"])

    # Wrong auth_proof fails generically with 401.
    bad_r = office.post(
        "/v1/auth/passphrase",
        json={
            "challenge_id": p_body["challenge_id"],
            "auth_proof": _b64u(b"B" * 32),
            "public_identity_key": _b64u(bytes(office_id_sk.verify_key)),
            "public_device_key": _b64u(bytes(office_dev_sk.verify_key)),
            "device_signature": _b64u(office_dev_sk.sign(chal).signature),
        },
        base_url="https://localhost:5000",
    )
    assert bad_r.status_code == 401
    assert "We could not sign you in" in bad_r.get_json()["error"]

    # Correct auth_proof logs in to /chat, returns encrypted_vault, sets Secure/HttpOnly cookie.
    params_2 = office.post(
        "/v1/auth/passphrase/params",
        json={"display_name": "Aditi"},
        base_url="https://localhost:5000",
    ).get_json()
    chal2 = _b64u_dec(params_2["challenge"])
    ok_r = office.post(
        "/v1/auth/passphrase",
        json={
            "challenge_id": params_2["challenge_id"],
            "auth_proof": _b64u(auth_proof),
            "public_identity_key": _b64u(bytes(office_id_sk.verify_key)),
            "public_device_key": _b64u(bytes(office_dev_sk.verify_key)),
            "device_signature": _b64u(office_dev_sk.sign(chal2).signature),
        },
        base_url="https://localhost:5000",
    )
    assert ok_r.status_code == 200
    ok_data = ok_r.get_json()
    assert ok_data["redirect"] == "/chat"
    assert _b64u_dec(ok_data["encrypted_vault"]) == enc_vault
    office_dev = db.session.get(Device, uuid.UUID(ok_data["device_id"]))
    assert office_dev.enrollment_method == "passphrase"
    assert office_dev.state == "trusted"

    # Office PC can open /chat and read messages, but sensitive Owner actions remain step-up locked.
    assert office.get("/chat", base_url="https://localhost:5000").status_code == 200
    assert (
        office.post(
            "/v1/invitations",
            headers={"X-CSRF-Token": ok_data["csrf_token"], "Origin": "https://localhost:5000"},
            base_url="https://localhost:5000",
        ).status_code
        == 403
    )
    assert (
        office.delete(
            f"/v1/accounts/{office_dev.account_id}",
            headers={"X-CSRF-Token": ok_data["csrf_token"], "Origin": "https://localhost:5000"},
            base_url="https://localhost:5000",
        ).status_code
        == 403
    )

    # Lock screen supports Passkey + Passphrase unlock while leaking zero product/person names.
    lock_r = office.get("/lock", base_url="https://localhost:5000")
    assert lock_r.status_code == 200
    assert b"Duet" not in lock_r.data
    assert b"Aditi" not in lock_r.data
    assert b"Meera" not in lock_r.data
    assert b"unlock-btn" in lock_r.data
    assert b"unlock-passphrase-form" in lock_r.data

    up_params = office.post(
        "/v1/auth/unlock/params",
        headers={"X-CSRF-Token": ok_data["csrf_token"], "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    )
    assert up_params.status_code == 200
    assert _b64u_dec(up_params.get_json()["kdf_salt"]) == kdf_salt

    assert (
        office.post(
            "/v1/auth/unlock/passphrase",
            headers={"X-CSRF-Token": ok_data["csrf_token"], "Origin": "https://localhost:5000"},
            json={"auth_proof": _b64u(b"X" * 32)},
            base_url="https://localhost:5000",
        ).status_code
        == 401
    )
    up_ok = office.post(
        "/v1/auth/unlock/passphrase",
        headers={"X-CSRF-Token": ok_data["csrf_token"], "Origin": "https://localhost:5000"},
        json={"auth_proof": _b64u(auth_proof)},
        base_url="https://localhost:5000",
    )
    assert up_ok.status_code == 200
    assert up_ok.get_json()["redirect"] == "/chat"
    # Unlocking with passphrase still does NOT bypass passkey-only step-up.
    assert (
        office.post(
            "/v1/invitations",
            headers={"X-CSRF-Token": ok_data["csrf_token"], "Origin": "https://localhost:5000"},
            base_url="https://localhost:5000",
        ).status_code
        == 403
    )

    # Typing status relays content-free signal between partner and sender.
    conv_id = oc.get("/v1/conversations/current", base_url="https://localhost:5000").get_json()[
        "conversation_id"
    ]
    assert (
        office.post(
            "/v1/typing",
            headers={"X-CSRF-Token": ok_data["csrf_token"], "Origin": "https://localhost:5000"},
            json={"conversation_id": conv_id, "typing": True},
            base_url="https://localhost:5000",
        ).status_code
        == 200
    )
    assert pc.get("/v1/messages?cursor=0", base_url="https://localhost:5000").get_json()["partner_typing"] is True
    assert (
        office.post(
            "/v1/typing",
            headers={"X-CSRF-Token": ok_data["csrf_token"], "Origin": "https://localhost:5000"},
            json={"conversation_id": conv_id, "typing": False},
            base_url="https://localhost:5000",
        ).status_code
        == 200
    )
    assert pc.get("/v1/messages?cursor=0", base_url="https://localhost:5000").get_json()["partner_typing"] is False

    # Batch multi-select delete: sender can delete own messages for everyone; partner cannot.
    for msg_key in ("del-k1", "del-k2"):
        assert (
            office.post(
                "/v1/messages",
                headers={"X-CSRF-Token": ok_data["csrf_token"], "Origin": "https://localhost:5000"},
                json={
                    "conversation_id": conv_id,
                    "idempotency_key": msg_key,
                    "protocol_version": 1,
                    "envelopes": [
                        {"recipient_device_id": ctx["partner"]["dev_id"], "ciphertext": _b64u(b"enc-1")},
                    ],
                },
                base_url="https://localhost:5000",
            ).status_code
            == 201
        )
    # Partner tries to delete sender's messages -> 0 deleted server-side.
    p_del = pc.post(
        "/v1/messages/delete",
        headers={"X-CSRF-Token": p_csrf, "Origin": "https://localhost:5000"},
        json={"conversation_id": conv_id, "idempotency_keys": ["del-k1", "del-k2"]},
        base_url="https://localhost:5000",
    )
    assert p_del.status_code == 200
    assert p_del.get_json()["deleted"] == 0
    # Sender deletes own selected messages -> deleted == 2.
    o_del = office.post(
        "/v1/messages/delete",
        headers={"X-CSRF-Token": ok_data["csrf_token"], "Origin": "https://localhost:5000"},
        json={"conversation_id": conv_id, "idempotency_keys": ["del-k1", "del-k2"]},
        base_url="https://localhost:5000",
    )
    assert o_del.status_code == 200
    assert o_del.get_json()["deleted"] == 2

    # Real-time SSE wakeup stream enforces auth (404 anon) and serves event-stream for members.
    assert app.test_client().get("/v1/stream", base_url="https://localhost:5000").status_code == 404
    stream_r = pc.get("/v1/stream", base_url="https://localhost:5000")
    assert stream_r.status_code == 200
    assert "text/event-stream" in stream_r.headers["Content-Type"]
    assert b": connected" in stream_r.data

    # Clear chat (last_1d, last_2d, all) scopes envelopes and uploaded media accurately.
    from datetime import datetime, timedelta, timezone
    from app.models.messaging import Attachment, MessageEnvelope

    office_dev_id = uuid.UUID(ok_data["device_id"])
    owner_acc_id = db.session.get(Device, office_dev_id).account_id
    now = datetime.now(timezone.utc)
    # Seed 3 envelopes for office device: recent (2h ago), 36h ago, and 4d ago.
    for key_name, age in (("clr-2h", timedelta(hours=2)), ("clr-36h", timedelta(hours=36)), ("clr-4d", timedelta(days=4))):
        db.session.add(
            MessageEnvelope(
                conversation_id=uuid.UUID(conv_id),
                sender_device_id=office_dev_id,
                recipient_device_id=office_dev_id,
                ciphertext=b"ct",
                protocol_version=1,
                server_received_at=now - age,
                idempotency_key=key_name,
            )
        )
    # Also seed 2 attachments uploaded by office_dev: recent (2h) and old (4d).
    att_recent = Attachment(
        conversation_id=uuid.UUID(conv_id),
        uploader_device_id=office_dev_id,
        storage_key=uuid.uuid4().hex,
        encrypted_manifest=b"m",
        ciphertext_bytes=5,
        ciphertext_blob=b"12345",
        created_at=now - timedelta(hours=2),
    )
    att_old = Attachment(
        conversation_id=uuid.UUID(conv_id),
        uploader_device_id=office_dev_id,
        storage_key=uuid.uuid4().hex,
        encrypted_manifest=b"m",
        ciphertext_bytes=5,
        ciphertext_blob=b"12345",
        created_at=now - timedelta(days=4),
    )
    db.session.add_all([att_recent, att_old])
    db.session.commit()

    # Clear last 1 day -> removes 2h message & 2h attachment, keeps 36h & 4d.
    r1 = office.post(
        "/v1/messages/clear",
        headers={"X-CSRF-Token": ok_data["csrf_token"], "Origin": "https://localhost:5000"},
        json={"conversation_id": conv_id, "scope": "last_1d"},
        base_url="https://localhost:5000",
    )
    assert r1.status_code == 200
    assert r1.get_json()["attachments_deleted"] == 1
    rem_keys_1 = {
        e.idempotency_key
        for e in db.session.query(MessageEnvelope).filter_by(recipient_device_id=office_dev_id).all()
    }
    assert "clr-2h" not in rem_keys_1
    assert {"clr-36h", "clr-4d"}.issubset(rem_keys_1)

    # Clear last 2 days -> removes 36h message, keeps 4d message & 4d attachment.
    r2 = office.post(
        "/v1/messages/clear",
        headers={"X-CSRF-Token": ok_data["csrf_token"], "Origin": "https://localhost:5000"},
        json={"conversation_id": conv_id, "scope": "last_2d"},
        base_url="https://localhost:5000",
    )
    assert r2.status_code == 200
    rem_keys_2 = {
        e.idempotency_key
        for e in db.session.query(MessageEnvelope).filter_by(recipient_device_id=office_dev_id).all()
    }
    assert "clr-36h" not in rem_keys_2
    assert "clr-4d" in rem_keys_2
    assert db.session.get(Attachment, att_old.id) is not None

    # Clear all -> deletes remaining envelopes, old attachment, and vault backups for caller.
    r_all = office.post(
        "/v1/messages/clear",
        headers={"X-CSRF-Token": ok_data["csrf_token"], "Origin": "https://localhost:5000"},
        json={"conversation_id": conv_id, "scope": "all"},
        base_url="https://localhost:5000",
    )
    assert r_all.status_code == 200
    assert db.session.query(MessageEnvelope).filter_by(recipient_device_id=office_dev_id).count() == 0
    assert db.session.get(Attachment, att_old.id) is None
    assert (
        db.session.query(BackupVersion)
        .filter_by(account_id=owner_acc_id, kind="vault")
        .count()
        == 0
    )


def test_delivery_read_watermarks_and_online_presence(app):
    ctx = _setup_two_users_with_ed25519(app)
    oc = ctx["owner"]["client"]
    pc = ctx["partner"]["client"]
    o_csrf = ctx["owner"]["csrf"]
    p_csrf = ctx["partner"]["csrf"]

    conv = oc.get("/v1/conversations/current", base_url="https://localhost:5000").get_json()
    conv_id = conv["conversation_id"]
    o_dev_id = conv["self"]["device_id"]
    p_acc_id = conv["partner"]["id"]
    p_dev_id = next(d["device_id"] for d in conv["trusted_devices"] if d["account_id"] == p_acc_id)

    # Initially partner has not polled or connected, so partner is offline and watermarks are 0.
    o_initial = oc.get("/v1/messages?cursor=0", base_url="https://localhost:5000")
    assert o_initial.status_code == 200
    assert o_initial.get_json()["partner_online"] is False
    assert o_initial.get_json()["partner_delivered_seq"] == 0
    assert o_initial.get_json()["partner_read_seq"] == 0

    # Owner sends an encrypted fan-out message addressed to partner first, then owner device.
    msg_resp = oc.post(
        "/v1/messages",
        headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
        json={
            "conversation_id": conv_id,
            "idempotency_key": "tick-msg-1",
            "protocol_version": 1,
            "envelopes": [
                {"recipient_device_id": p_dev_id, "ciphertext": _b64u(b"cipher-p")},
                {"recipient_device_id": o_dev_id, "ciphertext": _b64u(b"cipher-o")},
            ],
        },
        base_url="https://localhost:5000",
    )
    assert msg_resp.status_code == 201
    seqs_by_dev = {
        e["recipient_device_id"]: e["server_seq"]
        for e in msg_resp.get_json()["envelopes"]
    }
    sender_seq = seqs_by_dev[o_dev_id]

    # Before partner fetches: partner still offline and partner_delivered_seq == 0 (single tick).
    o_before = oc.get("/v1/messages?cursor=0", base_url="https://localhost:5000").get_json()
    assert o_before["partner_online"] is False
    assert o_before["partner_delivered_seq"] == 0
    assert o_before["partner_read_seq"] == 0

    # Partner fetches messages -> online becomes True & partner_delivered_seq covers sender_seq (double tick).
    p_fetch = pc.get("/v1/messages?cursor=0", base_url="https://localhost:5000")
    assert p_fetch.status_code == 200
    p_cursor = p_fetch.get_json()["next_cursor"]
    o_delivered = oc.get("/v1/messages?cursor=0", base_url="https://localhost:5000").get_json()
    assert o_delivered["partner_online"] is True
    assert o_delivered["partner_delivered_seq"] >= sender_seq
    assert o_delivered["partner_read_seq"] == 0

    # Partner marks read up to partner's cursor -> group max normalizes fan-out so sender_seq <= partner_read_seq.
    read_r = pc.post(
        "/v1/receipts",
        headers={"X-CSRF-Token": p_csrf, "Origin": "https://localhost:5000"},
        json={"conversation_id": conv_id, "kind": "read", "up_to_seq": p_cursor},
        base_url="https://localhost:5000",
    )
    assert read_r.status_code == 200
    o_read = oc.get("/v1/messages?cursor=0", base_url="https://localhost:5000").get_json()
    assert o_read["partner_read_seq"] >= sender_seq

    # Explicit offline presence beacon (pagehide) turns partner_online False immediately.
    off_r = pc.post(
        "/v1/presence",
        headers={"X-CSRF-Token": p_csrf, "Origin": "https://localhost:5000"},
        json={"online": False},
        base_url="https://localhost:5000",
    )
    assert off_r.status_code == 200
    assert oc.get("/v1/messages?cursor=0", base_url="https://localhost:5000").get_json()["partner_online"] is False

    # Re-polling brings partner back Online, and logout flips partner back Offline immediately.
    assert pc.get(f"/v1/messages?cursor={p_cursor}", base_url="https://localhost:5000").status_code == 200
    assert oc.get("/v1/messages?cursor=0", base_url="https://localhost:5000").get_json()["partner_online"] is True
    assert (
        pc.post(
            "/v1/auth/logout",
            headers={"X-CSRF-Token": p_csrf, "Origin": "https://localhost:5000"},
            base_url="https://localhost:5000",
        ).status_code
        == 200
    )
    o_after_logout = oc.get("/v1/messages?cursor=0", base_url="https://localhost:5000").get_json()
    assert o_after_logout["partner_online"] is False
    # Last seen is ON by default and returns an ISO timestamp once partner goes offline.
    assert o_after_logout["partner_last_seen"] is not None

    # Disabling Share last seen hides partner_last_seen; re-enabling restores it.
    assert oc.get("/v1/conversations/current", base_url="https://localhost:5000").get_json()["self"]["show_last_seen"] is True
    off_ls = oc.post(
        "/v1/account/last-seen",
        headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
        json={"show_last_seen": False},
        base_url="https://localhost:5000",
    )
    assert off_ls.status_code == 200 and off_ls.get_json()["show_last_seen"] is False
    assert oc.get("/v1/messages?cursor=0", base_url="https://localhost:5000").get_json()["partner_last_seen"] is None
    on_ls = oc.post(
        "/v1/account/last-seen",
        headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
        json={"show_last_seen": True},
        base_url="https://localhost:5000",
    )
    assert on_ls.status_code == 200 and on_ls.get_json()["show_last_seen"] is True
    assert oc.get("/v1/messages?cursor=0", base_url="https://localhost:5000").get_json()["partner_last_seen"] is not None

    # Last seen logs endpoint supports 'today' and 'last10' and auto-deletes entries older than 24h.
    from app.models.account import LastSeenLog

    today_logs = oc.get("/v1/account/last-seen/logs?mode=today", base_url="https://localhost:5000")
    assert today_logs.status_code == 200
    assert today_logs.get_json()["enabled"] is True
    assert len(today_logs.get_json()["logs"]) >= 1

    now_utc = datetime.now(timezone.utc)
    partner_id = uuid.UUID(
        oc.get("/v1/conversations/current", base_url="https://localhost:5000").get_json()["partner"]["id"]
    )
    # Insert 12 recent entries + 2 entries older than 24h.
    for i in range(12):
        db.session.add(
            LastSeenLog(
                account_id=partner_id,
                online_at=now_utc - timedelta(minutes=20 + i),
                offline_at=now_utc - timedelta(minutes=19 + i),
            )
        )
    db.session.add(
        LastSeenLog(
            account_id=partner_id,
            online_at=now_utc - timedelta(hours=26),
            offline_at=now_utc - timedelta(hours=25),
        )
    )
    db.session.commit()

    last10_r = oc.get("/v1/account/last-seen/logs?mode=last10", base_url="https://localhost:5000")
    assert last10_r.status_code == 200
    assert len(last10_r.get_json()["logs"]) == 10
    stale_count = db.session.query(LastSeenLog).filter(LastSeenLog.online_at < now_utc - timedelta(hours=24)).count()
    assert stale_count == 0

    # Regression: orphaned open LastSeenLog row (e.g. after server restart) heals on fetch and never blocks new logs.
    from app.messages import routes as msg_routes
    from app.models import Account

    orphan_on = now_utc - timedelta(minutes=2)
    orphan_row = LastSeenLog(account_id=partner_id, online_at=orphan_on, offline_at=None)
    db.session.add(orphan_row)
    db.session.flush()
    orphan_id = str(orphan_row.id)
    db.session.commit()

    healed_r = oc.get("/v1/account/last-seen/logs?mode=last10", base_url="https://localhost:5000")
    assert healed_r.status_code == 200
    healed_body = healed_r.get_json()
    assert healed_body["partner_online"] is False
    healed_match = next(x for x in healed_body["logs"] if x["id"] == orphan_id)
    assert healed_match["active"] is False and healed_match["offline_at"] is not None

    # Simulating server restart leaving an open row while partner later reconnects: old orphan closes cleanly & new visit row is created.
    db.session.expire_all()
    partner_acc = db.session.get(Account, partner_id)
    prev_seen = now_utc - timedelta(seconds=10)
    partner_acc.last_seen_at = prev_seen
    orphan_two = LastSeenLog(account_id=partner_id, online_at=now_utc - timedelta(seconds=30), offline_at=None)
    db.session.add(orphan_two)
    db.session.flush()
    orphan_two_id = orphan_two.id
    db.session.commit()

    fake_dev_id = uuid.uuid4()
    msg_routes._mark_presence(uuid.UUID(conv_id), partner_id, fake_dev_id)
    db.session.expire_all()
    refreshed_orphan_two = db.session.get(LastSeenLog, orphan_two_id)
    assert refreshed_orphan_two.offline_at is not None
    open_after = LastSeenLog.query.filter_by(account_id=partner_id, offline_at=None).all()
    assert len(open_after) == 1
    assert open_after[0].id != orphan_two_id
    msg_routes._mark_device_offline(uuid.UUID(conv_id), partner_id, fake_dev_id)

