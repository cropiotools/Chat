"""Phase 4 tests: encrypted attachments (100 MB cap), backups, disappearing messages, export & delete."""

from __future__ import annotations

import base64
import hashlib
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

    anon = app.test_client()
    assert anon.get(f"/v1/attachments/{att_id}", base_url="https://localhost:5000").status_code == 404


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
