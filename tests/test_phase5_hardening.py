"""Phase 5 hardening tests: M-05 realtime, H-01/H-02 CSP & privacy, H-03 restore drill, H-04 ops health."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import select

from app.extensions import db, socketio
from app.models.device import Device
from app.models.messaging import BackupVersion
from app.models.security import Session
from app.security.entry_gate import sign_entry_token
from app.security.session_auth import hash_secret
from tests.test_phase2_e2ee import _setup_two_users_with_ed25519

ROOT_DIR = Path(__file__).resolve().parent.parent


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def test_m05_socketio_realtime_and_sse_stream_hardening(app):
    ctx = _setup_two_users_with_ed25519(app)
    oc = ctx["owner"]["client"]

    # 1. Anonymous Socket.IO connect to /v1/realtime must be rejected.
    anon_http = app.test_client()
    sio_anon = socketio.test_client(
        app,
        namespace="/v1/realtime",
        flask_test_client=anon_http,
        headers={"Origin": "https://localhost:5000"},
    )
    assert not sio_anon.is_connected("/v1/realtime")

    # 2. Disallowed Origin must be rejected even with a valid owner session cookie.
    o_sid = oc.get_cookie("__Host-sid", domain="localhost").value
    app.config["ALLOWED_ORIGINS"] = ("https://localhost",)
    sio_bad_origin = socketio.test_client(
        app,
        namespace="/v1/realtime",
        flask_test_client=oc,
        headers={"Origin": "https://evil.example", "Cookie": f"__Host-sid={o_sid}"},
    )
    assert not sio_bad_origin.is_connected("/v1/realtime")

    # 3. Trusted owner with valid Origin connects cleanly and disconnects cleanly.
    sio_ok = socketio.test_client(
        app,
        namespace="/v1/realtime",
        flask_test_client=oc,
        headers={"Origin": "https://localhost", "Cookie": f"__Host-sid={o_sid}"},
    )
    assert sio_ok.is_connected("/v1/realtime")
    sio_ok.disconnect("/v1/realtime")
    assert not sio_ok.is_connected("/v1/realtime")

    # 4. Revoked device session cannot connect to /v1/realtime or /v1/stream.
    pc = ctx["partner"]["client"]
    p_sid = pc.get_cookie("__Host-sid", domain="localhost").value
    p_dev_id = ctx["partner"]["dev_id"]
    p_dev = db.session.get(Device, p_dev_id)
    assert p_dev is not None
    p_dev.state = "revoked"
    db.session.commit()

    sio_revoked = socketio.test_client(
        app,
        namespace="/v1/realtime",
        flask_test_client=pc,
        headers={"Origin": "https://localhost", "Cookie": f"__Host-sid={p_sid}"},
    )
    assert not sio_revoked.is_connected("/v1/realtime")
    assert pc.get("/v1/stream", base_url="https://localhost:5000").status_code == 404

    # 5. Trusted owner SSE stream returns content-free event stream with no-store.
    sse_resp = oc.get("/v1/stream", base_url="https://localhost:5000")
    assert sse_resp.status_code == 200
    assert "text/event-stream" in sse_resp.content_type
    assert "no-store" in sse_resp.headers.get("Cache-Control", "")
    assert b": connected" in sse_resp.data

    # 6. Missing entry gate blocks /v1/realtime when ENTRY_TOKEN_REQUIRED=True.
    app.config["ENTRY_TOKEN_REQUIRED"] = True
    sio_gated = socketio.test_client(
        app,
        namespace="/v1/realtime",
        flask_test_client=oc,
        headers={"Origin": "https://localhost", "Cookie": f"__Host-sid={o_sid}"},
    )
    assert not sio_gated.is_connected("/v1/realtime")

    gate_tok = sign_entry_token(app.config["ENTRY_TOKEN_SIGNING_KEY"])
    sio_ungated = socketio.test_client(
        app,
        namespace="/v1/realtime",
        flask_test_client=oc,
        headers={
            "Origin": "https://localhost",
            "Cookie": f"__Host-sid={o_sid}",
            "X-Entry-Token": gate_tok,
        },
    )
    assert sio_ungated.is_connected("/v1/realtime")
    sio_ungated.disconnect("/v1/realtime")
    app.config["ENTRY_TOKEN_REQUIRED"] = False


def test_h01_h02_csp_public_invisibility_and_owner_panel_privacy(app):
    ctx = _setup_two_users_with_ed25519(app)
    oc = ctx["owner"]["client"]
    o_csrf = ctx["owner"]["csrf"]

    conv = oc.get("/v1/conversations/current", base_url="https://localhost:5000").get_json()
    conv_id = conv["conversation_id"]
    o_dev_id = conv["self"]["device_id"]
    p_acc_id = conv["partner"]["id"]
    p_dev_id = next(d["device_id"] for d in conv["trusted_devices"] if d["account_id"] == p_acc_id)

    sentinel_cipher = "CONFIDENTIAL_CIPHER_SENTINEL_XYZ"
    post_r = oc.post(
        "/v1/messages",
        headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
        json={
            "conversation_id": conv_id,
            "idempotency_key": "h01-msg-1",
            "protocol_version": 1,
            "envelopes": [
                {"recipient_device_id": p_dev_id, "ciphertext": _b64u(sentinel_cipher.encode())},
                {"recipient_device_id": o_dev_id, "ciphertext": _b64u(sentinel_cipher.encode())},
            ],
        },
        base_url="https://localhost:5000",
    )
    assert post_r.status_code == 201

    # Owner panel pages must never contain message content or ciphertext, and must emit strict headers.
    for path in ("/owner/accounts", "/owner/invites", "/owner/sessions"):
        r = oc.get(path, base_url="https://localhost:5000")
        assert r.status_code == 200
        csp = r.headers.get("Content-Security-Policy", "")
        assert "default-src 'none'" in csp
        assert "unsafe-inline" not in csp
        assert "frame-ancestors 'none'" in csp
        assert r.headers.get("X-Robots-Tag") == "noindex, nofollow, noarchive"
        assert r.headers.get("Referrer-Policy") == "no-referrer"
        assert r.headers.get("X-Content-Type-Options") == "nosniff"
        assert "no-store" in r.headers.get("Cache-Control", "")
        html = r.get_data(as_text=True)
        assert sentinel_cipher not in html

    # Lock, Panic, and 404 must contain zero product name or account display names.
    anon = app.test_client()
    owner_name = conv["self"]["display_name"]
    partner_name = conv["partner"]["display_name"]
    for client_obj, path, expected_code in (
        (oc, "/lock", 200),
        (oc, "/panic", 200),
        (anon, "/does-not-exist-404", 404),
    ):
        resp = client_obj.get(path, base_url="https://localhost:5000")
        assert resp.status_code == expected_code
        body = resp.get_data(as_text=True)
        assert "Duet" not in body
        assert owner_name not in body
        assert partner_name not in body
        assert sentinel_cipher not in body


def test_h03_backup_restore_drill_e2e_and_tamper_rejection(app):
    ctx = _setup_two_users_with_ed25519(app)
    oc = ctx["owner"]["client"]
    o_csrf = ctx["owner"]["csrf"]

    crypto_url = (ROOT_DIR / "app" / "static" / "js" / "crypto.js").as_uri()
    sample_history = [
        {"id": "msg-drill-1", "sender": "Owner", "text": "RESTORE_DRILL_SECRET_PAYLOAD_991"}
    ]
    node_encrypt_script = f"""
import * as c from {json.dumps(crypto_url)};
const words = await c.generateRecoveryPhrase();
const enc = await c.encryptBackupPayload(words, {json.dumps(sample_history)});
console.log(JSON.stringify({{ words, blob: enc.encryptedBlobB64, digest: enc.ciphertextDigestB64 }}));
"""
    enc_res = subprocess.run(
        ["node", "--experimental-default-type=module", "-e", node_encrypt_script],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    bundle = json.loads(enc_res.stdout.strip())
    words = bundle["words"]
    blob_b64 = bundle["blob"]
    digest_b64 = bundle["digest"]
    assert len(words) == 24

    blob_bytes = base64.urlsafe_b64decode(blob_b64 + "=" * ((4 - len(blob_b64) % 4) % 4))
    assert digest_b64 == _b64u(hashlib.sha256(blob_bytes).digest())

    up_r = oc.post(
        "/v1/backups",
        headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
        json={"encrypted_blob": blob_b64, "ciphertext_digest": digest_b64, "kind": "manual"},
        base_url="https://localhost:5000",
    )
    assert up_r.status_code == 201

    # DB row must contain ciphertext + digest only, never plaintext message text.
    row = db.session.scalar(
        select(BackupVersion).where(BackupVersion.kind == "manual").order_by(BackupVersion.version.desc())
    )
    assert row is not None
    assert row.ciphertext_blob is not None
    assert b"RESTORE_DRILL_SECRET_PAYLOAD_991" not in row.ciphertext_blob

    # Fetch backup and verify standalone restore works with right words and fails on wrong words/tamper.
    dl_r = oc.get("/v1/backups", base_url="https://localhost:5000")
    assert dl_r.status_code == 200
    fetched = dl_r.get_json()["backup"]
    assert fetched["encrypted_blob"] == blob_b64

    wrong_words = list(words)
    wrong_words[0] = "wrong" if wrong_words[0] != "wrong" else "other"
    tampered_bytes = bytearray(blob_bytes)
    tampered_bytes[-1] ^= 0xFF
    tampered_b64 = _b64u(bytes(tampered_bytes))

    node_decrypt_script = f"""
import * as c from {json.dumps(crypto_url)};
const restored = await c.decryptBackupPayload({json.dumps(words)}, {json.dumps(fetched['encrypted_blob'])});
let wrongFailed = false;
try {{ await c.decryptBackupPayload({json.dumps(wrong_words)}, {json.dumps(fetched['encrypted_blob'])}); }} catch {{ wrongFailed = true; }}
let tamperFailed = false;
try {{ await c.decryptBackupPayload({json.dumps(words)}, {json.dumps(tampered_b64)}); }} catch {{ tamperFailed = true; }}
console.log(JSON.stringify({{ restored, wrongFailed, tamperFailed }}));
"""
    dec_res = subprocess.run(
        ["node", "--experimental-default-type=module", "-e", node_decrypt_script],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    parsed = json.loads(dec_res.stdout.strip())
    assert parsed["restored"] == {"v": 1, "items": sample_history}
    assert parsed["wrongFailed"] is True
    assert parsed["tamperFailed"] is True


def test_h04_content_free_ops_health_endpoint(app):
    ctx = _setup_two_users_with_ed25519(app)
    oc = ctx["owner"]["client"]
    pc = ctx["partner"]["client"]
    anon = app.test_client()

    # Unauthenticated visitor and non-owner partner receive uniform 404.
    assert anon.get("/v1/ops/health", base_url="https://localhost:5000").status_code == 404
    assert pc.get("/v1/ops/health", base_url="https://localhost:5000").status_code == 404

    # Record owner session idle_expires_at before calling /v1/ops/health (touch_idle=False).
    o_sid = oc.get_cookie("__Host-sid", domain="localhost").value
    o_sess = db.session.get(Session, hash_secret(o_sid))
    assert o_sess is not None
    o_sess.last_seen_at = datetime.now(timezone.utc) - timedelta(seconds=90)
    o_sess.idle_expires_at = datetime.now(timezone.utc) + timedelta(minutes=20)
    db.session.commit()
    before_exp = o_sess.idle_expires_at

    r = oc.get("/v1/ops/health", base_url="https://localhost:5000")
    assert r.status_code == 200
    assert "no-store" in r.headers.get("Cache-Control", "")
    data = r.get_json()
    assert data["ok"] is True
    assert data["db_ok"] is True
    assert data["accounts"] == {"approved": 2, "pending": 0}
    assert data["devices"]["trusted"] >= 2
    assert data["sessions_active"] >= 2
    assert isinstance(data["http_5xx_count"], int)

    # Ensure no account names, IDs, tokens, or message content appear in ops telemetry.
    serialized = json.dumps(data).lower()
    assert ctx["owner"]["dev_id"].lower() not in serialized
    assert ctx["partner"]["acc_id"].lower() not in serialized
    assert "aditi" not in serialized
    assert "meera" not in serialized

    db.session.refresh(o_sess)
    assert o_sess.idle_expires_at == before_exp
