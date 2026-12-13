"""Phase 7 calling tests: TURN credentials, call lifecycle, ephemeral signaling, and Ed25519 SAS."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import subprocess
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import select

from app.extensions import db
from app.models import CallSession, Device, SecurityAuditEvent, Session
from app.security.session_auth import hash_secret
from tests.test_phase2_e2ee import _setup_two_users_with_ed25519

ROOT_DIR = Path(__file__).resolve().parent.parent


def test_turn_credentials_hmac_and_security_gates(app):
    ctx = _setup_two_users_with_ed25519(app)
    oc = ctx["owner"]["client"]
    o_csrf = ctx["owner"]["csrf"]
    anon = app.test_client()

    # Unauthenticated visitor gets uniform 404.
    assert anon.post("/v1/calls/turn-credentials", base_url="https://localhost:5000").status_code == 404

    # Missing CSRF rejected with 403.
    no_csrf = oc.post(
        "/v1/calls/turn-credentials",
        headers={"Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    )
    assert no_csrf.status_code == 403

    # Auto STUN fallback when no TURN env vars are configured.
    stun_r = oc.post(
        "/v1/calls/turn-credentials",
        headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    )
    assert stun_r.status_code == 200
    stun_data = stun_r.get_json()
    assert stun_data["has_turn"] is False
    assert stun_data["relay_only"] is False
    assert any("stun:" in u for s in stun_data["ice_servers"] for u in s["urls"])

    # With coturn TURN_URL + TURN_SHARED_SECRET -> relay_only=True & valid time-limited HMAC.
    secret = "test-coturn-shared-secret-value-991"
    app.config["TURN_URL"] = "turns:turn.example.invalid:443?transport=tcp"
    app.config["TURN_SHARED_SECRET"] = secret
    app.config["CALL_ICE_POLICY"] = "auto"

    turn_r = oc.post(
        "/v1/calls/turn-credentials",
        headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    )
    assert turn_r.status_code == 200
    tdata = turn_r.get_json()
    assert tdata["has_turn"] is True
    assert tdata["relay_only"] is True
    assert secret not in json.dumps(tdata)
    assert ctx["owner"]["dev_id"] not in json.dumps(tdata)

    turn_entry = next(s for s in tdata["ice_servers"] if any(u.startswith("turns:") for u in s["urls"]))
    uname = turn_entry["username"]
    cred = turn_entry["credential"]
    expected = base64.b64encode(hmac.new(secret.encode(), uname.encode(), hashlib.sha1).digest()).decode("ascii")
    assert cred == expected

    # Quoted JSON-copied Metered TURN_URLS + quoted static username/credential are cleanly sanitized.
    app.config["TURN_URL"] = ""
    app.config["TURN_SHARED_SECRET"] = ""
    app.config["TURN_URLS"] = '["turn:global.relay.metered.ca:80", "turns:global.relay.metered.ca:443?transport=tcp"]'
    app.config["TURN_USERNAME"] = '"metered_user_1"'
    app.config["TURN_CREDENTIAL"] = '"metered_cred_2"'
    clean_r = oc.post(
        "/v1/calls/turn-credentials",
        headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
        base_url="https://localhost:5000",
    )
    assert clean_r.status_code == 200
    cdata = clean_r.get_json()
    assert cdata["has_turn"] is True
    assert cdata["relay_only"] is True
    static_entry = cdata["ice_servers"][0]
    assert static_entry["urls"] == [
        "turn:global.relay.metered.ca:80",
        "turns:global.relay.metered.ca:443?transport=tcp",
    ]
    assert static_entry["username"] == "metered_user_1"
    assert static_entry["credential"] == "metered_cred_2"


def test_call_lifecycle_ephemeral_signaling_and_zero_sdp_persistence(app):
    ctx = _setup_two_users_with_ed25519(app)
    oc = ctx["owner"]["client"]
    pc = ctx["partner"]["client"]
    o_csrf = ctx["owner"]["csrf"]
    p_csrf = ctx["partner"]["csrf"]

    # Anonymous & revoked devices are blocked with 404.
    assert app.test_client().get("/v1/calls/pending", base_url="https://localhost:5000").status_code == 404

    # Record partner idle_expires_at to confirm passive /v1/calls/pending uses touch_idle=False.
    p_sid = pc.get_cookie("__Host-sid", domain="localhost").value
    p_sess = db.session.get(Session, hash_secret(p_sid))
    assert p_sess is not None
    p_sess.last_seen_at = datetime.now(timezone.utc) - timedelta(seconds=90)
    p_sess.idle_expires_at = datetime.now(timezone.utc) + timedelta(minutes=20)
    db.session.commit()
    p_before_exp = p_sess.idle_expires_at

    # Owner initiates a video call.
    inv_r = oc.post(
        "/v1/calls/invite",
        headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
        json={"call_kind": "video"},
        base_url="https://localhost:5000",
    )
    assert inv_r.status_code == 201
    call_data = inv_r.get_json()
    call_id = call_data["call_id"]
    assert call_data["outcome"] == "ringing"
    assert call_data["call_kind"] == "video"

    # Caller cannot accept own invitation; second invite while ringing returns 409.
    assert (
        oc.post(
            f"/v1/calls/{call_id}/accept",
            headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
            base_url="https://localhost:5000",
        ).status_code
        == 400
    )
    assert (
        oc.post(
            "/v1/calls/invite",
            headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
            json={"call_kind": "audio"},
            base_url="https://localhost:5000",
        ).status_code
        == 409
    )

    # Partner polls /v1/calls/pending -> receives invite signal without extending idle expiry.
    pend_p = pc.get("/v1/calls/pending?after=0", base_url="https://localhost:5000")
    assert pend_p.status_code == 200
    pdata = pend_p.get_json()
    assert pdata["call"]["call_id"] == call_id
    assert any(s["kind"] == "invite" for s in pdata["signals"])
    p_cursor = pdata["next_seq"]
    db.session.refresh(p_sess)
    assert p_sess.idle_expires_at == p_before_exp

    # Partner device acknowledges incoming banner with ephemeral 'ringing' signal -> caller sees it.
    ring_ack = pc.post(
        f"/v1/calls/{call_id}/signal",
        headers={"X-CSRF-Token": p_csrf, "Origin": "https://localhost:5000"},
        json={"kind": "ringing", "payload": {"device_id": str(ctx["partner"]["dev_id"])}},
        base_url="https://localhost:5000",
    )
    assert ring_ack.status_code == 200
    pend_ring = oc.get("/v1/calls/pending?after=0", base_url="https://localhost:5000").get_json()
    assert any(s["kind"] == "ringing" for s in pend_ring["signals"])
    o_cursor_pre = pend_ring["next_seq"]

    # Partner accepts the call.
    acc_r = pc.post(
        f"/v1/calls/{call_id}/accept",
        headers={"X-CSRF-Token": p_csrf, "Origin": "https://localhost:5000"},
        json={},
        base_url="https://localhost:5000",
    )
    assert acc_r.status_code == 200
    assert acc_r.get_json()["outcome"] == "active"

    # Owner gets accept signal, then sends ephemeral offer + screen renegotiate.
    pend_o = oc.get(f"/v1/calls/pending?after={o_cursor_pre}", base_url="https://localhost:5000").get_json()
    assert any(s["kind"] == "accept" for s in pend_o["signals"])
    o_cursor = pend_o["next_seq"]

    sdp_sentinel = "v=0\r\na=fingerprint:sha-256 AA:BB:CC:DD:EE:FF:SECRET_SDP_MARKER"
    ice_sentinel = "candidate:1 1 UDP 2122252543 203.0.113.99 54321 typ relay"

    sig1 = oc.post(
        f"/v1/calls/{call_id}/signal",
        headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
        json={"kind": "offer", "payload": {"sdp": {"type": "offer", "sdp": sdp_sentinel}, "fp_sig": "sig1"}},
        base_url="https://localhost:5000",
    )
    assert sig1.status_code == 200

    sig2 = oc.post(
        f"/v1/calls/{call_id}/signal",
        headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
        json={"kind": "ice", "payload": {"candidate": {"candidate": ice_sentinel}}},
        base_url="https://localhost:5000",
    )
    assert sig2.status_code == 200

    # Partner receives ephemeral offer & ICE, sends answer back.
    pend_p2 = pc.get(f"/v1/calls/pending?after={p_cursor}", base_url="https://localhost:5000").get_json()
    assert [s["kind"] for s in pend_p2["signals"]] == ["offer", "ice"]
    assert pend_p2["signals"][0]["payload"]["sdp"]["sdp"] == sdp_sentinel

    sig3 = pc.post(
        f"/v1/calls/{call_id}/signal",
        headers={"X-CSRF-Token": p_csrf, "Origin": "https://localhost:5000"},
        json={"kind": "answer", "payload": {"sdp": {"type": "answer", "sdp": "v=0\r\nanswer"}, "fp_sig": "sig2"}},
        base_url="https://localhost:5000",
    )
    assert sig3.status_code == 200
    pend_o2 = oc.get(f"/v1/calls/pending?after={o_cursor}", base_url="https://localhost:5000").get_json()
    assert any(s["kind"] == "answer" for s in pend_o2["signals"])
    o_cursor = pend_o2["next_seq"]

    # Callee requests ICE restart via media_state, caller sends signed renegotiate offer.
    ice_req = pc.post(
        f"/v1/calls/{call_id}/signal",
        headers={"X-CSRF-Token": p_csrf, "Origin": "https://localhost:5000"},
        json={"kind": "media_state", "payload": {"want_ice_restart": True, "reason": "network_online"}},
        base_url="https://localhost:5000",
    )
    assert ice_req.status_code == 200
    pend_o3 = oc.get(f"/v1/calls/pending?after={o_cursor}", base_url="https://localhost:5000").get_json()
    assert any(s["kind"] == "media_state" and s["payload"].get("want_ice_restart") for s in pend_o3["signals"])

    # Verify DB & SecurityAuditEvent NEVER store SDP, ICE, or IP addresses.
    row = db.session.get(CallSession, uuid.UUID(call_id))
    assert row is not None
    assert row.outcome == "active"
    assert not hasattr(row, "sdp")
    assert not hasattr(row, "ice_candidates")
    audit_dump = json.dumps(
        [ev.meta for ev in db.session.scalars(select(SecurityAuditEvent)).all()]
    )
    assert "SECRET_SDP_MARKER" not in audit_dump
    assert "203.0.113.99" not in audit_dump

    # End call -> DB outcome='ended', ephemeral SDP/ICE purged, partner sees 'end'.
    end_r = oc.post(
        f"/v1/calls/{call_id}/end",
        headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
        json={"reason": "ended"},
        base_url="https://localhost:5000",
    )
    assert end_r.status_code == 200
    assert end_r.get_json()["outcome"] == "ended"
    pend_p3 = pc.get(f"/v1/calls/pending?after={p_cursor}", base_url="https://localhost:5000").get_json()
    assert any(s["kind"] == "end" for s in pend_p3["signals"])
    assert not any(s["kind"] in ("offer", "ice") for s in pend_p3["signals"])

    # Revoked device cannot access call endpoints.
    p_dev = db.session.get(Device, ctx["partner"]["dev_id"])
    assert p_dev is not None
    p_dev.state = "revoked"
    db.session.commit()
    assert pc.get("/v1/calls/pending", base_url="https://localhost:5000").status_code == 404

    # Manifest share_target declares enctype cleanly and starts at root '/' so expired PWAs land on signin cleanly.
    mf_r = oc.get("/manifest.webmanifest", base_url="https://localhost:5000")
    assert mf_r.status_code == 200
    assert mf_r.get_json()["start_url"] == "/"
    assert mf_r.get_json()["share_target"]["enctype"] == "application/x-www-form-urlencoded"

    # If the same caller device refreshes mid-active-call and dials again, zombie active call supersedes cleanly (no 409 lock).
    z_call = CallSession(
        conversation_id=row.conversation_id,
        caller_account_id=row.caller_account_id,
        caller_device_id=ctx["owner"]["dev_id"],
        callee_device_id=ctx["partner"]["dev_id"],
        call_kind="audio",
        outcome="active",
        started_at=datetime.now(timezone.utc),
        answered_at=datetime.now(timezone.utc),
    )
    db.session.add(z_call)
    db.session.commit()
    z_id = z_call.id
    reinvite = oc.post(
        "/v1/calls/invite",
        headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
        json={"call_kind": "audio"},
        base_url="https://localhost:5000",
    )
    assert reinvite.status_code == 201
    db.session.expire_all()
    assert db.session.get(CallSession, z_id).outcome == "ended"


def test_call_sas_and_ed25519_fingerprint_signing_in_crypto_js():
    crypto_url = (ROOT_DIR / "app" / "static" / "js" / "crypto.js").as_uri()
    sodium_url = (ROOT_DIR / "app" / "static" / "vendor" / "sodium" / "libsodium-wrappers.mjs").as_uri()
    script = f"""
import * as c from {json.dumps(crypto_url)};
import sodium from {json.dumps(sodium_url)};
await sodium.ready;
const kp = sodium.crypto_sign_keypair();
const payload = "call-1|AA:BB:CC";
const sig = c.toB64u(sodium.crypto_sign_detached(new TextEncoder().encode(payload), kp.privateKey));
const ok = await c.verifyPeerCallSignature(c.toB64u(kp.publicKey), payload, sig);
const bad = await c.verifyPeerCallSignature(c.toB64u(kp.publicKey), "call-1|TAMPERED", sig);
const sas1 = await c.computeCallSasCode("AA:BB:CC", "11:22:33");
const sas2 = await c.computeCallSasCode("11:22:33", "AA:BB:CC");
console.log(JSON.stringify({{ ok, bad, sas1, sas2 }}));
"""
    res = subprocess.run(
        ["node", "--experimental-default-type=module", "-e", script],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    out = json.loads(res.stdout.strip())
    assert out["ok"] is True
    assert out["bad"] is False
    assert len(out["sas1"]) == 4 and out["sas1"].isdigit()
    assert out["sas1"] == out["sas2"]


def test_call_history_endpoint_with_durations_and_caller(app):
    ctx = _setup_two_users_with_ed25519(app)
    oc = ctx["owner"]["client"]
    pc = ctx["partner"]["client"]
    o_csrf = ctx["owner"]["csrf"]
    p_csrf = ctx["partner"]["csrf"]

    # Unauthenticated gets 404.
    assert app.test_client().get("/v1/calls/history", base_url="https://localhost:5000").status_code == 404

    # 1. Owner starts audio call -> Partner declines (duration 0, outcome declined).
    c1 = oc.post(
        "/v1/calls/invite",
        headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
        json={"call_kind": "audio"},
        base_url="https://localhost:5000",
    ).get_json()["call_id"]
    pc.post(
        f"/v1/calls/{c1}/end",
        headers={"X-CSRF-Token": p_csrf, "Origin": "https://localhost:5000"},
        json={"reason": "declined"},
        base_url="https://localhost:5000",
    )

    # 2. Partner starts video call -> Owner accepts -> simulate 75s talk -> Owner ends.
    c2 = pc.post(
        "/v1/calls/invite",
        headers={"X-CSRF-Token": p_csrf, "Origin": "https://localhost:5000"},
        json={"call_kind": "video"},
        base_url="https://localhost:5000",
    ).get_json()["call_id"]
    oc.post(
        f"/v1/calls/{c2}/accept",
        headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
        json={},
        base_url="https://localhost:5000",
    )
    row2 = db.session.get(CallSession, uuid.UUID(c2))
    assert row2 is not None and row2.answered_at is not None
    row2.answered_at = datetime.now(timezone.utc) - timedelta(seconds=75)
    db.session.commit()

    end2 = oc.post(
        f"/v1/calls/{c2}/end",
        headers={"X-CSRF-Token": o_csrf, "Origin": "https://localhost:5000"},
        json={"reason": "ended"},
        base_url="https://localhost:5000",
    )
    assert end2.status_code == 200
    assert end2.get_json()["duration_seconds"] >= 74

    # Owner's view of history: newest first (video incoming >=74s from Meera, audio outgoing 0s declined).
    oh = oc.get("/v1/calls/history", base_url="https://localhost:5000").get_json()["calls"]
    assert len(oh) == 2
    assert oh[0]["call_id"] == c2
    assert oh[0]["direction"] == "incoming"
    assert oh[0]["caller_display_name"] == "Meera"
    assert oh[0]["call_kind"] == "video"
    assert oh[0]["outcome"] == "ended"
    assert oh[0]["duration_seconds"] >= 74
    assert oh[0]["started_at"] and oh[0]["ended_at"]

    assert oh[1]["call_id"] == c1
    assert oh[1]["direction"] == "outgoing"
    assert oh[1]["caller_display_name"] == "Aditi"
    assert oh[1]["outcome"] == "declined"
    assert oh[1]["duration_seconds"] == 0

    # Partner's view swaps direction symmetrically.
    ph = pc.get("/v1/calls/history", base_url="https://localhost:5000").get_json()["calls"]
    assert ph[0]["direction"] == "outgoing"
    assert ph[1]["direction"] == "incoming"
