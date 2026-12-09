"""Foundation tests: schema invariants, security headers, uniform 404, entry gate, CLI."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models import Account, Attachment, Device, Invitation, SecurityAuditEvent, Session
from app.security.audit import log_audit_event
from app.security.entry_gate import sign_entry_token, verify_entry_token
from app.security.session_auth import hash_secret


def test_uniform_404_and_security_headers(client):
    resp_a = client.get("/does-not-exist", base_url="https://localhost")
    resp_b = client.get("/owner/accounts", base_url="https://localhost")
    resp_c = client.post("/v1/messages", base_url="https://localhost")

    for resp in (resp_a, resp_b, resp_c):
        assert resp.status_code == 404
        assert resp.data == resp_a.data
        assert b"Page not found" in resp.data
        assert b"Duet" not in resp.data
        assert resp.headers["X-Content-Type-Options"] == "nosniff"
        assert resp.headers["Referrer-Policy"] == "no-referrer"
        assert "noindex" in resp.headers["X-Robots-Tag"]
        assert "no-store" in resp.headers["Cache-Control"]
        assert "default-src 'none'" in resp.headers["Content-Security-Policy"]
        assert "img-src 'self' data: blob:" in resp.headers["Content-Security-Policy"]
        assert "media-src 'self' blob:" in resp.headers["Content-Security-Policy"]
        assert "frame-src 'self' blob:" in resp.headers["Content-Security-Policy"]
        assert "'wasm-unsafe-eval'" in resp.headers["Content-Security-Policy"]
        assert "'unsafe-eval'" not in resp.headers["Content-Security-Policy"]
        assert "Strict-Transport-Security" in resp.headers


def test_two_account_rule_enforced_by_database(app):
    owner = Account(display_name="Aditi", role="owner", status="approved")
    partner = Account(display_name="Meera", role="partner", status="pending")
    db.session.add_all([owner, partner])
    db.session.commit()

    # Third account (even pending) cannot be created for either role.
    third_partner = Account(display_name="Rohan", role="partner", status="pending")
    db.session.add(third_partner)
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()

    # Removed partner frees the partner seat.
    partner.status = "removed"
    partner.removed_at = datetime.now(timezone.utc)
    db.session.commit()

    replacement = Account(display_name="Rohan", role="partner", status="pending")
    db.session.add(replacement)
    db.session.commit()
    assert replacement.id is not None


def test_case_insensitive_unique_display_name_among_active_accounts(app):
    db.session.add(Account(display_name="Aditi", role="owner", status="approved"))
    db.session.commit()

    db.session.add(Account(display_name="aditi", role="partner", status="pending"))
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()


def test_one_active_session_per_device_constraint(app):
    acc = Account(display_name="Aditi", role="owner", status="approved")
    db.session.add(acc)
    db.session.flush()
    dev = Device(
        account_id=acc.id,
        public_identity_key=b"id-key",
        public_device_key=b"dev-key",
        state="trusted",
        enrollment_method="first_device_verified",
    )
    db.session.add(dev)
    db.session.flush()

    now = datetime.now(timezone.utc)
    s1 = Session(
        id_hash=hash_secret("sid-1"),
        account_id=acc.id,
        device_id=dev.id,
        csrf_secret_hash=hash_secret("csrf-1"),
        idle_expires_at=now + timedelta(minutes=30),
        absolute_expires_at=now + timedelta(hours=12),
    )
    s2 = Session(
        id_hash=hash_secret("sid-2"),
        account_id=acc.id,
        device_id=dev.id,
        csrf_secret_hash=hash_secret("csrf-2"),
        idle_expires_at=now + timedelta(minutes=30),
        absolute_expires_at=now + timedelta(hours=12),
    )
    db.session.add(s1)
    db.session.commit()
    db.session.add(s2)
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()


def test_attachment_size_cap_constraint(app):
    acc = Account(display_name="Aditi", role="owner", status="approved")
    db.session.add(acc)
    db.session.flush()
    dev = Device(
        account_id=acc.id,
        public_identity_key=b"id-key",
        public_device_key=b"dev-key",
        state="trusted",
        enrollment_method="first_device_verified",
    )
    db.session.add(dev)
    db.session.flush()

    from app.models import Conversation

    conv = Conversation()
    db.session.add(conv)
    db.session.flush()

    oversized = Attachment(
        conversation_id=conv.id,
        uploader_device_id=dev.id,
        storage_key="obj/oversized",
        encrypted_manifest=b"manifest",
        ciphertext_bytes=104_857_601,
    )
    db.session.add(oversized)
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()


def test_audit_log_strips_forbidden_secret_keys(app):
    event = log_audit_event(
        "invite_created",
        "success",
        meta={
            "invitation_id": str(uuid.uuid4()),
            "invite_token": "MUST-NOT-BE-LOGGED",
            "session_cookie": "MUST-NOT-BE-LOGGED",
            "recovery_key": "MUST-NOT-BE-LOGGED",
        },
        commit=True,
    )
    saved = db.session.get(SecurityAuditEvent, event.id)
    assert saved is not None
    assert "invitation_id" in saved.meta
    assert "invite_token" not in saved.meta
    assert "session_cookie" not in saved.meta
    assert "recovery_key" not in saved.meta


def test_create_owner_cli_once_then_disabled(app):
    runner = app.test_cli_runner()
    res1 = runner.invoke(args=["create-owner", "--name", "Aditi"])
    assert res1.exit_code == 0
    assert "One-time bootstrap token" in res1.output

    inv = db.session.query(Invitation).one()
    tok_line = [ln for ln in res1.output.splitlines() if "One-time bootstrap token" in ln][0]
    raw_tok = tok_line.split(": ", 1)[1]
    assert inv.token_hash == hash_secret(raw_tok)

    # Second run must fail (bootstrap disabled).
    res2 = runner.invoke(args=["create-owner", "--name", "SecondOwner"])
    assert res2.exit_code != 0
    assert "disabled" in res2.output.lower()


def test_entry_token_sign_and_verify():
    key = "a-strong-signing-secret-for-entry-gate"
    tok = sign_entry_token(key, subject="gate", ttl_seconds=60)
    assert verify_entry_token(tok, key) is True
    assert verify_entry_token(tok + "x", key) is False
    expired = sign_entry_token(key, subject="gate", ttl_seconds=-10)
    assert verify_entry_token(expired, key) is False


def test_wsgi_waitress_entrypoint(monkeypatch):
    import importlib
    import sys

    monkeypatch.setenv("FLASK_ENV", "development")
    monkeypatch.setenv("DATABASE_URL", "sqlite:///:memory:")
    monkeypatch.setenv("SECRET_KEY", "a" * 40)

    sys.modules.pop("wsgi", None)
    wsgi = importlib.import_module("wsgi")
    assert wsgi.application is not None

    served = {}

    def fake_serve(app_obj, host, port, ident=None, threads=4, **_kwargs):
        served["app"] = app_obj
        served["host"] = host
        served["port"] = port
        served["ident"] = ident
        served["threads"] = threads

    import waitress

    monkeypatch.setattr(waitress, "serve", fake_serve)
    monkeypatch.setattr(sys, "argv", ["wsgi.py", "--host", "0.0.0.0", "--port", "5050"])
    wsgi.main()
    assert served == {
        "app": wsgi.application,
        "host": "0.0.0.0",
        "port": 5050,
        "ident": None,
        "threads": 16,
    }


def test_railway_database_url_and_proxy_defaults(monkeypatch):
    from app import create_app
    from app.config import Config, normalize_database_url

    assert (
        normalize_database_url("postgres://u:p@host:5432/railway")
        == "postgresql+psycopg://u:p@host:5432/railway"
    )
    assert (
        normalize_database_url("postgresql://u:p@host:5432/railway")
        == "postgresql+psycopg://u:p@host:5432/railway"
    )
    assert (
        normalize_database_url("postgresql+psycopg://u:p@host:5432/railway")
        == "postgresql+psycopg://u:p@host:5432/railway"
    )

    monkeypatch.setenv("FLASK_ENV", "production")
    monkeypatch.setenv("SECRET_KEY", "x" * 48)
    monkeypatch.setenv("DATABASE_URL", "sqlite:///:memory:")
    monkeypatch.delenv("WEBAUTHN_RP_ID", raising=False)
    monkeypatch.delenv("WEBAUTHN_ORIGIN", raising=False)
    monkeypatch.delenv("ALLOWED_ORIGINS", raising=False)
    monkeypatch.setenv("RAILWAY_PUBLIC_DOMAIN", "chat-test.up.railway.app")

    prod_app = create_app()
    assert prod_app.config["WEBAUTHN_RP_ID"] == "chat-test.up.railway.app"
    assert prod_app.config["WEBAUTHN_ORIGIN"] == "https://chat-test.up.railway.app"
    assert prod_app.config["ALLOWED_ORIGINS"] == ("https://chat-test.up.railway.app",)

    r = prod_app.test_client().get(
        "/signin",
        headers={"X-Forwarded-Proto": "https", "X-Forwarded-Host": "chat-test.up.railway.app"},
    )
    assert r.status_code == 200
    assert "Strict-Transport-Security" in r.headers
    # Restore Config defaults from workspace .env so sibling tests are unaffected.
    monkeypatch.undo()
    Config.load_from_env()
