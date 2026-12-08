"""Signed Entry Token pre-auth gate (FR-17) with HMAC-SHA256 verification."""

from __future__ import annotations

import base64
import hashlib
import hmac
import time

from flask import current_app, request


def sign_entry_token(signing_key: str, subject: str = "gate", ttl_seconds: int = 86400) -> str:
    """Generate a signed entry token `<exp>.<b64sig>` for the pre-auth gate."""
    exp = int(time.time()) + ttl_seconds
    payload = f"{subject}:{exp}".encode("utf-8")
    sig = hmac.new(signing_key.encode("utf-8"), payload, hashlib.sha256).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
    return f"{subject}.{exp}.{sig_b64}"


def verify_entry_token(token: str | None, signing_key: str) -> bool:
    """Verify HMAC signature and expiry in constant time."""
    if not token or not signing_key:
        return False
    parts = token.split(".")
    if len(parts) != 3:
        return False
    subject, exp_str, sig_b64 = parts
    try:
        exp = int(exp_str)
    except ValueError:
        return False
    if exp < int(time.time()):
        return False
    payload = f"{subject}:{exp}".encode("utf-8")
    expected = hmac.new(signing_key.encode("utf-8"), payload, hashlib.sha256).digest()
    expected_b64 = base64.urlsafe_b64encode(expected).decode("ascii").rstrip("=")
    return hmac.compare_digest(sig_b64, expected_b64)


def has_valid_entry_gate() -> bool:
    """Check whether the pre-auth entry gate is satisfied or disabled."""
    if not current_app.config.get("ENTRY_TOKEN_REQUIRED", False):
        return True
    key = current_app.config.get("ENTRY_TOKEN_SIGNING_KEY", "")
    cookie_name = current_app.config.get("GATE_COOKIE_NAME", "__Host-gate")
    token = request.cookies.get(cookie_name) or request.headers.get("X-Entry-Token")
    return verify_entry_token(token, key)
