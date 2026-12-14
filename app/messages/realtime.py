"""Socket.IO /v1/realtime namespace with Origin, session, and device-trust checks."""

from __future__ import annotations

from flask import current_app, request
from flask_socketio import join_room

from app.extensions import db, socketio
from app.models.account import Account
from app.models.device import Device
from app.security.entry_gate import has_valid_entry_gate
from app.security.session_auth import load_active_session


@socketio.on("connect", namespace="/v1/realtime")
def on_connect(_auth=None):
    """Reject Socket.IO connections unless Origin, entry gate, session, and device are valid."""
    if not has_valid_entry_gate():
        return False

    allowed = tuple(current_app.config.get("ALLOWED_ORIGINS") or ())
    origin = (request.headers.get("Origin") or "").strip().rstrip("/")
    if allowed and origin not in allowed:
        return False

    cookie_name = current_app.config.get("SESSION_COOKIE_NAME", "__Host-sid")
    sess, _needs_rot = load_active_session(request.cookies.get(cookie_name))
    if sess is None or sess.locked_at is not None:
        return False

    acc = db.session.get(Account, sess.account_id)
    dev = db.session.get(Device, sess.device_id)
    if acc is None or acc.status != "approved" or dev is None or dev.state != "trusted":
        return False

    join_room(f"device:{dev.id}")
    return True
