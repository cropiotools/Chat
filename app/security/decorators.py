"""Central authorization decorator for all protected routes."""

from __future__ import annotations

from functools import wraps
from typing import Callable

from flask import current_app, g, jsonify, make_response, redirect, request

from app.extensions import db
from app.models.account import Account
from app.models.device import Device
from app.security.entry_gate import has_valid_entry_gate
from app.security.errors import uniform_404
from app.security.session_auth import (
    derive_session_csrf_token,
    has_fresh_step_up,
    is_within_rotation_grace,
    load_active_session,
    rotate_server_session,
    set_session_cookie,
    verify_csrf_and_origin,
)

_UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def require_auth(
    *,
    role: str | None = None,
    require_trusted_device: bool = True,
    require_csrf: bool = True,
    require_step_up: bool = False,
    touch_idle: bool = True,
    allow_locked: bool = False,
    allow_rotate: bool = True,
) -> Callable:
    """Enforce entry gate, server session, approved account, device trust, CSRF, and step-up."""

    def decorator(fn: Callable) -> Callable:
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if not has_valid_entry_gate():
                return uniform_404()

            cookie_name = current_app.config.get("SESSION_COOKIE_NAME", "__Host-sid")
            raw_sid = request.cookies.get(cookie_name)
            sess, needs_rotation = load_active_session(raw_sid, touch_idle=touch_idle)
            if sess is None:
                return uniform_404()

            account = db.session.get(Account, sess.account_id)
            device = db.session.get(Device, sess.device_id)
            if account is None or account.status != "approved":
                return uniform_404()
            if device is None or device.state == "revoked":
                return uniform_404()
            if require_trusted_device and device.state != "trusted":
                return uniform_404()
            if role is not None and account.role != role:
                return uniform_404()

            if not allow_locked and sess.locked_at is not None:
                if request.path.startswith("/v1/"):
                    return jsonify({"error": "Session is locked.", "locked": True}), 423
                return redirect("/lock")

            if require_csrf and request.method in _UNSAFE_METHODS:
                if not verify_csrf_and_origin(sess):
                    return jsonify({"error": "Invalid CSRF token or origin."}), 403

            if require_step_up and not has_fresh_step_up(account.id, sess):
                return jsonify(
                    {"error": "Fresh passkey verification required.", "step_up_required": True}
                ), 403

            new_raw_sid = None
            new_raw_csrf = None
            if needs_rotation and allow_rotate:
                new_raw_sid, new_raw_csrf, sess = rotate_server_session(
                    sess, touch_idle=touch_idle
                )

            if db.session.dirty or db.session.new or db.session.deleted:
                db.session.commit()

            g.current_session = sess
            g.current_account = account
            g.current_device = device
            current_csrf = new_raw_csrf or derive_session_csrf_token(sess.id_hash)
            g.csrf_token = current_csrf
            within_grace = False if new_raw_sid is not None else is_within_rotation_grace(sess)

            result = fn(*args, **kwargs)
            resp = make_response(result)
            if new_raw_sid is not None:
                set_session_cookie(resp, new_raw_sid)
                resp.headers["X-Rotated-CSRF"] = current_csrf
            elif within_grace:
                resp.headers.setdefault("X-Rotated-CSRF", current_csrf)
            return resp

        return wrapper

    return decorator
