"""Append-only security audit logging without secrets or message content."""

from __future__ import annotations

import uuid
from typing import Any

from app.extensions import db
from app.models.security import SecurityAuditEvent

_FORBIDDEN_KEY_FRAGMENTS = (
    "token",
    "cookie",
    "secret",
    "password",
    "private",
    "recovery",
    "ciphertext",
    "plaintext",
    "message",
    "file_name",
    "filename",
    "challenge",
    "csrf",
    "sid",
)


def _sanitize_meta(meta: dict[str, Any] | None) -> dict[str, Any]:
    """Strip any keys that could carry secrets, tokens, keys, or chat content."""
    if not meta:
        return {}
    cleaned: dict[str, Any] = {}
    for key, val in meta.items():
        low = str(key).lower()
        if any(frag in low for frag in _FORBIDDEN_KEY_FRAGMENTS):
            continue
        if isinstance(val, (str, int, float, bool)) or val is None:
            cleaned[str(key)] = val
        elif isinstance(val, uuid.UUID):
            cleaned[str(key)] = str(val)
        else:
            cleaned[str(key)] = str(val)[:128]
    return cleaned


def log_audit_event(
    event_type: str,
    outcome: str,
    actor_account_id: uuid.UUID | None = None,
    meta: dict[str, Any] | None = None,
    *,
    commit: bool = False,
) -> SecurityAuditEvent:
    """Append a content-free, secret-free audit record."""
    event = SecurityAuditEvent(
        actor_account_id=actor_account_id,
        event_type=event_type,
        outcome=outcome,
        meta=_sanitize_meta(meta),
    )
    db.session.add(event)
    if commit:
        db.session.commit()
    return event
