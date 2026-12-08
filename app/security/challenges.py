"""Short-lived single-use server-side challenges for WebAuthn and device binding."""

from __future__ import annotations

import json
import secrets
import threading
import time
from typing import Any

from flask import current_app

# ponytail: in-memory TTL fallback is single-process only; production multi-worker uses Redis.
_LOCAL_LOCK = threading.Lock()
_LOCAL_STORE: dict[str, tuple[float, str]] = {}


def _redis_client():
    url = current_app.config.get("REDIS_URL") or ""
    if not url or not url.startswith(("redis://", "rediss://")):
        return None
    import redis

    return redis.Redis.from_url(url, decode_responses=True)


def issue_challenge(kind: str, payload: dict[str, Any], ttl_seconds: int = 300) -> tuple[str, bytes]:
    """Generate and store a single-use 256-bit challenge bound to server metadata."""
    challenge_id = secrets.token_urlsafe(24)
    challenge_bytes = secrets.token_bytes(32)
    stored = json.dumps(
        {
            "challenge_hex": challenge_bytes.hex(),
            "payload": payload,
        }
    )
    key = f"chg:{kind}:{challenge_id}"

    client = _redis_client()
    if client is not None:
        try:
            client.setex(key, ttl_seconds, stored)
            return challenge_id, challenge_bytes
        except Exception:
            if not current_app.config.get("TESTING") and current_app.config.get("ENV") == "production":
                raise

    now = time.monotonic()
    with _LOCAL_LOCK:
        expired = [k for k, (exp, _) in _LOCAL_STORE.items() if exp <= now]
        for k in expired:
            _LOCAL_STORE.pop(k, None)
        _LOCAL_STORE[key] = (now + ttl_seconds, stored)
    return challenge_id, challenge_bytes


def consume_challenge(kind: str, challenge_id: str | None) -> tuple[bytes, dict[str, Any]] | None:
    """Atomically fetch and delete a single-use challenge."""
    if not challenge_id:
        return None
    key = f"chg:{kind}:{challenge_id}"
    raw: str | None = None

    client = _redis_client()
    if client is not None:
        try:
            raw = client.getdel(key)
        except Exception:
            if not current_app.config.get("TESTING") and current_app.config.get("ENV") == "production":
                raise

    if raw is None:
        with _LOCAL_LOCK:
            item = _LOCAL_STORE.pop(key, None)
        if item is not None:
            exp, val = item
            if exp > time.monotonic():
                raw = val

    if not raw:
        return None
    data = json.loads(raw)
    return bytes.fromhex(data["challenge_hex"]), data["payload"]
