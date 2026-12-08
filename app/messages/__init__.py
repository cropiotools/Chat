"""Messages blueprint and realtime package."""
from app.messages.routes import messages_bp
from app.messages import realtime as _realtime  # noqa: F401

__all__ = ["messages_bp"]
