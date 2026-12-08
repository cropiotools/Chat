"""Pytest configuration and shared fixtures."""

from __future__ import annotations

import os
import secrets
from urllib.parse import urlparse

import pytest

from app import create_app
from app.extensions import db


@pytest.fixture
def app():
    """Create an isolated test application using TEST_DATABASE_URL or SQLite in-memory."""
    test_db_url = os.environ.get("TEST_DATABASE_URL", "sqlite:///:memory:")
    if not test_db_url.startswith("sqlite"):
        db_name = urlparse(test_db_url).path.lstrip("/")
        if not db_name.endswith("_test"):
            raise RuntimeError(
                f"Refusing to run destructive test fixture against non-_test database {db_name!r}."
            )
    application = create_app(
        {
            "TESTING": True,
            "ENV": "testing",
            "SECRET_KEY": secrets.token_urlsafe(32),
            "ENTRY_TOKEN_SIGNING_KEY": secrets.token_urlsafe(32),
            "ENTRY_TOKEN_REQUIRED": False,
            "SQLALCHEMY_DATABASE_URI": test_db_url,
            "RATELIMIT_STORAGE_URI": "memory://",
            "SESSION_COOKIE_SECURE": True,
            "ALLOWED_ORIGINS": ("https://localhost",),
        }
    )
    with application.app_context():
        db.create_all()
        yield application
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    """Return an HTTPS-mode Flask test client."""
    return app.test_client()
