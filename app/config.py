"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return int(raw.strip())


def _parse_origins(raw: str | None) -> tuple[str, ...]:
    if not raw:
        return ()
    return tuple(o.strip().rstrip("/") for o in raw.split(",") if o.strip())


def normalize_database_url(raw: str | None) -> str:
    """Ensure PostgreSQL URLs use the installed psycopg v3 SQLAlchemy dialect."""
    url = (raw or "").strip()
    if url.startswith("postgres://"):
        return "postgresql+psycopg://" + url[len("postgres://") :]
    if url.startswith("postgresql://"):
        return "postgresql+psycopg://" + url[len("postgresql://") :]
    return url


class Config:
    """Base configuration matching .env.example and security rules."""

    TESTING = False
    DEBUG = False

    ENV = os.environ.get("FLASK_ENV", "production").strip().lower()
    SECRET_KEY = os.environ.get("SECRET_KEY", "")
    ENTRY_TOKEN_SIGNING_KEY = os.environ.get("ENTRY_TOKEN_SIGNING_KEY", "")
    ENTRY_TOKEN_REQUIRED = _env_bool("ENTRY_TOKEN_REQUIRED", False)

    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL", "")
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {"pool_pre_ping": True}

    REDIS_URL = os.environ.get("REDIS_URL", "")
    RATELIMIT_STORAGE_URI = os.environ.get("REDIS_URL", "") or "memory://"
    RATELIMIT_HEADERS_ENABLED = True

    WEBAUTHN_RP_ID = os.environ.get("WEBAUTHN_RP_ID", "localhost")
    WEBAUTHN_RP_NAME = "App"  # neutral RP display name
    WEBAUTHN_ORIGIN = os.environ.get("WEBAUTHN_ORIGIN", "https://localhost:5000")
    ALLOWED_ORIGINS = _parse_origins(
        os.environ.get("ALLOWED_ORIGINS", "https://localhost:5000")
    )

    SESSION_IDLE_MINUTES = _env_int("SESSION_IDLE_MINUTES", 30)
    SESSION_ABSOLUTE_HOURS = _env_int("SESSION_ABSOLUTE_HOURS", 12)
    SESSION_ROTATE_MINUTES = _env_int("SESSION_ROTATE_MINUTES", 15)
    SESSION_ROTATE_GRACE_SECONDS = _env_int("SESSION_ROTATE_GRACE_SECONDS", 30)
    STEP_UP_WINDOW_MINUTES = _env_int("STEP_UP_WINDOW_MINUTES", 5)
    MAX_SESSIONS_PER_ACCOUNT = _env_int("MAX_SESSIONS_PER_ACCOUNT", 10)
    CLIENT_IDLE_LOCK_MINUTES = _env_int("CLIENT_IDLE_LOCK_MINUTES", 5)

    SESSION_COOKIE_NAME = "__Host-sid"
    GATE_COOKIE_NAME = "__Host-gate"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_SAMESITE = "Strict"
    PERMANENT_SESSION_LIFETIME = timedelta(hours=12)

    MAX_ATTACHMENT_BYTES = _env_int("MAX_ATTACHMENT_BYTES", 104_857_600)
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # API JSON / form request ceiling
    SEND_FILE_MAX_AGE_DEFAULT = 0
    LEGACY_AUTH = _env_bool("LEGACY_AUTH", False)

    OBJECT_STORAGE_BUCKET = os.environ.get("OBJECT_STORAGE_BUCKET", "")
    OBJECT_STORAGE_ENDPOINT = os.environ.get("OBJECT_STORAGE_ENDPOINT", "")

    TURN_URL = os.environ.get("TURN_URL", "")
    TURN_URLS = os.environ.get("TURN_URLS", "")
    TURN_SHARED_SECRET = os.environ.get("TURN_SHARED_SECRET", "")
    TURN_USERNAME = os.environ.get("TURN_USERNAME", "")
    TURN_CREDENTIAL = os.environ.get("TURN_CREDENTIAL", "")
    CF_TURN_KEY_ID = os.environ.get("CF_TURN_KEY_ID", "")
    CF_TURN_API_TOKEN = os.environ.get("CF_TURN_API_TOKEN", "")
    CALL_ICE_POLICY = os.environ.get("CALL_ICE_POLICY", "auto").strip().lower()

    @classmethod
    def load_from_env(cls, env_file: Path | None = None) -> type[Config]:
        """Load .env for non-production environments and validate required secrets."""
        target = env_file or (BASE_DIR / ".env")
        if os.environ.get("FLASK_ENV", "").strip().lower() != "production" and target.exists():
            load_dotenv(target, override=False)
        cls.ENV = os.environ.get("FLASK_ENV", "production").strip().lower()
        cls.SECRET_KEY = os.environ.get("SECRET_KEY", "")
        cls.ENTRY_TOKEN_SIGNING_KEY = os.environ.get("ENTRY_TOKEN_SIGNING_KEY", "")
        cls.ENTRY_TOKEN_REQUIRED = _env_bool("ENTRY_TOKEN_REQUIRED", False)
        cls.SQLALCHEMY_DATABASE_URI = normalize_database_url(
            os.environ.get("DATABASE_URL", "")
        )
        cls.REDIS_URL = os.environ.get("REDIS_URL", "")
        cls.RATELIMIT_STORAGE_URI = cls.REDIS_URL or "memory://"
        railway_domain = os.environ.get("RAILWAY_PUBLIC_DOMAIN", "").strip()
        default_rp_id = railway_domain or "localhost"
        default_origin = f"https://{railway_domain}" if railway_domain else "https://localhost:5000"
        cls.WEBAUTHN_RP_ID = os.environ.get("WEBAUTHN_RP_ID") or default_rp_id
        cls.WEBAUTHN_ORIGIN = os.environ.get("WEBAUTHN_ORIGIN") or default_origin
        cls.ALLOWED_ORIGINS = _parse_origins(
            os.environ.get("ALLOWED_ORIGINS") or default_origin
        )
        cls.LEGACY_AUTH = _env_bool("LEGACY_AUTH", False)
        cls.TURN_URL = os.environ.get("TURN_URL", "")
        cls.TURN_URLS = os.environ.get("TURN_URLS", "")
        cls.TURN_SHARED_SECRET = os.environ.get("TURN_SHARED_SECRET", "")
        cls.TURN_USERNAME = os.environ.get("TURN_USERNAME", "")
        cls.TURN_CREDENTIAL = os.environ.get("TURN_CREDENTIAL", "")
        cls.CF_TURN_KEY_ID = os.environ.get("CF_TURN_KEY_ID", "")
        cls.CF_TURN_API_TOKEN = os.environ.get("CF_TURN_API_TOKEN", "")
        cls.CALL_ICE_POLICY = os.environ.get("CALL_ICE_POLICY", "auto").strip().lower()
        return cls


def validate_runtime_config(config: dict) -> None:
    """Fail closed if production secrets or cookie rules are missing/unsafe."""
    env = str(config.get("ENV", "production")).lower()
    is_testing = bool(config.get("TESTING"))
    secret = config.get("SECRET_KEY") or ""
    insecure_placeholders = {
        "",
        "generate-a-long-random-value",
        "change-me",
        "dev",
        "secret",
    }
    if not is_testing and env == "production":
        if config.get("DEBUG"):
            raise RuntimeError("DEBUG must be False in production.")
        if secret in insecure_placeholders or len(secret) < 32:
            raise RuntimeError("SECRET_KEY must be a >=32 char random secret in production.")
        if not config.get("SQLALCHEMY_DATABASE_URI"):
            raise RuntimeError("DATABASE_URL is required in production.")
        if not config.get("SESSION_COOKIE_SECURE"):
            raise RuntimeError("SESSION_COOKIE_SECURE must be True in production.")
