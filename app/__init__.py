"""Flask application factory."""

from __future__ import annotations

import mimetypes
import os

from flask import Flask, request
from werkzeug.middleware.proxy_fix import ProxyFix

mimetypes.add_type("text/javascript", ".mjs", strict=False)

from app.cli import register_cli
from app.config import Config, normalize_database_url, validate_runtime_config
from app.extensions import db, limiter, migrate, socketio
from app.security.errors import uniform_404
from app.security.headers import apply_security_headers


def create_app(config_override: dict | None = None) -> Flask:
    """Create and configure the Flask application instance."""
    instance_path = os.environ.get("INSTANCE_PATH", "").strip() or None
    flask_app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static",
        instance_path=instance_path,
    )
    Config.load_from_env()
    flask_app.config.from_object(Config)
    if config_override:
        flask_app.config.update(config_override)
    flask_app.config["SQLALCHEMY_DATABASE_URI"] = normalize_database_url(
        flask_app.config.get("SQLALCHEMY_DATABASE_URI")
    )

    if flask_app.config.get("ENV") == "production" and not flask_app.config.get("TESTING"):
        # Trust Railway / reverse-proxy X-Forwarded-Proto & Host for HTTPS & HSTS.
        flask_app.wsgi_app = ProxyFix(  # type: ignore[method-assign]
            flask_app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1
        )

    validate_runtime_config(flask_app.config)

    # Import models so SQLAlchemy and Alembic discover all 13 tables.
    from app import models as _models  # noqa: F401

    db.init_app(flask_app)
    migrate.init_app(flask_app, db)
    limiter.init_app(flask_app)
    flask_app.extensions["ops_http_5xx_count"] = 0

    from app.accounts import accounts_bp
    from app.attachments import attachments_bp
    from app.auth import auth_bp
    from app.backups import backups_bp
    from app.calls import calls_bp
    from app.devices import devices_bp
    from app.messages import messages_bp
    from app.owner import owner_bp

    flask_app.register_blueprint(auth_bp)
    flask_app.register_blueprint(accounts_bp)
    flask_app.register_blueprint(attachments_bp)
    flask_app.register_blueprint(backups_bp)
    flask_app.register_blueprint(calls_bp)
    flask_app.register_blueprint(devices_bp)
    flask_app.register_blueprint(messages_bp)
    flask_app.register_blueprint(owner_bp)

    # Initialize Socket.IO after importing blueprints so @socketio.on decorators
    # populate socketio.handlers instead of attaching only to the first server instance.
    allowed_origins = list(flask_app.config.get("ALLOWED_ORIGINS") or ())
    socketio.init_app(
        flask_app,
        cors_allowed_origins=allowed_origins or None,
        manage_session=False,
    )

    @flask_app.after_request
    def _security_headers(response):
        if response.status_code >= 500:
            flask_app.extensions["ops_http_5xx_count"] = (
                int(flask_app.extensions.get("ops_http_5xx_count", 0)) + 1
            )
        if request.path.endswith(".mjs"):
            response.headers["Content-Type"] = "text/javascript; charset=utf-8"
        return apply_security_headers(response)

    @flask_app.errorhandler(404)
    def _handle_404(_err):
        return uniform_404()

    @flask_app.errorhandler(405)
    def _handle_405(_err):
        # Do not leak valid endpoints via 405 Method Not Allowed on hidden paths.
        return uniform_404()

    @flask_app.errorhandler(429)
    def _handle_429(_err):
        from flask import jsonify

        return jsonify({"error": "Too many attempts. Try again in 5 minutes."}), 429

    @flask_app.get("/healthz")
    def _healthz():
        # Hidden behind entry gate / uniform 404 unless explicitly allowed? Keep invisible externally.
        if not flask_app.config.get("TESTING"):
            return uniform_404()
        return {"status": "ok"}, 200

    register_cli(flask_app)
    return flask_app
