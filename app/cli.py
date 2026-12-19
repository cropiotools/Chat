"""Flask CLI commands for one-time owner bootstrap and scheduled purges."""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone

import click
from flask import Flask
from sqlalchemy import delete, select

from app.extensions import db
from app.models.account import Account, Invitation
from app.models.messaging import MessageEnvelope
from app.models.security import Session
from app.security.audit import log_audit_event
from app.security.session_auth import hash_secret


def register_cli(app: Flask) -> None:
    """Register administrative CLI commands on the Flask application."""

    @app.cli.command("create-owner")
    @click.option("--name", required=True, help="Display name for the owner (3-32 chars).")
    def create_owner_command(name: str) -> None:
        """Create the single owner account once, then disable itself permanently."""
        clean_name = name.strip()
        if not (3 <= len(clean_name) <= 32):
            raise click.ClickException("Display name must be between 3 and 32 characters.")

        existing_owner = db.session.scalar(
            select(Account).where(
                Account.role == "owner",
                Account.status != "removed",
            )
        )
        if existing_owner is not None:
            log_audit_event(
                "owner_bootstrap_rejected",
                "denied",
                meta={"reason": "owner_already_exists"},
                commit=True,
            )
            raise click.ClickException(
                "An active owner already exists. Owner bootstrap is disabled."
            )

        now = datetime.now(timezone.utc)
        owner = Account(
            display_name=clean_name,
            role="owner",
            status="approved",
            created_at=now,
            approved_at=now,
        )
        db.session.add(owner)
        db.session.flush()

        # Issue a single-use 24h bootstrap token for first passkey & device enrollment.
        raw_token = secrets.token_urlsafe(32)
        invite = Invitation(
            token_hash=hash_secret(raw_token),
            created_by=owner.id,
            expires_at=now + timedelta(hours=24),
            redeemed_by=owner.id,
            redeemed_at=now,
            approved_at=now,
        )
        db.session.add(invite)
        db.session.flush()
        log_audit_event(
            "owner_bootstrap_created",
            "success",
            actor_account_id=owner.id,
            meta={"invitation_id": str(invite.id)},
        )
        db.session.commit()

        origin = str(app.config.get("WEBAUTHN_ORIGIN") or "http://localhost:5000").rstrip("/")
        click.echo(f"Owner account created: {owner.id}")
        click.echo(f"One-time bootstrap token (shown once): {raw_token}")
        click.echo(f"Enroll passkey at: {origin}/enroll?token={raw_token}")

    @app.cli.command("purge-expired")
    def purge_expired_command() -> None:
        """Delete expired message ciphertext, expired 3-day media, and old revoked sessions."""
        from app.attachments.routes import purge_expired_attachments
        from app.messages.routes import purge_expired_last_seen_logs

        now = datetime.now(timezone.utc)
        env_res = db.session.execute(
            delete(MessageEnvelope).where(
                MessageEnvelope.expires_at.is_not(None),
                MessageEnvelope.expires_at <= now,
            )
        )
        att_deleted = purge_expired_attachments()
        ls_deleted = purge_expired_last_seen_logs(now)
        sess_res = db.session.execute(
            delete(Session).where(
                (Session.absolute_expires_at <= now)
                | (Session.revoked_at.is_not(None) & (Session.revoked_at <= now - timedelta(days=7)))
            )
        )
        log_audit_event(
            "scheduled_purge",
            "success",
            meta={
                "envelopes_deleted": env_res.rowcount or 0,
                "attachments_deleted": att_deleted,
                "last_seen_logs_deleted": ls_deleted,
                "sessions_deleted": sess_res.rowcount or 0,
            },
        )
        db.session.commit()
        click.echo(
            f"Purged envelopes={env_res.rowcount or 0}, attachments={att_deleted}, last_seen_logs={ls_deleted}, sessions={sess_res.rowcount or 0}"
        )
