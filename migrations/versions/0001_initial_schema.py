"""Initial PostgreSQL schema matching schema.sql (PRD v1.1).

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-07
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    is_pg = bind.dialect.name == "postgresql"

    account_role = postgresql.ENUM("owner", "partner", name="account_role", create_type=False)
    account_status = postgresql.ENUM(
        "pending", "approved", "removed", name="account_status", create_type=False
    )
    device_state = postgresql.ENUM(
        "pending", "trusted", "revoked", name="device_state", create_type=False
    )

    if is_pg:
        account_role.create(bind, checkfirst=True)
        account_status.create(bind, checkfirst=True)
        device_state.create(bind, checkfirst=True)

    uuid_type = postgresql.UUID(as_uuid=True) if is_pg else sa.String(36)
    jsonb_type = postgresql.JSONB() if is_pg else sa.JSON()
    cidr_type = postgresql.CIDR() if is_pg else sa.String(43)
    role_col = account_role if is_pg else sa.Enum("owner", "partner", name="account_role")
    status_col = account_status if is_pg else sa.Enum("pending", "approved", "removed", name="account_status")
    dev_col = device_state if is_pg else sa.Enum("pending", "trusted", "revoked", name="device_state")

    op.create_table(
        "accounts",
        sa.Column("id", uuid_type, primary_key=True, nullable=False),
        sa.Column("display_name", sa.String(32), nullable=False),
        sa.Column("role", role_col, nullable=False),
        sa.Column("status", status_col, nullable=False, server_default="pending"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()") if is_pg else sa.func.current_timestamp()),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("removed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("length(display_name) >= 3", name="accounts_display_name_len"),
    )
    op.create_index(
        "accounts_name_uq",
        "accounts",
        [sa.text("lower(display_name)")],
        unique=True,
        postgresql_where=sa.text("status <> 'removed'"),
        sqlite_where=sa.text("status <> 'removed'"),
    )
    op.create_index(
        "accounts_one_per_role",
        "accounts",
        ["role"],
        unique=True,
        postgresql_where=sa.text("status <> 'removed'"),
        sqlite_where=sa.text("status <> 'removed'"),
    )

    op.create_table(
        "credentials",
        sa.Column("id", uuid_type, primary_key=True, nullable=False),
        sa.Column("account_id", uuid_type, sa.ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False),
        sa.Column("credential_id", sa.LargeBinary(), nullable=False, unique=True),
        sa.Column("public_key", sa.LargeBinary(), nullable=False),
        sa.Column("sign_count", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()") if is_pg else sa.func.current_timestamp()),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
    )

    op.create_table(
        "invitations",
        sa.Column("id", uuid_type, primary_key=True, nullable=False),
        sa.Column("token_hash", sa.LargeBinary(), nullable=False, unique=True),
        sa.Column("created_by", uuid_type, sa.ForeignKey("accounts.id"), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("redeemed_by", uuid_type, sa.ForeignKey("accounts.id"), nullable=True),
        sa.Column("redeemed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
    )

    op.create_table(
        "devices",
        sa.Column("id", uuid_type, primary_key=True, nullable=False),
        sa.Column("account_id", uuid_type, sa.ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False),
        sa.Column("public_identity_key", sa.LargeBinary(), nullable=False),
        sa.Column("public_device_key", sa.LargeBinary(), nullable=False),
        sa.Column("state", dev_col, nullable=False, server_default="pending"),
        sa.Column("enrollment_method", sa.Text(), nullable=False),
        sa.Column("approved_by_device_id", uuid_type, sa.ForeignKey("devices.id"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()") if is_pg else sa.func.current_timestamp()),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("enrollment_method IN ('first_device_verified','paired')", name="devices_enrollment_method_chk"),
    )
    op.create_index("devices_account_idx", "devices", ["account_id", "state"])

    op.create_table(
        "device_lists",
        sa.Column("id", uuid_type, primary_key=True, nullable=False),
        sa.Column("account_id", uuid_type, sa.ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("signed_list", sa.LargeBinary(), nullable=False),
        sa.Column("signature", sa.LargeBinary(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()") if is_pg else sa.func.current_timestamp()),
        sa.UniqueConstraint("account_id", "version", name="device_lists_uq"),
    )

    op.create_table(
        "prekeys",
        sa.Column("id", uuid_type, primary_key=True, nullable=False),
        sa.Column("device_id", uuid_type, sa.ForeignKey("devices.id", ondelete="CASCADE"), nullable=False),
        sa.Column("key_type", sa.Text(), nullable=False),
        sa.Column("public_key", sa.LargeBinary(), nullable=False),
        sa.Column("signature", sa.LargeBinary(), nullable=True),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("key_type IN ('signed','one_time')", name="prekeys_key_type_chk"),
    )
    op.create_index(
        "prekeys_free_idx",
        "prekeys",
        ["device_id"],
        postgresql_where=sa.text("used_at IS NULL"),
        sqlite_where=sa.text("used_at IS NULL"),
    )

    op.create_table(
        "conversations",
        sa.Column("id", uuid_type, primary_key=True, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()") if is_pg else sa.func.current_timestamp()),
    )

    op.create_table(
        "conversation_members",
        sa.Column("conversation_id", uuid_type, sa.ForeignKey("conversations.id", ondelete="CASCADE"), primary_key=True, nullable=False),
        sa.Column("account_id", uuid_type, sa.ForeignKey("accounts.id"), primary_key=True, nullable=False),
        sa.Column("status", sa.Text(), nullable=False, server_default="active"),
        sa.CheckConstraint("status IN ('active','removed')", name="conversation_members_status_chk"),
    )

    op.create_table(
        "message_envelopes",
        sa.Column("id", uuid_type, primary_key=True, nullable=False),
        sa.Column("conversation_id", uuid_type, sa.ForeignKey("conversations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("sender_device_id", uuid_type, sa.ForeignKey("devices.id"), nullable=False),
        sa.Column("recipient_device_id", uuid_type, sa.ForeignKey("devices.id"), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("protocol_version", sa.SmallInteger(), nullable=False),
        sa.Column("server_seq", sa.BigInteger(), sa.Identity(always=True), nullable=False),
        sa.Column("server_received_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()") if is_pg else sa.func.current_timestamp()),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("idempotency_key", sa.Text(), nullable=False),
        sa.UniqueConstraint("sender_device_id", "recipient_device_id", "idempotency_key", name="env_idempotency_uq"),
    )
    op.create_index("env_inbox_idx", "message_envelopes", ["recipient_device_id", "server_seq"])
    op.create_index(
        "env_expiry_idx",
        "message_envelopes",
        ["expires_at"],
        postgresql_where=sa.text("expires_at IS NOT NULL"),
        sqlite_where=sa.text("expires_at IS NOT NULL"),
    )

    op.create_table(
        "attachments",
        sa.Column("id", uuid_type, primary_key=True, nullable=False),
        sa.Column("conversation_id", uuid_type, sa.ForeignKey("conversations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("uploader_device_id", uuid_type, sa.ForeignKey("devices.id"), nullable=False),
        sa.Column("storage_key", sa.Text(), nullable=False, unique=True),
        sa.Column("encrypted_manifest", sa.LargeBinary(), nullable=False),
        sa.Column("ciphertext_bytes", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()") if is_pg else sa.func.current_timestamp()),
        sa.Column("retention_until", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("ciphertext_bytes > 0 AND ciphertext_bytes <= 104857600", name="attachments_max_bytes_chk"),
    )

    op.create_table(
        "backup_versions",
        sa.Column("id", uuid_type, primary_key=True, nullable=False),
        sa.Column("account_id", uuid_type, sa.ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False),
        sa.Column("device_id", uuid_type, sa.ForeignKey("devices.id"), nullable=False),
        sa.Column("encrypted_blob_location", sa.Text(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("ciphertext_digest", sa.LargeBinary(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()") if is_pg else sa.func.current_timestamp()),
        sa.UniqueConstraint("account_id", "version", name="backup_versions_uq"),
    )

    op.create_table(
        "sessions",
        sa.Column("id_hash", sa.LargeBinary(), primary_key=True, nullable=False),
        sa.Column("account_id", uuid_type, sa.ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False),
        sa.Column("device_id", uuid_type, sa.ForeignKey("devices.id", ondelete="CASCADE"), nullable=False),
        sa.Column("csrf_secret_hash", sa.LargeBinary(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()") if is_pg else sa.func.current_timestamp()),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()") if is_pg else sa.func.current_timestamp()),
        sa.Column("idle_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("absolute_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("rotated_from", sa.LargeBinary(), nullable=True),
        sa.Column("user_agent_hash", sa.LargeBinary(), nullable=True),
        sa.Column("ip_prefix", cidr_type, nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoke_reason", sa.Text(), nullable=True),
    )
    op.create_index(
        "sessions_account_idx",
        "sessions",
        ["account_id"],
        postgresql_where=sa.text("revoked_at IS NULL"),
        sqlite_where=sa.text("revoked_at IS NULL"),
    )
    op.create_index(
        "sessions_one_per_device",
        "sessions",
        ["device_id"],
        unique=True,
        postgresql_where=sa.text("revoked_at IS NULL"),
        sqlite_where=sa.text("revoked_at IS NULL"),
    )

    op.create_table(
        "security_audit_events",
        sa.Column("id", sa.BigInteger().with_variant(sa.Integer(), "sqlite"), sa.Identity(always=True), primary_key=True, nullable=False),
        sa.Column("actor_account_id", uuid_type, sa.ForeignKey("accounts.id"), nullable=True),
        sa.Column("event_type", sa.Text(), nullable=False),
        sa.Column("outcome", sa.Text(), nullable=False),
        sa.Column("meta", jsonb_type, nullable=False, server_default=sa.text("'{}'::jsonb") if is_pg else sa.text("'{}'")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()") if is_pg else sa.func.current_timestamp()),
    )


def downgrade() -> None:
    bind = op.get_bind()
    is_pg = bind.dialect.name == "postgresql"

    op.drop_table("security_audit_events")
    op.drop_index("sessions_one_per_device", table_name="sessions")
    op.drop_index("sessions_account_idx", table_name="sessions")
    op.drop_table("sessions")
    op.drop_table("backup_versions")
    op.drop_table("attachments")
    op.drop_index("env_expiry_idx", table_name="message_envelopes")
    op.drop_index("env_inbox_idx", table_name="message_envelopes")
    op.drop_table("message_envelopes")
    op.drop_table("conversation_members")
    op.drop_table("conversations")
    op.drop_index("prekeys_free_idx", table_name="prekeys")
    op.drop_table("prekeys")
    op.drop_table("device_lists")
    op.drop_index("devices_account_idx", table_name="devices")
    op.drop_table("devices")
    op.drop_table("invitations")
    op.drop_table("credentials")
    op.drop_index("accounts_one_per_role", table_name="accounts")
    op.drop_index("accounts_name_uq", table_name="accounts")
    op.drop_table("accounts")

    if is_pg:
        postgresql.ENUM(name="device_state").drop(bind, checkfirst=True)
        postgresql.ENUM(name="account_status").drop(bind, checkfirst=True)
        postgresql.ENUM(name="account_role").drop(bind, checkfirst=True)
