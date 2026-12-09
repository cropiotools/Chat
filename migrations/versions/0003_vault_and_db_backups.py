"""Add account_vaults, PostgreSQL backup blob storage, and passphrase device enrollment.

Revision ID: 0003_vault_and_db_backups
Revises: 0002_disappearing_messages
Create Date: 2026-12-09
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0003_vault_and_db_backups"
down_revision = "0002_disappearing_messages"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    is_pg = bind.dialect.name == "postgresql"
    uuid_type = postgresql.UUID(as_uuid=True) if is_pg else sa.String(36)
    now_default = sa.text("now()") if is_pg else sa.func.current_timestamp()

    op.create_table(
        "account_vaults",
        sa.Column(
            "account_id",
            uuid_type,
            sa.ForeignKey("accounts.id", ondelete="CASCADE"),
            primary_key=True,
            nullable=False,
        ),
        sa.Column("kdf_salt", sa.LargeBinary(), nullable=False),
        sa.Column("auth_salt", sa.LargeBinary(), nullable=False),
        sa.Column("auth_hash", sa.LargeBinary(), nullable=False),
        sa.Column("encrypted_vault", sa.LargeBinary(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=now_default),
    )

    with op.batch_alter_table("backup_versions") as batch_op:
        batch_op.add_column(
            sa.Column("kind", sa.Text(), nullable=False, server_default="manual")
        )
        batch_op.add_column(
            sa.Column("ciphertext_blob", sa.LargeBinary(), nullable=True)
        )
        batch_op.create_check_constraint(
            "backup_versions_kind_chk",
            "kind IN ('manual','vault')",
        )

    with op.batch_alter_table("devices") as batch_op:
        batch_op.drop_constraint("devices_enrollment_method_chk", type_="check")
        batch_op.create_check_constraint(
            "devices_enrollment_method_chk",
            "enrollment_method IN ('first_device_verified','paired','passphrase')",
        )


def downgrade() -> None:
    with op.batch_alter_table("devices") as batch_op:
        batch_op.drop_constraint("devices_enrollment_method_chk", type_="check")
        batch_op.create_check_constraint(
            "devices_enrollment_method_chk",
            "enrollment_method IN ('first_device_verified','paired')",
        )

    with op.batch_alter_table("backup_versions") as batch_op:
        batch_op.drop_constraint("backup_versions_kind_chk", type_="check")
        batch_op.drop_column("ciphertext_blob")
        batch_op.drop_column("kind")

    op.drop_table("account_vaults")
