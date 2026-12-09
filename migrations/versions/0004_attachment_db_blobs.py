"""Persist encrypted attachment blobs in PostgreSQL so files survive redeploys.

Revision ID: 0004_attachment_db_blobs
Revises: 0003_vault_and_db_backups
Create Date: 2026-12-10
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0004_attachment_db_blobs"
down_revision = "0003_vault_and_db_backups"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("attachments") as batch_op:
        batch_op.add_column(sa.Column("ciphertext_blob", sa.LargeBinary(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("attachments") as batch_op:
        batch_op.drop_column("ciphertext_blob")
