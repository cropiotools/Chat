"""Add content-free delivery and read watermark sequences on conversation_members.

Revision ID: 0005_receipt_watermarks
Revises: 0004_attachment_db_blobs
Create Date: 2026-12-10
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0005_receipt_watermarks"
down_revision = "0004_attachment_db_blobs"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("conversation_members") as batch_op:
        batch_op.add_column(
            sa.Column(
                "last_delivered_seq",
                sa.BigInteger(),
                nullable=False,
                server_default="0",
            )
        )
        batch_op.add_column(
            sa.Column(
                "last_read_seq",
                sa.BigInteger(),
                nullable=False,
                server_default="0",
            )
        )


def downgrade() -> None:
    with op.batch_alter_table("conversation_members") as batch_op:
        batch_op.drop_column("last_read_seq")
        batch_op.drop_column("last_delivered_seq")
