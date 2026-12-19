"""Add ephemeral last_seen_logs table (24-hour auto-purge).

Revision ID: 0009_last_seen_logs
Revises: 0008_account_last_seen
Create Date: 2026-12-19
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0009_last_seen_logs"
down_revision = "0008_account_last_seen"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "last_seen_logs",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("account_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "online_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("offline_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["account_id"], ["accounts.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "last_seen_logs_acc_idx",
        "last_seen_logs",
        ["account_id", sa.text("online_at DESC")],
    )


def downgrade() -> None:
    op.drop_index("last_seen_logs_acc_idx", table_name="last_seen_logs")
    op.drop_table("last_seen_logs")
