"""Add last_seen_at and show_last_seen (default ON) columns to accounts.

Revision ID: 0008_account_last_seen
Revises: 0007_session_locked_at
Create Date: 2026-12-18
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0008_account_last_seen"
down_revision = "0007_session_locked_at"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "accounts",
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "accounts",
        sa.Column(
            "show_last_seen",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
    )


def downgrade() -> None:
    op.drop_column("accounts", "show_last_seen")
    op.drop_column("accounts", "last_seen_at")
