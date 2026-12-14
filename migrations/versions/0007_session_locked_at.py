"""Add locked_at column to sessions for server-enforced screen lock.

Revision ID: 0007_session_locked_at
Revises: 0006_call_sessions
Create Date: 2026-12-14
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0007_session_locked_at"
down_revision = "0006_call_sessions"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "sessions",
        sa.Column("locked_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("sessions", "locked_at")
