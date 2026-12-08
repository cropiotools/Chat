"""Add conversations.disappear_after_seconds for FR-16 disappearing messages.

Revision ID: 0002_disappearing_messages
Revises: 0001_initial_schema
Create Date: 2026-12-07
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0002_disappearing_messages"
down_revision = "0001_initial_schema"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("conversations") as batch_op:
        batch_op.add_column(
            sa.Column(
                "disappear_after_seconds",
                sa.Integer(),
                nullable=False,
                server_default="0",
            )
        )
        batch_op.create_check_constraint(
            "conversations_disappear_chk",
            "disappear_after_seconds IN (0, 3600, 86400, 604800)",
        )


def downgrade() -> None:
    with op.batch_alter_table("conversations") as batch_op:
        batch_op.drop_constraint("conversations_disappear_chk", type_="check")
        batch_op.drop_column("disappear_after_seconds")
