"""Add Phase 7 call_sessions metadata table (no SDP, ICE, media, or IPs).

Revision ID: 0006_call_sessions
Revises: 0005_receipt_watermarks
Create Date: 2026-12-13
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0006_call_sessions"
down_revision = "0005_receipt_watermarks"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "call_sessions",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("conversation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("caller_account_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("caller_device_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("callee_device_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("call_kind", sa.Text(), nullable=False),
        sa.Column(
            "outcome",
            sa.Text(),
            nullable=False,
            server_default=sa.text("'ringing'"),
        ),
        sa.Column(
            "started_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("answered_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["conversation_id"], ["conversations.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["caller_account_id"], ["accounts.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["caller_device_id"], ["devices.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["callee_device_id"], ["devices.id"], ondelete="SET NULL"
        ),
        sa.CheckConstraint(
            "call_kind IN ('audio','video')", name="call_sessions_kind_chk"
        ),
        sa.CheckConstraint(
            "outcome IN ('ringing','active','ended','declined','missed','failed')",
            name="call_sessions_outcome_chk",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "call_sessions_conv_idx",
        "call_sessions",
        ["conversation_id", sa.text("started_at DESC")],
    )


def downgrade() -> None:
    op.drop_index("call_sessions_conv_idx", table_name="call_sessions")
    op.drop_table("call_sessions")
