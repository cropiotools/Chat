"""Conversation, ciphertext envelope, attachment, and backup models matching schema.sql."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Identity,
    Index,
    Integer,
    LargeBinary,
    SmallInteger,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.extensions import db
from app.models.account import utcnow
from app.models.types import GUID


class Conversation(db.Model):
    __tablename__ = "conversations"

    id: Mapped[uuid.UUID] = mapped_column(
        GUID(), primary_key=True, default=uuid.uuid4
    )
    disappear_after_seconds: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    __table_args__ = (
        CheckConstraint(
            "disappear_after_seconds IN (0, 3600, 86400, 604800)",
            name="conversations_disappear_chk",
        ),
    )


class ConversationMember(db.Model):
    __tablename__ = "conversation_members"

    conversation_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("conversations.id", ondelete="CASCADE"), primary_key=True
    )
    account_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("accounts.id"), primary_key=True
    )
    status: Mapped[str] = mapped_column(Text, nullable=False, default="active")
    last_delivered_seq: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=0
    )
    last_read_seq: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=0
    )

    __table_args__ = (
        CheckConstraint(
            "status IN ('active','removed')", name="conversation_members_status_chk"
        ),
    )


class MessageEnvelope(db.Model):
    __tablename__ = "message_envelopes"

    id: Mapped[uuid.UUID] = mapped_column(
        GUID(), primary_key=True, default=uuid.uuid4
    )
    conversation_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("conversations.id", ondelete="CASCADE"), nullable=False
    )
    sender_device_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("devices.id"), nullable=False
    )
    recipient_device_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("devices.id"), nullable=False
    )
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    protocol_version: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    server_seq: Mapped[int] = mapped_column(
        BigInteger, Identity(always=True), nullable=False
    )
    server_received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    idempotency_key: Mapped[str] = mapped_column(Text, nullable=False)

    __table_args__ = (
        UniqueConstraint(
            "sender_device_id",
            "recipient_device_id",
            "idempotency_key",
            name="env_idempotency_uq",
        ),
        Index("env_inbox_idx", "recipient_device_id", "server_seq"),
        Index(
            "env_expiry_idx",
            "expires_at",
            postgresql_where=text("expires_at IS NOT NULL"),
            sqlite_where=text("expires_at IS NOT NULL"),
        ),
    )


class Attachment(db.Model):
    __tablename__ = "attachments"

    id: Mapped[uuid.UUID] = mapped_column(
        GUID(), primary_key=True, default=uuid.uuid4
    )
    conversation_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("conversations.id", ondelete="CASCADE"), nullable=False
    )
    uploader_device_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("devices.id"), nullable=False
    )
    storage_key: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    encrypted_manifest: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    ciphertext_blob: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    ciphertext_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    retention_until: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    __table_args__ = (
        CheckConstraint(
            "ciphertext_bytes > 0 AND ciphertext_bytes <= 104857600",
            name="attachments_max_bytes_chk",
        ),
    )


class BackupVersion(db.Model):
    __tablename__ = "backup_versions"

    id: Mapped[uuid.UUID] = mapped_column(
        GUID(), primary_key=True, default=uuid.uuid4
    )
    account_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    device_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("devices.id"), nullable=False
    )
    encrypted_blob_location: Mapped[str] = mapped_column(Text, nullable=False)
    kind: Mapped[str] = mapped_column(Text, nullable=False, default="manual")
    ciphertext_blob: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    ciphertext_digest: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    __table_args__ = (
        UniqueConstraint("account_id", "version", name="backup_versions_uq"),
        CheckConstraint("kind IN ('manual','vault')", name="backup_versions_kind_chk"),
    )


class CallSession(db.Model):
    """Phase 7 call metadata only — never stores SDP, ICE candidates, media, or IPs."""

    __tablename__ = "call_sessions"

    id: Mapped[uuid.UUID] = mapped_column(
        GUID(), primary_key=True, default=uuid.uuid4
    )
    conversation_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("conversations.id", ondelete="CASCADE"), nullable=False
    )
    caller_account_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    caller_device_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False
    )
    callee_device_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID(), ForeignKey("devices.id", ondelete="SET NULL"), nullable=True
    )
    call_kind: Mapped[str] = mapped_column(Text, nullable=False, default="audio")
    outcome: Mapped[str] = mapped_column(Text, nullable=False, default="ringing")
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    answered_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    ended_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    __table_args__ = (
        CheckConstraint("call_kind IN ('audio','video')", name="call_sessions_kind_chk"),
        CheckConstraint(
            "outcome IN ('ringing','active','ended','declined','missed','failed')",
            name="call_sessions_outcome_chk",
        ),
        Index("call_sessions_conv_idx", "conversation_id", "started_at"),
    )
