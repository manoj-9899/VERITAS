"""SQLAlchemy ORM model for encrypted document metadata in VERITAS."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.db.base import Base

if TYPE_CHECKING:
    from backend.app.models.distribution import DocumentDistribution
    from backend.app.models.recipient import Recipient


def _utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class Document(Base):
    """Metadata record for an encrypted document stored by VERITAS.

    Decrypted document bytes and unwrapped DEKs are never stored in this table.
    """

    __tablename__ = "documents"
    __table_args__ = (
        CheckConstraint(
            "status IN ('encrypted', 'archived', 'revoked')",
            name="ck_documents_status",
        ),
        CheckConstraint(
            "file_size_bytes >= 0",
            name="ck_documents_file_size_non_negative",
        ),
    )

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)

    original_sha256: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        index=True,
    )
    encrypted_sha256: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        unique=True,
    )
    encryption_algorithm: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="AES-256-GCM",
    )
    envelope_version: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="veritas-env-v1",
    )
    encryption_nonce_b64: Mapped[str | None] = mapped_column(
        String(32),
        nullable=True,
    )
    storage_filename: Mapped[str | None] = mapped_column(
        String(128),
        unique=True,
        nullable=True,
    )
    file_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    encrypted_size_bytes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="encrypted",
        index=True,
    )

    created_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    created_by_recipient_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("recipients.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
        onupdate=_utc_now,
    )

    created_by_recipient: Mapped[Recipient | None] = relationship(
        back_populates="created_documents",
    )
    distributions: Mapped[list[DocumentDistribution]] = relationship(
        back_populates="document",
        cascade="save-update, merge",
    )
