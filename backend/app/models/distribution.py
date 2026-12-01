"""SQLAlchemy ORM model for per-recipient encrypted key envelope distributions."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, String, Text, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.db.base import Base

if TYPE_CHECKING:
    from backend.app.models.document import Document
    from backend.app.models.recipient import Recipient


def _utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class DocumentDistribution(Base):
    """Links an encrypted document to one authorized recipient's key envelope.

    Stores only the serialized public RecipientKeyEnvelope (never DEKs, shared
    secrets, KEKs, or private keys). Foreign keys restrict deletion so historical
    distribution records are preserved even if a recipient is revoked.
    """

    __tablename__ = "document_distributions"
    __table_args__ = (
        CheckConstraint(
            "status IN ('active', 'revoked')",
            name="ck_document_distributions_status",
        ),
        Index(
            "uq_document_recipient_active",
            "document_id",
            "recipient_id",
            unique=True,
            sqlite_where=text("status = 'active'"),
        ),
    )

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    document_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("documents.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    recipient_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("recipients.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )

    envelope_version: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="veritas-env-v1",
    )
    kem_algorithm: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="ML-KEM-768",
    )
    hkdf_algorithm: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="HKDF-SHA256",
    )
    wrapping_algorithm: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="AES-256-GCM",
    )
    serialized_envelope_json: Mapped[str] = mapped_column(Text, nullable=False)
    distribution_metadata_json: Mapped[str | None] = mapped_column(Text, nullable=True)

    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="active",
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
    )

    document: Mapped[Document] = relationship(back_populates="distributions")
    recipient: Mapped[Recipient] = relationship(back_populates="distributions")
