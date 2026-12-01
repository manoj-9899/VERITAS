"""SQLAlchemy ORM model for authorized VERITAS recipients and public keys."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from sqlalchemy import CheckConstraint, DateTime, LargeBinary, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.db.base import Base

if TYPE_CHECKING:
    from backend.app.models.distribution import DocumentDistribution
    from backend.app.models.document import Document


def _utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class Recipient(Base):
    """Stores authorized recipient identities and their public cryptographic keys.

    Private keys are strictly excluded from this model and never stored on the backend.
    """

    __tablename__ = "recipients"
    __table_args__ = (
        CheckConstraint(
            "status IN ('active', 'inactive', 'revoked')",
            name="ck_recipients_status",
        ),
    )

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    recipient_code: Mapped[str] = mapped_column(
        String(64),
        unique=True,
        nullable=False,
        index=True,
    )
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    email: Mapped[str | None] = mapped_column(
        String(255),
        unique=True,
        nullable=True,
        index=True,
    )
    department: Mapped[str | None] = mapped_column(String(120), nullable=True)
    designation: Mapped[str | None] = mapped_column(String(120), nullable=True)
    status: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="active",
        index=True,
    )

    kem_algorithm: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="ML-KEM-768",
    )
    kem_public_key: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    kem_key_fingerprint: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        index=True,
    )

    dsa_algorithm: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="ML-DSA-65",
    )
    dsa_public_key: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    dsa_key_fingerprint: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        index=True,
    )

    key_registered_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
    )
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    revocation_reason: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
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

    created_documents: Mapped[list[Document]] = relationship(
        back_populates="created_by_recipient",
    )
    distributions: Mapped[list[DocumentDistribution]] = relationship(
        back_populates="recipient",
    )
