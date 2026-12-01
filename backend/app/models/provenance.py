"""SQLAlchemy ORM model for verified ML-DSA-65 decryption provenance records pending ledger anchoring."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import Boolean, CheckConstraint, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.db.base import Base


def _utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class ProvenanceEventRecord(Base):
    """Stores signature-verified DECRYPTION_PROVENANCE records awaiting 4-node ledger anchoring.

    The backend verifies recipient ML-DSA-65 signatures against registered public
    keys and canonical event bytes, without ever holding recipient private keys or
    re-signing recipient events.
    """

    __tablename__ = "provenance_events"
    __table_args__ = (
        CheckConstraint(
            "ledger_status IN ('pending_ledger', 'proposed', 'anchored', 'ledger_error', 'rejected')",
            name="ck_provenance_ledger_status",
        ),
    )

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    event_id: Mapped[str] = mapped_column(
        String(36),
        unique=True,
        nullable=False,
        index=True,
    )
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    schema_version: Mapped[str] = mapped_column(String(64), nullable=False)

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
    session_id: Mapped[str] = mapped_column(String(36), nullable=False)
    watermark_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    watermark_version: Mapped[int] = mapped_column(Integer, nullable=False)

    original_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    watermarked_sha256: Mapped[str] = mapped_column(String(64), nullable=False)

    signature_algorithm: Mapped[str] = mapped_column(String(32), nullable=False)
    key_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    encryption_algorithm: Mapped[str] = mapped_column(String(32), nullable=False)
    kem_algorithm: Mapped[str] = mapped_column(String(32), nullable=False)
    kdf_algorithm: Mapped[str] = mapped_column(String(32), nullable=False)
    watermark_algorithm: Mapped[str] = mapped_column(String(64), nullable=False)
    event_timestamp: Mapped[str] = mapped_column(String(32), nullable=False)

    canonical_event_hash: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        index=True,
    )
    canonical_event_json: Mapped[str] = mapped_column(Text, nullable=False)
    signature_domain: Mapped[str] = mapped_column(String(64), nullable=False)
    signature_b64: Mapped[str] = mapped_column(Text, nullable=False)

    verified_by_server: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
    )
    ledger_status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="pending_ledger",
        index=True,
    )
    anchored_block_height: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
        index=True,
    )
    anchored_block_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    anchored_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    quorum_signatures_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    ledger_error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
    )
