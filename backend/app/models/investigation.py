"""SQLAlchemy ORM model for metadata-only forensic leak attribution reports."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.db.base import Base


def _utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class InvestigationReport(Base):
    """Stores metadata-only forensic attribution findings and canonical report hashes.

    Suspected leaked PDF bytes, decrypted documents, private keys, and plaintext
    contents are strictly never persisted in this table.
    """

    __tablename__ = "investigation_reports"

    report_id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    report_version: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    uploaded_file_sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    uploaded_file_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)

    overall_attribution_status: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    extraction_status: Mapped[str] = mapped_column(String(32), nullable=False)
    watermark_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    event_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    document_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    recipient_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    block_height: Mapped[int | None] = mapped_column(Integer, nullable=True)

    report_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    report_json: Mapped[str] = mapped_column(Text, nullable=False)
    stored_at_utc: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=lambda: _utc_now().strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
