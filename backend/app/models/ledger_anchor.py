"""SQLAlchemy ORM model caching verified 3-of-4 validator commit receipts in the backend."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.db.base import Base


def _utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class LedgerAnchorBlock(Base):
    """Stores verified 3-of-4 threshold-signed block certificates coordinated by the backend.

    Authoritative replicated ledger state resides on the 4 independent validator SQLite
    databases; this table never holds validator private keys.
    """

    __tablename__ = "ledger_anchor_blocks"

    height: Mapped[int] = mapped_column(Integer, primary_key=True)
    chain_id: Mapped[str] = mapped_column(String(64), nullable=False)
    block_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    previous_block_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    block_timestamp: Mapped[str] = mapped_column(String(32), nullable=False)
    proposer_id: Mapped[str] = mapped_column(String(64), nullable=False)
    event_count: Mapped[int] = mapped_column(Integer, nullable=False)
    merkle_root: Mapped[str] = mapped_column(String(64), nullable=False)
    registry_snapshot_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    quorum_signatures_count: Mapped[int] = mapped_column(Integer, nullable=False)
    block_json: Mapped[str] = mapped_column(Text, nullable=False)
    certificate_json: Mapped[str] = mapped_column(Text, nullable=False)
    anchored_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
    )
