"""Metadata-only local history of completed watermarked recipient decryptions."""

from __future__ import annotations

import json
import os
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from desktop.app.config import DesktopConfig


@dataclass(frozen=True)
class DecryptionHistoryEntry:
    """Non-secret metadata record for a locally decrypted and watermarked PDF.

    Structured so later milestones can construct a canonical ML-DSA-65-signed
    decryption provenance event. Note: this local file is not tamper-proof;
    tamper-evident persistence arrives with the 4-node audit ledger.
    """

    record_id: str
    document_id: str
    title: str
    original_filename: str
    recipient_id: str
    watermark_id: str
    watermark_version: int
    watermark_status: str
    encryption_algorithm: str
    original_sha256: str
    watermarked_sha256: str
    original_file_size_bytes: int
    watermarked_file_size_bytes: int
    saved_path: str
    decrypted_at: str

    def to_canonical_provenance_dict(self) -> dict[str, Any]:
        """Convert to a deterministic dictionary ready for future ML-DSA-65 signing."""
        return {
            "record_id": self.record_id,
            "document_id": self.document_id,
            "recipient_id": self.recipient_id,
            "watermark_id": self.watermark_id,
            "watermark_version": self.watermark_version,
            "watermark_status": self.watermark_status,
            "original_sha256": self.original_sha256,
            "watermarked_sha256": self.watermarked_sha256,
            "decrypted_at": self.decrypted_at,
        }


class DecryptionHistoryStore:
    """Persists metadata-only decryption records locally (never stores plaintext or keys)."""

    def __init__(self, config: DesktopConfig | None = None) -> None:
        self.config = config or DesktopConfig()

    @property
    def history_path(self) -> Path:
        return self.config.history_path

    def list_entries(self) -> list[DecryptionHistoryEntry]:
        """Load all local decryption history entries ordered newest first."""
        if not self.history_path.is_file():
            return []
        try:
            raw = json.loads(self.history_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return []
        if not isinstance(raw, list):
            return []

        entries: list[DecryptionHistoryEntry] = []
        for item in raw:
            if not isinstance(item, dict):
                continue
            try:
                entries.append(
                    DecryptionHistoryEntry(
                        record_id=str(item["record_id"]),
                        document_id=str(item["document_id"]),
                        title=str(item["title"]),
                        original_filename=str(item["original_filename"]),
                        recipient_id=str(item["recipient_id"]),
                        watermark_id=str(item["watermark_id"]),
                        watermark_version=int(item["watermark_version"]),
                        watermark_status=str(item["watermark_status"]),
                        encryption_algorithm=str(item["encryption_algorithm"]),
                        original_sha256=str(item["original_sha256"]),
                        watermarked_sha256=str(item["watermarked_sha256"]),
                        original_file_size_bytes=int(item["original_file_size_bytes"]),
                        watermarked_file_size_bytes=int(item["watermarked_file_size_bytes"]),
                        saved_path=str(item["saved_path"]),
                        decrypted_at=str(item["decrypted_at"]),
                    )
                )
            except (KeyError, TypeError, ValueError):
                continue
        return entries

    def add_entry(
        self,
        *,
        document_id: str,
        title: str,
        original_filename: str,
        recipient_id: str,
        watermark_id: str,
        watermark_version: int,
        watermark_status: str,
        encryption_algorithm: str,
        original_sha256: str,
        watermarked_sha256: str,
        original_file_size_bytes: int,
        watermarked_file_size_bytes: int,
        saved_path: Path,
        decrypted_at: str,
    ) -> DecryptionHistoryEntry:
        """Append a metadata-only decryption record atomically with 0600 permissions."""
        self.config.ensure_secure_data_dir()
        entry = DecryptionHistoryEntry(
            record_id=str(uuid.uuid4()),
            document_id=document_id,
            title=title,
            original_filename=original_filename,
            recipient_id=recipient_id,
            watermark_id=watermark_id,
            watermark_version=watermark_version,
            watermark_status=watermark_status,
            encryption_algorithm=encryption_algorithm,
            original_sha256=original_sha256,
            watermarked_sha256=watermarked_sha256,
            original_file_size_bytes=original_file_size_bytes,
            watermarked_file_size_bytes=watermarked_file_size_bytes,
            saved_path=str(saved_path),
            decrypted_at=decrypted_at,
        )
        existing = [asdict(item) for item in self.list_entries()]
        updated: list[dict[str, Any]] = [asdict(entry), *existing]
        self._write_entries(updated)
        return entry

    def clear(self) -> None:
        """Clear local metadata history."""
        if self.history_path.exists():
            try:
                self.history_path.unlink()
            except OSError:
                pass

    def _write_entries(self, rows: list[dict[str, Any]]) -> None:
        tmp_path = self.history_path.parent / f".tmp-{uuid.uuid4().hex}.history"
        data = json.dumps(rows, indent=2, sort_keys=True).encode("utf-8")
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, self.history_path)
            try:
                os.chmod(self.history_path, 0o600)
            except OSError:
                pass
        except Exception:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass
            raise
