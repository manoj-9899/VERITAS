"""Metadata-only local history of completed recipient document decryptions."""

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
    """Non-secret metadata record for a locally decrypted and verified PDF."""

    record_id: str
    document_id: str
    title: str
    original_filename: str
    recipient_id: str
    encryption_algorithm: str
    plaintext_sha256: str
    file_size_bytes: int
    saved_path: str
    decrypted_at: str


class DecryptionHistoryStore:
    """Persists metadata-only decryption records locally (never stores plaintext or DEKs)."""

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
                        encryption_algorithm=str(item["encryption_algorithm"]),
                        plaintext_sha256=str(item["plaintext_sha256"]),
                        file_size_bytes=int(item["file_size_bytes"]),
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
        encryption_algorithm: str,
        plaintext_sha256: str,
        file_size_bytes: int,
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
            encryption_algorithm=encryption_algorithm,
            plaintext_sha256=plaintext_sha256,
            file_size_bytes=file_size_bytes,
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
