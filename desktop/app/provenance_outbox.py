"""Offline signed provenance outbox persistence, validation, and portable export.

Records signed DECRYPTION_PROVENANCE envelopes atomically with owner-only (0600)
permissions inside the 0700 outbox directory so offline recipients never lose
their ML-DSA-65 proof of decryption before backend submission / ledger anchoring.
"""

from __future__ import annotations

import json
import os
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from desktop.app.config import DesktopConfig
from desktop.app.exceptions import DestinationExistsError, ProvenanceOutboxError
from shared.provenance import (
    ProvenanceValidationError,
    SignedProvenanceRecord,
    normalize_utc_timestamp,
    verify_signed_provenance_record,
)

OUTBOX_RECORD_VERSION = 1
OUTBOX_FILE_SUFFIX = ".provenance.json"
STATUS_PENDING_UPLOAD = "PENDING_UPLOAD"
STATUS_SUBMITTED = "SUBMITTED"
_ALLOWED_SYNC_STATUSES = frozenset({STATUS_PENDING_UPLOAD, STATUS_SUBMITTED})


@dataclass(frozen=True)
class OutboxProvenanceItem:
    """Validated local outbox record wrapping a `SignedProvenanceRecord`."""

    outbox_version: int
    sync_status: str
    created_at: str
    submitted_at: str | None
    last_error: str | None
    event_hash_hex: str
    signed_record: SignedProvenanceRecord
    file_path: Path

    @property
    def event_id(self) -> str:
        return self.signed_record.event.event_id

    def to_storage_dict(self) -> dict[str, Any]:
        return {
            "outbox_version": self.outbox_version,
            "sync_status": self.sync_status,
            "created_at": self.created_at,
            "submitted_at": self.submitted_at,
            "last_error": self.last_error,
            "event_hash_hex": self.event_hash_hex,
            "signed_record": self.signed_record.to_dict(),
        }


class ProvenanceOutboxStore:
    """Durable, atomic, non-secret signed provenance outbox on local disk."""

    def __init__(self, config: DesktopConfig | None = None) -> None:
        self.config = config or DesktopConfig()

    @property
    def outbox_dir(self) -> Path:
        return self.config.outbox_dir

    def event_path(self, event_id: str) -> Path:
        try:
            parsed = uuid.UUID(str(event_id))
        except ValueError as exc:
            raise ProvenanceOutboxError(f"Invalid provenance event_id: {event_id!r}") from exc
        if str(parsed) != str(event_id).lower():
            raise ProvenanceOutboxError(f"Non-canonical event_id format: {event_id!r}")
        return self.outbox_dir / f"{parsed}{OUTBOX_FILE_SUFFIX}"

    def save_signed_record(
        self,
        record: SignedProvenanceRecord,
        *,
        dsa_public_key: bytes | None = None,
    ) -> OutboxProvenanceItem:
        """Persist a verified `SignedProvenanceRecord` atomically with duplicate/conflict checks."""
        if not isinstance(record, SignedProvenanceRecord):
            raise ProvenanceOutboxError("Expected a SignedProvenanceRecord instance.")

        if dsa_public_key is not None and not verify_signed_provenance_record(
            record, dsa_public_key=dsa_public_key
        ):
            raise ProvenanceOutboxError(
                "Refusing to persist provenance record whose ML-DSA-65 signature failed verification."
            )

        self.config.ensure_secure_outbox_dir()
        target = self.event_path(record.event.event_id)
        record_hash = record.event_hash_hex()

        if target.exists():
            existing = self.load_item(record.event.event_id, dsa_public_key=dsa_public_key)
            if (
                existing.event_hash_hex == record_hash
                and existing.signed_record.signature_b64 == record.signature_b64
            ):
                return existing
            raise ProvenanceOutboxError(
                f"Duplicate event_id {record.event.event_id} with conflicting provenance payload or signature."
            )

        item = OutboxProvenanceItem(
            outbox_version=OUTBOX_RECORD_VERSION,
            sync_status=STATUS_PENDING_UPLOAD,
            created_at=normalize_utc_timestamp(),
            submitted_at=None,
            last_error=None,
            event_hash_hex=record_hash,
            signed_record=record,
            file_path=target,
        )
        self._atomic_write_json(target, item.to_storage_dict())
        return item

    def load_item(
        self,
        event_id: str,
        *,
        dsa_public_key: bytes | None = None,
    ) -> OutboxProvenanceItem:
        """Load and strictly validate one outbox provenance item from disk."""
        target = self.event_path(event_id)
        if not target.is_file():
            raise ProvenanceOutboxError(f"Outbox provenance record not found: {event_id}")
        return self._load_from_path(target, dsa_public_key=dsa_public_key)

    def list_items(
        self,
        *,
        dsa_public_key: bytes | None = None,
    ) -> list[OutboxProvenanceItem]:
        """List all outbox items ordered newest first, validating structure on load."""
        if not self.outbox_dir.is_dir():
            return []
        items: list[OutboxProvenanceItem] = []
        for path in sorted(self.outbox_dir.iterdir()):
            if not path.is_file() or path.name.startswith(".tmp-"):
                continue
            if not path.name.endswith(OUTBOX_FILE_SUFFIX):
                continue
            items.append(self._load_from_path(path, dsa_public_key=dsa_public_key))
        items.sort(key=lambda entry: (entry.created_at, entry.event_id), reverse=True)
        return items

    def export_signed_record(
        self,
        event_id: str,
        destination: Path,
        *,
        allow_overwrite: bool = False,
        dsa_public_key: bytes | None = None,
    ) -> Path:
        """Export the backend-ready `SignedProvenanceRecord` JSON atomically (0600)."""
        item = self.load_item(event_id, dsa_public_key=dsa_public_key)
        target = Path(destination).resolve()
        if target.suffix.lower() != ".json":
            raise ProvenanceOutboxError("Export destination filename must end with '.json'.")
        if target.exists() and not allow_overwrite:
            raise DestinationExistsError(f"Destination file already exists: {target.name}")
        target.parent.mkdir(parents=True, exist_ok=True)
        self._atomic_write_json(
            target,
            item.signed_record.to_dict(),
            allow_overwrite=allow_overwrite,
        )
        return target

    def import_signed_record_file(
        self,
        source: Path,
        *,
        dsa_public_key: bytes,
    ) -> SignedProvenanceRecord:
        """Parse and cryptographically verify an exported signed provenance JSON file."""
        src = Path(source)
        if not src.is_file():
            raise ProvenanceOutboxError(f"Signed provenance file not found: {src}")
        try:
            raw = json.loads(src.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProvenanceOutboxError(f"Failed to read provenance JSON file: {exc}") from exc

        try:
            record = SignedProvenanceRecord.from_dict(raw)
        except ProvenanceValidationError as exc:
            raise ProvenanceOutboxError(f"Invalid signed provenance JSON: {exc}") from exc

        if not verify_signed_provenance_record(record, dsa_public_key=dsa_public_key):
            raise ProvenanceOutboxError(
                "Signed provenance file failed ML-DSA-65 signature or key fingerprint verification."
            )
        return record

    def mark_submitted(
        self,
        event_id: str,
        *,
        submitted_at: str | None = None,
    ) -> OutboxProvenanceItem:
        """Mark an outbox record as submitted without deleting it."""
        item = self.load_item(event_id)
        updated = OutboxProvenanceItem(
            outbox_version=item.outbox_version,
            sync_status=STATUS_SUBMITTED,
            created_at=item.created_at,
            submitted_at=normalize_utc_timestamp(submitted_at),
            last_error=None,
            event_hash_hex=item.event_hash_hex,
            signed_record=item.signed_record,
            file_path=item.file_path,
        )
        self._atomic_write_json(item.file_path, updated.to_storage_dict(), allow_overwrite=True)
        return updated

    def record_submission_failure(self, event_id: str, error_message: str) -> OutboxProvenanceItem:
        """Record a backend upload error while keeping the outbox item PENDING_UPLOAD."""
        item = self.load_item(event_id)
        updated = OutboxProvenanceItem(
            outbox_version=item.outbox_version,
            sync_status=STATUS_PENDING_UPLOAD,
            created_at=item.created_at,
            submitted_at=item.submitted_at,
            last_error=str(error_message)[:500],
            event_hash_hex=item.event_hash_hex,
            signed_record=item.signed_record,
            file_path=item.file_path,
        )
        self._atomic_write_json(item.file_path, updated.to_storage_dict(), allow_overwrite=True)
        return updated

    def _load_from_path(
        self,
        path: Path,
        *,
        dsa_public_key: bytes | None = None,
    ) -> OutboxProvenanceItem:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProvenanceOutboxError(f"Corrupted outbox file {path.name}: {exc}") from exc

        if not isinstance(raw, dict):
            raise ProvenanceOutboxError(f"Outbox file {path.name} must contain a JSON object.")

        expected_keys = {
            "outbox_version",
            "sync_status",
            "created_at",
            "submitted_at",
            "last_error",
            "event_hash_hex",
            "signed_record",
        }
        if set(raw.keys()) != expected_keys:
            raise ProvenanceOutboxError(
                f"Outbox file {path.name} has unexpected or missing envelope keys."
            )

        if raw["outbox_version"] != OUTBOX_RECORD_VERSION:
            raise ProvenanceOutboxError(
                f"Unsupported outbox version in {path.name}: {raw['outbox_version']!r}"
            )
        if raw["sync_status"] not in _ALLOWED_SYNC_STATUSES:
            raise ProvenanceOutboxError(
                f"Invalid outbox sync_status in {path.name}: {raw['sync_status']!r}"
            )

        try:
            created_at = normalize_utc_timestamp(raw["created_at"])
            submitted_at = (
                None
                if raw["submitted_at"] is None
                else normalize_utc_timestamp(raw["submitted_at"])
            )
            signed_record = SignedProvenanceRecord.from_dict(raw["signed_record"])
        except ProvenanceValidationError as exc:
            raise ProvenanceOutboxError(f"Invalid outbox record {path.name}: {exc}") from exc

        expected_filename = f"{signed_record.event.event_id}{OUTBOX_FILE_SUFFIX}"
        if path.name != expected_filename:
            raise ProvenanceOutboxError(
                f"Outbox filename {path.name} does not match event_id {signed_record.event.event_id}."
            )

        actual_hash = signed_record.event_hash_hex()
        if raw["event_hash_hex"] != actual_hash:
            raise ProvenanceOutboxError(
                f"Outbox record {path.name} failed canonical event_hash_hex integrity check."
            )

        if dsa_public_key is not None and not verify_signed_provenance_record(
            signed_record, dsa_public_key=dsa_public_key
        ):
            raise ProvenanceOutboxError(
                f"Outbox record {path.name} failed ML-DSA-65 signature verification."
            )

        return OutboxProvenanceItem(
            outbox_version=OUTBOX_RECORD_VERSION,
            sync_status=str(raw["sync_status"]),
            created_at=created_at,
            submitted_at=submitted_at,
            last_error=None if raw["last_error"] is None else str(raw["last_error"]),
            event_hash_hex=actual_hash,
            signed_record=signed_record,
            file_path=path,
        )

    def _atomic_write_json(
        self,
        destination: Path,
        payload: dict[str, Any],
        *,
        allow_overwrite: bool = False,
    ) -> None:
        tmp_path = destination.parent / f".tmp-{uuid.uuid4().hex}.json"
        data = (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        try:
            fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            if destination.exists() and not allow_overwrite:
                raise DestinationExistsError(f"Destination file already exists: {destination.name}")
            os.replace(tmp_path, destination)
            try:
                os.chmod(destination, 0o600)
            except OSError:
                pass
        except Exception:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass
            raise
