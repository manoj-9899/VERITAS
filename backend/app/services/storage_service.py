"""Safe local filesystem storage for AES-256-GCM encrypted document ciphertexts."""

from __future__ import annotations

import os
import re
import tempfile
import uuid
from pathlib import Path

from fastapi import status

from backend.app.core.exceptions import VeritasAPIError

_SAFE_STORAGE_FILENAME_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.enc$"
)


class EncryptedStorageService:
    """Manages atomic, path-traversal-safe persistence of encrypted binary blobs."""

    def __init__(self, base_dir: Path) -> None:
        self.base_dir = base_dir.resolve()
        self.base_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.base_dir, 0o700)
        except OSError:
            pass

    def resolve_safe_path(self, storage_filename: str) -> Path:
        """Validate a server-generated UUID filename and confine it to base_dir."""
        if (
            not isinstance(storage_filename, str)
            or not _SAFE_STORAGE_FILENAME_RE.match(storage_filename)
        ):
            raise VeritasAPIError(
                "Invalid encrypted storage filename.",
                code="INVALID_STORAGE_PATH",
                status_code=status.HTTP_400_BAD_REQUEST,
            )

        candidate = (self.base_dir / storage_filename).resolve()
        if candidate.parent != self.base_dir:
            raise VeritasAPIError(
                "Storage path escapes encrypted storage directory.",
                code="INVALID_STORAGE_PATH",
                status_code=status.HTTP_400_BAD_REQUEST,
            )
        return candidate

    def save_encrypted_bytes(self, ciphertext: bytes) -> tuple[str, Path]:
        """Atomically write encrypted bytes using a fresh UUID-based filename."""
        if not isinstance(ciphertext, (bytes, bytearray)) or len(ciphertext) == 0:
            raise VeritasAPIError(
                "Cannot store empty encrypted payload.",
                code="STORAGE_ERROR",
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

        storage_filename = f"{uuid.uuid4()}.enc"
        dest_path = self.resolve_safe_path(storage_filename)
        if dest_path.exists():
            raise VeritasAPIError(
                "Refusing to overwrite an existing encrypted document file.",
                code="STORAGE_CONFLICT",
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=self.base_dir,
                prefix=".tmp-",
                suffix=".enc",
                delete=False,
            ) as tmp_file:
                tmp_path = Path(tmp_file.name)
                tmp_file.write(bytes(ciphertext))
                tmp_file.flush()
                os.fsync(tmp_file.fileno())

            # Re-verify absence immediately before atomic replace
            if dest_path.exists():
                raise FileExistsError(f"Target encrypted file already exists: {dest_path.name}")

            os.replace(tmp_path, dest_path)
            tmp_path = None
            try:
                os.chmod(dest_path, 0o600)
            except OSError:
                pass
            return storage_filename, dest_path
        except VeritasAPIError:
            raise
        except OSError as exc:
            raise VeritasAPIError(
                "Failed to persist encrypted document to local storage.",
                code="STORAGE_WRITE_FAILED",
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            ) from exc
        finally:
            if tmp_path is not None and tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass

    def read_encrypted_bytes(self, storage_filename: str) -> bytes:
        """Read encrypted document bytes safely from local storage."""
        path = self.resolve_safe_path(storage_filename)
        if not path.is_file():
            raise VeritasAPIError(
                "Encrypted document payload was not found in local storage.",
                code="ENCRYPTED_FILE_MISSING",
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )
        try:
            return path.read_bytes()
        except OSError as exc:
            raise VeritasAPIError(
                "Failed to read encrypted document from local storage.",
                code="STORAGE_READ_FAILED",
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            ) from exc

    def delete_encrypted_file(self, storage_filename: str) -> None:
        """Delete an encrypted file safely (used for rollback cleanup on DB errors)."""
        path = self.resolve_safe_path(storage_filename)
        if path.exists():
            try:
                path.unlink()
            except OSError:
                pass
