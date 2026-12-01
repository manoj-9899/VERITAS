"""Safe ZIP package validation and parsing for VERITAS distribution archives."""

from __future__ import annotations

import base64
import binascii
import json
import stat
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import UUID

from crypto_engine.envelopes import (
    ENVELOPE_VERSION,
    EncryptedDocumentBundle,
    RecipientKeyEnvelope,
)
from crypto_engine.exceptions import EnvelopeError
from crypto_engine.hashing import hash_encrypted_bytes
from crypto_engine.kem import CIPHERTEXT_BYTES as KEM_CIPHERTEXT_BYTES, KEM_ALGORITHM
from crypto_engine.key_derivation import HKDF_ALGORITHM
from crypto_engine.symmetric import GCM_NONCE_BYTES, SYMMETRIC_ALGORITHM
from desktop.app.exceptions import PackageValidationError, UnsupportedDocumentTypeError

SUPPORTED_MANIFEST_VERSION = "veritas-pkg-v1"
REQUIRED_PACKAGE_FILES = frozenset(
    {"encrypted_document.bin", "manifest.json", "recipient_envelope.json"}
)
MAX_ZIP_FILE_BYTES = 64 * 1024 * 1024  # 64 MiB compressed archive limit
MAX_DECOMPRESSED_TOTAL_BYTES = 64 * 1024 * 1024  # 64 MiB ZIP bomb limit
MAX_JSON_ENTRY_BYTES = 1 * 1024 * 1024  # 1 MiB JSON entry limit
_READ_CHUNK_SIZE = 64 * 1024


@dataclass(frozen=True)
class ParsedVeritasPackage:
    """Validated distribution package ready for identity check and decryption."""

    package_path: Path
    manifest: dict[str, Any]
    document_bundle: EncryptedDocumentBundle
    envelope: RecipientKeyEnvelope

    @property
    def document_id(self) -> str:
        return self.manifest["document_id"]

    @property
    def recipient_id(self) -> str:
        return self.manifest["recipient_id"]

    @property
    def title(self) -> str:
        return self.manifest["title"]

    @property
    def original_filename(self) -> str:
        return self.manifest["original_filename"]


def _is_hex_sha256(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    return all(ch in "0123456789abcdef" for ch in value)


def _validate_uuid_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PackageValidationError(f"Package field '{field_name}' must be a valid UUID string.")
    try:
        return str(UUID(value.strip()))
    except ValueError as exc:
        raise PackageValidationError(
            f"Package field '{field_name}' is not a valid UUID."
        ) from exc


def _validate_zip_entry_name(name: str) -> None:
    if (
        not name
        or name.startswith("/")
        or name.startswith("\\")
        or "\\" in name
        or "/" in name
        or ".." in name
        or Path(name).name != name
    ):
        raise PackageValidationError(
            f"Unsafe or unexpected ZIP entry path rejected: {name!r}."
        )


def _read_zip_entry_bounded(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    *,
    entry_limit: int,
    remaining_total: int,
) -> bytes:
    """Stream-read a ZIP entry while strictly enforcing per-entry and total limits."""
    chunks: list[bytes] = []
    read_bytes = 0
    with zf.open(info, "r") as stream:
        while True:
            chunk = stream.read(_READ_CHUNK_SIZE)
            if not chunk:
                break
            read_bytes += len(chunk)
            if read_bytes > entry_limit:
                raise PackageValidationError(
                    f"Package entry '{info.filename}' exceeds maximum allowed size."
                )
            if read_bytes > remaining_total:
                raise PackageValidationError(
                    "Package decompressed size exceeds security limit (possible ZIP bomb)."
                )
            chunks.append(chunk)
    return b"".join(chunks)


def inspect_and_load_package(
    zip_path: Path,
    *,
    max_zip_bytes: int = MAX_ZIP_FILE_BYTES,
    max_decompressed_bytes: int = MAX_DECOMPRESSED_TOTAL_BYTES,
) -> ParsedVeritasPackage:
    """Validate ZIP structure, limits, manifest, and recipient envelope without extracting to disk."""
    target = Path(zip_path).resolve()
    if not target.is_file():
        raise PackageValidationError("Selected package file does not exist.")

    zip_size = target.stat().st_size
    if zip_size == 0:
        raise PackageValidationError("Selected ZIP package is empty.")
    if zip_size > max_zip_bytes:
        raise PackageValidationError(
            f"Package file exceeds maximum allowed size of {max_zip_bytes} bytes."
        )

    try:
        with zipfile.ZipFile(target, "r") as zf:
            infos = zf.infolist()
            if not infos:
                raise PackageValidationError("ZIP package contains no files.")

            seen_names: set[str] = set()
            declared_total = 0
            entries_by_name: dict[str, zipfile.ZipInfo] = {}

            for info in infos:
                _validate_zip_entry_name(info.filename)
                if info.is_dir():
                    raise PackageValidationError(
                        f"Unexpected directory entry in ZIP: {info.filename!r}."
                    )
                mode = (info.external_attr >> 16) & 0o170000
                if mode == stat.S_IFLNK:
                    raise PackageValidationError(
                        f"Symbolic link entry rejected in ZIP: {info.filename!r}."
                    )
                if info.filename in seen_names:
                    raise PackageValidationError(
                        f"Duplicate ZIP entry rejected: {info.filename!r}."
                    )
                seen_names.add(info.filename)
                entries_by_name[info.filename] = info
                declared_total += info.file_size

            missing = REQUIRED_PACKAGE_FILES - seen_names
            if missing:
                raise PackageValidationError(
                    f"Package is missing required file(s): {', '.join(sorted(missing))}."
                )
            extra = seen_names - REQUIRED_PACKAGE_FILES
            if extra:
                raise PackageValidationError(
                    f"Package contains unexpected file(s): {', '.join(sorted(extra))}."
                )

            if declared_total > max_decompressed_bytes:
                raise PackageValidationError(
                    "Package declared uncompressed size exceeds allowed limit."
                )

            remaining = max_decompressed_bytes
            manifest_raw = _read_zip_entry_bounded(
                zf,
                entries_by_name["manifest.json"],
                entry_limit=MAX_JSON_ENTRY_BYTES,
                remaining_total=remaining,
            )
            remaining -= len(manifest_raw)

            envelope_raw = _read_zip_entry_bounded(
                zf,
                entries_by_name["recipient_envelope.json"],
                entry_limit=MAX_JSON_ENTRY_BYTES,
                remaining_total=remaining,
            )
            remaining -= len(envelope_raw)

            encrypted_doc_bytes = _read_zip_entry_bounded(
                zf,
                entries_by_name["encrypted_document.bin"],
                entry_limit=max_decompressed_bytes,
                remaining_total=remaining,
            )
    except PackageValidationError:
        raise
    except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
        raise PackageValidationError(f"Invalid or corrupted ZIP package: {exc}") from exc

    # Parse manifest JSON
    try:
        manifest = json.loads(manifest_raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PackageValidationError("manifest.json is not valid UTF-8 JSON.") from exc

    if not isinstance(manifest, dict):
        raise PackageValidationError("manifest.json must be a JSON object.")

    if manifest.get("manifest_version") != SUPPORTED_MANIFEST_VERSION:
        raise PackageValidationError(
            f"Unsupported package manifest version: {manifest.get('manifest_version')!r}."
        )
    if manifest.get("encryption_algorithm") != SYMMETRIC_ALGORITHM:
        raise PackageValidationError(
            f"Unsupported document encryption algorithm: {manifest.get('encryption_algorithm')!r}."
        )
    if manifest.get("envelope_version") != ENVELOPE_VERSION:
        raise PackageValidationError(
            f"Unsupported envelope version: {manifest.get('envelope_version')!r}."
        )

    doc_id = _validate_uuid_str(manifest.get("document_id"), "document_id")
    rec_id = _validate_uuid_str(manifest.get("recipient_id"), "recipient_id")

    title = manifest.get("title")
    original_filename = manifest.get("original_filename")
    if not isinstance(title, str) or not title.strip():
        raise PackageValidationError("manifest.json missing valid 'title'.")
    if not isinstance(original_filename, str) or not original_filename.strip():
        raise PackageValidationError("manifest.json missing valid 'original_filename'.")

    if not original_filename.strip().lower().endswith(".pdf"):
        raise UnsupportedDocumentTypeError(
            "Only PDF documents (.pdf) are supported in this version."
        )

    plaintext_sha256 = manifest.get("plaintext_sha256")
    ciphertext_sha256 = manifest.get("ciphertext_sha256")
    if not _is_hex_sha256(plaintext_sha256) or not _is_hex_sha256(ciphertext_sha256):
        raise PackageValidationError("manifest.json contains invalid SHA-256 hex digest(s).")

    file_size_bytes = manifest.get("file_size_bytes")
    encrypted_size_bytes = manifest.get("encrypted_size_bytes")
    if not isinstance(file_size_bytes, int) or file_size_bytes <= 0:
        raise PackageValidationError("manifest.json 'file_size_bytes' must be a positive integer.")
    if not isinstance(encrypted_size_bytes, int) or encrypted_size_bytes != len(encrypted_doc_bytes):
        raise PackageValidationError(
            "Encrypted document byte length does not match manifest metadata."
        )

    nonce_b64 = manifest.get("nonce_b64")
    if not isinstance(nonce_b64, str) or not nonce_b64:
        raise PackageValidationError("manifest.json missing 'nonce_b64'.")
    try:
        nonce = base64.b64decode(nonce_b64.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error) as exc:
        raise PackageValidationError("manifest.json 'nonce_b64' is invalid base64.") from exc
    if len(nonce) != GCM_NONCE_BYTES:
        raise PackageValidationError("manifest.json document nonce length is invalid.")

    if hash_encrypted_bytes(encrypted_doc_bytes) != ciphertext_sha256:
        raise PackageValidationError(
            "Encrypted document ciphertext SHA-256 does not match manifest metadata."
        )

    aad_metadata = manifest.get("aad_metadata")
    expected_aad = {
        "alg": SYMMETRIC_ALGORITHM,
        "doc_id": doc_id,
        "doc_sha256": plaintext_sha256,
        "ver": ENVELOPE_VERSION,
    }
    if not isinstance(aad_metadata, dict) or aad_metadata != expected_aad:
        raise PackageValidationError("manifest.json 'aad_metadata' is malformed or inconsistent.")

    # Parse and validate recipient_envelope.json
    try:
        env_dict = json.loads(envelope_raw.decode("utf-8"))
        envelope = RecipientKeyEnvelope.from_dict(env_dict)
    except (UnicodeDecodeError, json.JSONDecodeError, EnvelopeError) as exc:
        raise PackageValidationError(f"Invalid recipient_envelope.json: {exc}") from exc

    if envelope.version != ENVELOPE_VERSION:
        raise PackageValidationError("Unsupported recipient envelope version.")
    if envelope.kem_algorithm != KEM_ALGORITHM:
        raise PackageValidationError(
            f"Unsupported KEM algorithm in envelope: {envelope.kem_algorithm!r}."
        )
    if len(envelope.kem_ciphertext) != KEM_CIPHERTEXT_BYTES:
        raise PackageValidationError("Invalid ML-KEM-768 ciphertext size in envelope.")
    if envelope.hkdf_algorithm != HKDF_ALGORITHM:
        raise PackageValidationError("Unsupported HKDF algorithm in envelope.")
    if envelope.wrapping_algorithm != SYMMETRIC_ALGORITHM:
        raise PackageValidationError("Unsupported DEK wrapping algorithm in envelope.")
    if len(envelope.wrapping_nonce) != GCM_NONCE_BYTES:
        raise PackageValidationError("Invalid wrapping nonce size in envelope.")
    if envelope.document_id != doc_id or envelope.recipient_id != rec_id:
        raise PackageValidationError(
            "Envelope document_id or recipient_id does not match manifest.json."
        )

    bundle = EncryptedDocumentBundle(
        version=ENVELOPE_VERSION,
        document_id=doc_id,
        algorithm=SYMMETRIC_ALGORITHM,
        nonce=nonce,
        ciphertext=encrypted_doc_bytes,
        plaintext_sha256=plaintext_sha256,
        ciphertext_sha256=ciphertext_sha256,
        aad_metadata=dict(aad_metadata),
    )

    return ParsedVeritasPackage(
        package_path=target,
        manifest=dict(manifest),
        document_bundle=bundle,
        envelope=envelope,
    )
