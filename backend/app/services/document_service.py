"""Service layer for single-ciphertext document encryption and distribution."""

from __future__ import annotations

import base64
import io
import json
import math
import re
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from fastapi import UploadFile, status
from sqlalchemy import func, or_, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, selectinload

from backend.app.core.config import Settings
from backend.app.core.exceptions import VeritasAPIError
from backend.app.models.distribution import DocumentDistribution
from backend.app.models.document import Document
from backend.app.models.recipient import Recipient
from backend.app.schemas.document import (
    DistributionSummaryItem,
    DocumentDetailResponse,
    DocumentDistributionsResponse,
    DocumentListResponse,
    DocumentStatus,
    DocumentSummaryItem,
)
from backend.app.services.recipient_service import (
    ensure_recipient_eligible_for_distribution,
)
from backend.app.services.storage_service import EncryptedStorageService
from crypto_engine.envelopes import ENVELOPE_VERSION, encrypt_document_for_recipients
from crypto_engine.exceptions import CryptoError
from crypto_engine.hashing import hash_encrypted_bytes
from crypto_engine.symmetric import SYMMETRIC_ALGORITHM

_CHUNK_SIZE = 64 * 1024  # 64 KiB bounded read chunks
_SAFE_CODE_RE = re.compile(r"[^A-Za-z0-9._-]+")
_SLUG_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_MAX_TITLE_SLUG_CHARS = 48


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _slugify_package_title(title: str, fallback_filename: str | None = None) -> str:
    """Build a lowercase ASCII URL/header-safe slug for downloaded package filenames."""
    candidates = [title or ""]
    if fallback_filename:
        candidates.append(Path(fallback_filename).stem)

    for candidate in candidates:
        slug = _SLUG_NON_ALNUM_RE.sub("-", candidate.lower()).strip("-")
        if slug:
            if len(slug) > _MAX_TITLE_SLUG_CHARS:
                slug = slug[:_MAX_TITLE_SLUG_CHARS].rstrip("-")
            if slug:
                return slug
    return "document"


def _format_recipient_package_filename(
    *,
    title: str,
    original_filename: str | None,
    recipient_code: str,
    document_id: str,
) -> str:
    """Format package download filename as <doc-title-slug>-<recipient-code>-<8-char-doc-id>.zip."""
    doc_slug = _slugify_package_title(title, fallback_filename=original_filename)
    safe_code = _SAFE_CODE_RE.sub("_", recipient_code).strip("._-") or "recipient"
    short_doc_id = str(document_id).split("-")[0].lower()
    return f"{doc_slug}-{safe_code}-{short_doc_id}.zip"


def _sanitize_original_filename(raw_filename: str | None) -> str:
    """Keep only a sanitized basename for metadata; never use for filesystem paths."""
    base = Path(raw_filename or "").name
    cleaned = "".join(ch for ch in base if ch.isprintable() and ch not in "/\\")
    cleaned = cleaned.strip()
    if not cleaned:
        return "uploaded_document.bin"
    return cleaned[:255]


def _validate_title_and_description(
    title: str,
    description: str | None,
) -> tuple[str, str | None]:
    if not isinstance(title, str) or len(title.strip()) < 2 or len(title.strip()) > 255:
        raise VeritasAPIError(
            "Document title must be between 2 and 255 non-whitespace characters.",
            code="INVALID_DOCUMENT_TITLE",
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )
    cleaned_desc = description.strip() if isinstance(description, str) else None
    if cleaned_desc == "":
        cleaned_desc = None
    return title.strip(), cleaned_desc


def _parse_recipient_ids(raw_values: list[str]) -> list[UUID]:
    """Parse repeated, comma-separated, or JSON-array multipart recipient UUIDs."""
    tokens: list[str] = []
    for raw in raw_values:
        if not isinstance(raw, str):
            continue
        stripped = raw.strip()
        if not stripped:
            continue
        if stripped.startswith("["):
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise VeritasAPIError(
                    "Malformed JSON array for recipient_ids.",
                    code="INVALID_RECIPIENT_ID",
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                ) from exc
            if not isinstance(parsed, list):
                raise VeritasAPIError(
                    "recipient_ids JSON value must be an array of UUIDs.",
                    code="INVALID_RECIPIENT_ID",
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                )
            for item in parsed:
                if not isinstance(item, str) or not item.strip():
                    raise VeritasAPIError(
                        "Each recipient_id must be a non-empty UUID string.",
                        code="INVALID_RECIPIENT_ID",
                        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    )
                tokens.append(item.strip())
        else:
            for part in stripped.split(","):
                part_clean = part.strip()
                if part_clean:
                    tokens.append(part_clean)

    if not tokens:
        raise VeritasAPIError(
            "At least one active recipient must be selected for distribution.",
            code="EMPTY_RECIPIENT_SELECTION",
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )

    parsed_uuids: list[UUID] = []
    seen: set[UUID] = set()
    for token in tokens:
        try:
            uid = UUID(token)
        except ValueError as exc:
            raise VeritasAPIError(
                f"Invalid recipient UUID: '{token}'.",
                code="INVALID_RECIPIENT_ID",
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            ) from exc
        if uid in seen:
            raise VeritasAPIError(
                f"Duplicate recipient ID '{uid}' in distribution selection.",
                code="DUPLICATE_RECIPIENT_ID",
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            )
        seen.add(uid)
        parsed_uuids.append(uid)

    return parsed_uuids


async def _read_upload_bounded(file: UploadFile, max_bytes: int) -> bytes:
    """Read uploaded bytes safely while enforcing emptiness and max size limits."""
    chunks: list[bytes] = []
    total_read = 0

    try:
        while True:
            chunk = await file.read(_CHUNK_SIZE)
            if not chunk:
                break
            total_read += len(chunk)
            if total_read > max_bytes:
                raise VeritasAPIError(
                    f"Uploaded file exceeds maximum allowed size of {max_bytes} bytes.",
                    code="FILE_TOO_LARGE",
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                )
            chunks.append(chunk)
    finally:
        await file.close()

    if total_read == 0:
        raise VeritasAPIError(
            "Uploaded file is empty.",
            code="EMPTY_FILE",
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )

    return b"".join(chunks)


def _to_distribution_item(
    dist: DocumentDistribution,
    recipient: Recipient,
) -> DistributionSummaryItem:
    return DistributionSummaryItem(
        distribution_id=UUID(dist.id),
        recipient_id=UUID(recipient.id),
        recipient_code=recipient.recipient_code,
        full_name=recipient.full_name,
        recipient_status=recipient.status,
        distribution_status=dist.status,  # type: ignore[arg-type]
        envelope_version=dist.envelope_version,
        kem_algorithm=dist.kem_algorithm,
        hkdf_algorithm=dist.hkdf_algorithm,
        wrapping_algorithm=dist.wrapping_algorithm,
        created_at=dist.created_at,
    )


def _to_document_detail(
    doc: Document,
    distributions: list[DocumentDistribution],
) -> DocumentDetailResponse:
    dist_items = [
        _to_distribution_item(dist, dist.recipient)
        for dist in sorted(distributions, key=lambda d: d.recipient.recipient_code)
    ]
    return DocumentDetailResponse(
        id=UUID(doc.id),
        title=doc.title,
        original_filename=doc.original_filename,
        description=doc.description,
        original_sha256=doc.original_sha256,
        encrypted_sha256=doc.encrypted_sha256,
        encryption_algorithm=doc.encryption_algorithm,
        envelope_version=doc.envelope_version,
        file_size_bytes=doc.file_size_bytes,
        encrypted_size_bytes=doc.encrypted_size_bytes,
        status=doc.status,  # type: ignore[arg-type]
        distribution_count=len(dist_items),
        distributions=dist_items,
        created_at=doc.created_at,
        updated_at=doc.updated_at,
    )


async def upload_encrypt_and_distribute_document(
    db: Session,
    settings: Settings,
    *,
    file: UploadFile,
    title: str,
    description: str | None,
    raw_recipient_ids: list[str],
) -> DocumentDetailResponse:
    """Encrypt an uploaded document once with AES-256-GCM and seal ML-KEM envelopes."""
    clean_title, clean_description = _validate_title_and_description(title, description)
    recipient_uuids = _parse_recipient_ids(raw_recipient_ids)
    sanitized_filename = _sanitize_original_filename(file.filename)
    plaintext_bytes = await _read_upload_bounded(file, settings.max_upload_bytes)

    eligible_recipients: list[Recipient] = []
    for rid in recipient_uuids:
        eligible_recipients.append(ensure_recipient_eligible_for_distribution(db, rid))

    document_id = str(uuid.uuid4())
    recipient_public_keys = {
        rec.id: rec.kem_public_key for rec in eligible_recipients
    }

    storage_service = EncryptedStorageService(settings.encrypted_storage_dir)
    storage_filename: str | None = None
    bundle = None
    envelopes = None

    try:
        try:
            bundle, envelopes = encrypt_document_for_recipients(
                plaintext=plaintext_bytes,
                document_id=document_id,
                recipient_public_keys=recipient_public_keys,
            )
        except CryptoError as exc:
            raise VeritasAPIError(
                "Document encryption failed.",
                code="ENCRYPTION_FAILED",
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            ) from exc

        storage_filename, _ = storage_service.save_encrypted_bytes(bundle.ciphertext)

        now = _utc_now()
        doc = Document(
            id=document_id,
            title=clean_title,
            original_filename=sanitized_filename,
            description=clean_description,
            original_sha256=bundle.plaintext_sha256,
            encrypted_sha256=bundle.ciphertext_sha256,
            encryption_algorithm=bundle.algorithm,
            envelope_version=bundle.version,
            encryption_nonce_b64=base64.b64encode(bundle.nonce).decode("ascii"),
            storage_filename=storage_filename,
            file_size_bytes=len(plaintext_bytes),
            encrypted_size_bytes=len(bundle.ciphertext),
            status="encrypted",
            created_at=now,
            updated_at=now,
        )
        db.add(doc)

        dist_rows: list[DocumentDistribution] = []
        for rec in eligible_recipients:
            envelope = envelopes[rec.id]
            dist = DocumentDistribution(
                document_id=document_id,
                recipient_id=rec.id,
                envelope_version=envelope.version,
                kem_algorithm=envelope.kem_algorithm,
                hkdf_algorithm=envelope.hkdf_algorithm,
                wrapping_algorithm=envelope.wrapping_algorithm,
                serialized_envelope_json=json.dumps(
                    envelope.to_dict(), sort_keys=True, separators=(",", ":")
                ),
                distribution_metadata_json=json.dumps(
                    {
                        "recipient_code": rec.recipient_code,
                        "kem_key_fingerprint": rec.kem_key_fingerprint,
                    },
                    sort_keys=True,
                ),
                status="active",
                created_at=now,
            )
            db.add(dist)
            dist_rows.append(dist)

        try:
            db.commit()
        except SQLAlchemyError as exc:
            db.rollback()
            if storage_filename is not None:
                storage_service.delete_encrypted_file(storage_filename)
            raise VeritasAPIError(
                "Failed to persist encrypted document metadata.",
                code="DATABASE_ERROR",
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            ) from exc

        db.refresh(doc)
        loaded_doc = db.scalar(
            select(Document)
            .options(
                selectinload(Document.distributions).selectinload(
                    DocumentDistribution.recipient
                )
            )
            .where(Document.id == doc.id)
        )
        if loaded_doc is None:
            raise VeritasAPIError(
                "Document record could not be loaded after creation.",
                code="DATABASE_ERROR",
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )
        return _to_document_detail(loaded_doc, loaded_doc.distributions)
    except Exception:
        # Ensure no orphaned ciphertext remains if any unexpected failure occurs post-save
        if storage_filename is not None:
            try:
                db.rollback()
            except Exception:
                pass
            if db.get(Document, document_id) is None:
                storage_service.delete_encrypted_file(storage_filename)
        raise
    finally:
        # Release transient plaintext and bundle references promptly.
        # Note: Python immutable bytes cannot be deterministically wiped in RAM.
        del plaintext_bytes
        del bundle
        del envelopes


def list_documents(
    db: Session,
    *,
    page: int = 1,
    page_size: int = 20,
    search: str | None = None,
    status_filter: DocumentStatus | None = None,
) -> DocumentListResponse:
    """List encrypted documents with pagination, search, and status filter."""
    filters = []
    if status_filter is not None:
        filters.append(Document.status == status_filter)

    if search is not None and search.strip():
        pattern = f"%{search.strip()}%"
        filters.append(
            or_(
                Document.title.ilike(pattern),
                Document.original_filename.ilike(pattern),
            )
        )

    total = int(db.scalar(select(func.count(Document.id)).where(*filters)) or 0)
    total_pages = max(1, math.ceil(total / page_size)) if total > 0 else 0
    offset = (page - 1) * page_size

    dist_count_subq = (
        select(
            DocumentDistribution.document_id,
            func.count(DocumentDistribution.id).label("dist_count"),
        )
        .group_by(DocumentDistribution.document_id)
        .subquery()
    )

    stmt = (
        select(Document, func.coalesce(dist_count_subq.c.dist_count, 0))
        .outerjoin(dist_count_subq, Document.id == dist_count_subq.c.document_id)
        .where(*filters)
        .order_by(Document.created_at.desc(), Document.title.asc())
        .offset(offset)
        .limit(page_size)
    )
    rows = db.execute(stmt).all()

    items = [
        DocumentSummaryItem(
            id=UUID(doc.id),
            title=doc.title,
            original_filename=doc.original_filename,
            description=doc.description,
            original_sha256=doc.original_sha256,
            encrypted_sha256=doc.encrypted_sha256,
            encryption_algorithm=doc.encryption_algorithm,
            envelope_version=doc.envelope_version,
            file_size_bytes=doc.file_size_bytes,
            encrypted_size_bytes=doc.encrypted_size_bytes,
            status=doc.status,  # type: ignore[arg-type]
            distribution_count=int(dist_count),
            created_at=doc.created_at,
            updated_at=doc.updated_at,
        )
        for doc, dist_count in rows
    ]

    return DocumentListResponse(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


def _get_document_with_distributions(db: Session, document_id: UUID) -> Document:
    doc = db.scalar(
        select(Document)
        .options(
            selectinload(Document.distributions).selectinload(
                DocumentDistribution.recipient
            )
        )
        .where(Document.id == str(document_id))
    )
    if doc is None:
        raise VeritasAPIError(
            f"Document '{document_id}' was not found.",
            code="DOCUMENT_NOT_FOUND",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    return doc


def get_document_detail(db: Session, document_id: UUID) -> DocumentDetailResponse:
    """Retrieve metadata and distribution summary for a single document."""
    doc = _get_document_with_distributions(db, document_id)
    return _to_document_detail(doc, doc.distributions)


def get_document_distributions(
    db: Session,
    document_id: UUID,
) -> DocumentDistributionsResponse:
    """Retrieve all recipient distribution records for a document."""
    doc = _get_document_with_distributions(db, document_id)
    dist_items = [
        _to_distribution_item(dist, dist.recipient)
        for dist in sorted(doc.distributions, key=lambda d: d.recipient.recipient_code)
    ]
    return DocumentDistributionsResponse(
        document_id=UUID(doc.id),
        title=doc.title,
        status=doc.status,  # type: ignore[arg-type]
        distributions=dist_items,
    )


def build_recipient_package_zip(
    db: Session,
    settings: Settings,
    *,
    document_id: UUID,
    recipient_id: UUID,
) -> tuple[bytes, str]:
    """Assemble an in-memory offline ZIP package for a specific document & recipient."""
    doc = db.get(Document, str(document_id))
    if doc is None:
        raise VeritasAPIError(
            f"Document '{document_id}' was not found.",
            code="DOCUMENT_NOT_FOUND",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    dist = db.scalar(
        select(DocumentDistribution)
        .options(selectinload(DocumentDistribution.recipient))
        .where(
            DocumentDistribution.document_id == str(document_id),
            DocumentDistribution.recipient_id == str(recipient_id),
        )
    )
    if dist is None:
        raise VeritasAPIError(
            f"Distribution record for document '{document_id}' and recipient '{recipient_id}' was not found.",
            code="DISTRIBUTION_NOT_FOUND",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    if dist.status != "active":
        raise VeritasAPIError(
            "This document distribution record has been revoked.",
            code="DISTRIBUTION_REVOKED",
            status_code=status.HTTP_409_CONFLICT,
        )

    if not doc.storage_filename or not doc.encryption_nonce_b64:
        raise VeritasAPIError(
            "Document lacks encrypted storage metadata.",
            code="DOCUMENT_STORAGE_INCOMPLETE",
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )

    storage_service = EncryptedStorageService(settings.encrypted_storage_dir)
    ciphertext_bytes = storage_service.read_encrypted_bytes(doc.storage_filename)
    if hash_encrypted_bytes(ciphertext_bytes) != doc.encrypted_sha256:
        raise VeritasAPIError(
            "Encrypted document integrity verification failed.",
            code="STORAGE_INTEGRITY_ERROR",
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )

    manifest = {
        "manifest_version": "veritas-pkg-v1",
        "document_id": doc.id,
        "title": doc.title,
        "original_filename": doc.original_filename,
        "encryption_algorithm": doc.encryption_algorithm or SYMMETRIC_ALGORITHM,
        "envelope_version": doc.envelope_version or ENVELOPE_VERSION,
        "nonce_b64": doc.encryption_nonce_b64,
        "plaintext_sha256": doc.original_sha256,
        "ciphertext_sha256": doc.encrypted_sha256,
        "file_size_bytes": doc.file_size_bytes,
        "encrypted_size_bytes": len(ciphertext_bytes),
        "aad_metadata": {
            "alg": doc.encryption_algorithm or SYMMETRIC_ALGORITHM,
            "doc_id": doc.id,
            "doc_sha256": doc.original_sha256,
            "ver": doc.envelope_version or ENVELOPE_VERSION,
        },
        "recipient_id": dist.recipient_id,
        "created_at": doc.created_at.isoformat(),
    }

    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("encrypted_document.bin", ciphertext_bytes)
        zf.writestr(
            "manifest.json",
            json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8"),
        )
        zf.writestr(
            "recipient_envelope.json",
            dist.serialized_envelope_json.encode("utf-8"),
        )

    package_filename = _format_recipient_package_filename(
        title=doc.title,
        original_filename=doc.original_filename,
        recipient_code=dist.recipient.recipient_code,
        document_id=doc.id,
    )
    return zip_buffer.getvalue(), package_filename
