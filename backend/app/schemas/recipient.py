"""Pydantic request and response schemas for VERITAS recipient management."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from crypto_engine.kem import KEM_ALGORITHM
from crypto_engine.signatures import SIGNATURE_ALGORITHM

RecipientStatus = Literal["active", "inactive", "revoked"]
MutableProfileStatus = Literal["active", "inactive"]

_RECIPIENT_CODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$")
_EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def _clean_optional_text(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


def _validate_optional_fingerprint(value: str | None) -> str | None:
    cleaned = _clean_optional_text(value)
    if cleaned is None:
        return None
    normalized = cleaned.lower()
    if not _SHA256_HEX_RE.match(normalized):
        raise ValueError("Key fingerprint must be a 64-character lowercase hexadecimal SHA-256 digest.")
    return normalized


def _validate_optional_email(value: str | None) -> str | None:
    cleaned = _clean_optional_text(value)
    if cleaned is None:
        return None
    normalized = cleaned.lower()
    if len(normalized) > 255 or not _EMAIL_RE.match(normalized):
        raise ValueError("Invalid email address format.")
    return normalized


class RecipientCreateRequest(BaseModel):
    """Payload to register a recipient along with ML-KEM-768 and ML-DSA-65 public keys."""

    model_config = ConfigDict(extra="forbid")

    recipient_code: str = Field(..., min_length=2, max_length=64)
    full_name: str = Field(..., min_length=2, max_length=120)
    email: str | None = Field(default=None, max_length=255)
    department: str | None = Field(default=None, max_length=120)
    designation: str | None = Field(default=None, max_length=120)

    kem_algorithm: str = Field(default=KEM_ALGORITHM, max_length=32)
    kem_public_key_b64: str = Field(..., min_length=1)
    kem_key_fingerprint: str | None = Field(default=None, min_length=64, max_length=64)

    dsa_algorithm: str = Field(default=SIGNATURE_ALGORITHM, max_length=32)
    dsa_public_key_b64: str = Field(..., min_length=1)
    dsa_key_fingerprint: str | None = Field(default=None, min_length=64, max_length=64)

    @field_validator("recipient_code")
    @classmethod
    def validate_recipient_code(cls, value: str) -> str:
        stripped = value.strip()
        if not _RECIPIENT_CODE_RE.match(stripped):
            raise ValueError(
                "recipient_code must be 2-64 characters using letters, digits, '.', '_', or '-'."
            )
        return stripped

    @field_validator("full_name")
    @classmethod
    def validate_full_name(cls, value: str) -> str:
        stripped = value.strip()
        if len(stripped) < 2:
            raise ValueError("full_name must contain at least 2 non-whitespace characters.")
        return stripped

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str | None) -> str | None:
        return _validate_optional_email(value)

    @field_validator("department", "designation")
    @classmethod
    def clean_optional_fields(cls, value: str | None) -> str | None:
        return _clean_optional_text(value)

    @field_validator("kem_key_fingerprint", "dsa_key_fingerprint")
    @classmethod
    def validate_optional_fingerprints(cls, value: str | None) -> str | None:
        return _validate_optional_fingerprint(value)


class RecipientUpdateRequest(BaseModel):
    """Permitted profile fields for updating a non-revoked recipient.

    Public keys and recipient_code are intentionally excluded and cannot be
    silently replaced through profile updates.
    """

    model_config = ConfigDict(extra="forbid")

    full_name: str | None = Field(default=None, min_length=2, max_length=120)
    email: str | None = Field(default=None, max_length=255)
    department: str | None = Field(default=None, max_length=120)
    designation: str | None = Field(default=None, max_length=120)
    status: MutableProfileStatus | None = Field(default=None)

    @field_validator("full_name")
    @classmethod
    def validate_full_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if len(stripped) < 2:
            raise ValueError("full_name must contain at least 2 non-whitespace characters.")
        return stripped

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str | None) -> str | None:
        return _validate_optional_email(value)

    @field_validator("department", "designation")
    @classmethod
    def clean_optional_fields(cls, value: str | None) -> str | None:
        return _clean_optional_text(value)


class RecipientRevokeRequest(BaseModel):
    """Optional audit reason provided when revoking a recipient."""

    model_config = ConfigDict(extra="forbid")

    reason: str | None = Field(default=None, max_length=255)

    @field_validator("reason")
    @classmethod
    def clean_reason(cls, value: str | None) -> str | None:
        return _clean_optional_text(value)


class RecipientResponse(BaseModel):
    """Public representation of a registered recipient."""

    id: UUID
    recipient_code: str
    full_name: str
    email: str | None
    department: str | None
    designation: str | None
    status: RecipientStatus
    eligible_for_distribution: bool
    kem_algorithm: str
    kem_key_fingerprint: str
    dsa_algorithm: str
    dsa_key_fingerprint: str
    key_registered_at: datetime
    revoked_at: datetime | None
    revocation_reason: str | None
    created_at: datetime
    updated_at: datetime


class RecipientListResponse(BaseModel):
    """Paginated list of recipients."""

    items: list[RecipientResponse]
    total: int
    page: int
    page_size: int
    total_pages: int


class RecipientKeyInfoResponse(BaseModel):
    """Public-key metadata and fingerprints for a recipient."""

    recipient_id: UUID
    recipient_code: str
    status: RecipientStatus
    eligible_for_distribution: bool
    kem_algorithm: str
    kem_key_fingerprint: str
    kem_public_key_bytes: int
    kem_public_key_b64: str
    dsa_algorithm: str
    dsa_key_fingerprint: str
    dsa_public_key_bytes: int
    dsa_public_key_b64: str
    key_registered_at: datetime
