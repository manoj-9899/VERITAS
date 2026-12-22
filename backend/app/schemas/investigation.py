"""Pydantic schemas and canonical report hashing for forensic leak attribution."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from crypto_engine.hashing import hash_canonical_payload

ATTRIBUTION_REPORT_VERSION = "veritas-attribution-report-v1"

OverallAttributionStatus = Literal[
    "ATTRIBUTION_VERIFIED",
    "WATERMARK_FOUND_NO_EVENT",
    "PROVENANCE_SIGNATURE_INVALID",
    "EVENT_NOT_ANCHORED",
    "LEDGER_VERIFICATION_FAILED",
    "LEDGER_UNAVAILABLE",
    "WATERMARK_NOT_FOUND",
    "WATERMARK_CORRUPTED",
    "UNSUPPORTED_WATERMARK_VERSION",
    "AMBIGUOUS_MATCH",
]

ProvenanceSignatureStatus = Literal["VERIFIED", "INVALID", "NOT_CHECKED"]
LedgerInclusionStatus = Literal["VERIFIED", "NOT_ANCHORED", "INVALID", "UNAVAILABLE", "NOT_CHECKED"]
ChainVerificationStatus = Literal["VERIFIED", "FAILED", "UNAVAILABLE", "NOT_CHECKED"]
EvidenceCategory = Literal["observed", "cryptographically_verified", "assumption_boundary"]

FORENSIC_LIMITATIONS: tuple[str, ...] = (
    "Watermark extraction is an identifier lookup, not identity authentication; unkeyed session watermarks carry no cryptographic signature.",
    "A verified ML-DSA-65 provenance event proves possession of the registered recipient signing private key at decryption time, not who physically handled, copied, or leaked the file or whether intent was malicious.",
    "A compromised recipient device with access to an unlocked key vault can decrypt documents or sign provenance events using that key.",
    "The 3-of-4 threshold-signed replicated ledger relies on trusted genesis initialization, trusted Registry Authority issuance, and at-most-one Byzantine validator (3 colluding validators can authorize arbitrary blocks).",
    "Report and block timestamps reflect local backend/node UTC system clocks, not an external trusted timestamping authority.",
    "Heavy cropping, rotation, resizing, lossy compression, or PDF manipulation can degrade or destroy invisible DCT watermarks.",
    "The investigator attribution report is computed and SHA-256 hashed by the backend investigation service itself; it is not independently validator-signed or anchored.",
)


class EvidenceCheckItem(BaseModel):
    """One discrete verification step inside a forensic attribution investigation."""

    model_config = ConfigDict(extra="forbid")

    step: str
    category: EvidenceCategory
    passed: bool
    status: str
    detail: str


class ForensicAttributionReport(BaseModel):
    """Versioned, metadata-only forensic leak attribution result with cryptographic evidence & boundaries."""

    model_config = ConfigDict(extra="forbid")

    report_id: str
    report_version: str = ATTRIBUTION_REPORT_VERSION
    created_at: str
    timestamp_source: str = "investigator_backend_utc_clock_untrusted"
    uploaded_file_sha256: str
    uploaded_file_size_bytes: int

    extraction_status: str
    watermark_id: str | None = None
    watermark_version: int | None = None
    extraction_confidence: float | None = None
    bit_agreement_ratio: float | None = None
    ecc_corrected_bits: int | None = None
    pages_analyzed: int | None = None

    event_id: str | None = None
    document_id: str | None = None
    recipient_id: str | None = None
    recipient_key_fingerprint: str | None = None
    session_id: str | None = None
    original_sha256: str | None = None
    watermarked_sha256: str | None = None
    provenance_event_timestamp: str | None = None

    provenance_signature_status: ProvenanceSignatureStatus
    ledger_inclusion_status: LedgerInclusionStatus
    block_height: int | None = None
    block_hash: str | None = None
    merkle_root: str | None = None
    quorum_signature_count: int | None = None
    validator_ids: list[str] = Field(default_factory=list)
    chain_verification_status: ChainVerificationStatus

    overall_attribution_status: OverallAttributionStatus
    summary: str
    evidence_chain: list[str] = Field(default_factory=list)
    observed_evidence: list[EvidenceCheckItem] = Field(default_factory=list)
    cryptographically_verified_evidence: list[EvidenceCheckItem] = Field(default_factory=list)
    evidence_checks: list[EvidenceCheckItem] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=lambda: list(FORENSIC_LIMITATIONS))

    provenance_record_summary: dict[str, Any] | None = None
    ledger_certificate_summary: dict[str, Any] | None = None
    trust_posture: dict[str, Any] = Field(default_factory=dict)
    report_hash: str


class InvestigationEvidenceResponse(BaseModel):
    """Structured cryptographic evidence and limitation breakdown for an attribution report."""

    model_config = ConfigDict(extra="forbid")

    report_id: str
    report_version: str
    created_at: str
    overall_attribution_status: OverallAttributionStatus
    report_hash: str
    report_hash_valid: bool
    evidence_chain: list[str]
    observed_evidence: list[EvidenceCheckItem]
    cryptographically_verified_evidence: list[EvidenceCheckItem]
    evidence_checks: list[EvidenceCheckItem]
    provenance_record_summary: dict[str, Any] | None = None
    ledger_certificate_summary: dict[str, Any] | None = None
    trust_posture: dict[str, Any] = Field(default_factory=dict)
    limitations: list[str]


class InvestigationSummaryItem(BaseModel):
    """Metadata-only summary item for listing investigation reports without PDF contents."""

    model_config = ConfigDict(extra="forbid")

    report_id: str
    report_version: str
    created_at: str
    uploaded_file_sha256: str
    uploaded_file_size_bytes: int
    overall_attribution_status: OverallAttributionStatus
    extraction_status: str
    watermark_id: str | None = None
    event_id: str | None = None
    document_id: str | None = None
    recipient_id: str | None = None
    block_height: int | None = None
    report_hash: str


class InvestigationListResponse(BaseModel):
    """Paginated metadata-only investigation history response with real database totals."""

    model_config = ConfigDict(extra="forbid")

    items: list[InvestigationSummaryItem]
    total: int
    page: int
    page_size: int
    verified_count: int
    unverified_count: int
    max_upload_bytes: int


def _normalize_for_canonical_hash(value: Any) -> Any:
    """Convert floats deterministically so `canonical_serialize` never rejects telemetry ratios."""
    if isinstance(value, float):
        return {"__fixed_4dp__": f"{value:.4f}"}
    if isinstance(value, list):
        return [_normalize_for_canonical_hash(item) for item in value]
    if isinstance(value, dict):
        return {k: _normalize_for_canonical_hash(v) for k, v in value.items()}
    return value


def compute_attribution_report_hash(report_payload: dict[str, Any]) -> str:
    """Compute canonical SHA-256 hash over a report dictionary excluding `report_hash`."""
    body = {k: v for k, v in report_payload.items() if k != "report_hash"}
    return hash_canonical_payload(_normalize_for_canonical_hash(body))


def verify_attribution_report_hash(report_payload: dict[str, Any]) -> bool:
    """Verify that stored `report_hash` matches the canonical body digest."""
    expected = compute_attribution_report_hash(report_payload)
    return isinstance(report_payload.get("report_hash"), str) and (
        report_payload["report_hash"] == expected
    )
