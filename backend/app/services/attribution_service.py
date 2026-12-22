"""Forensic leak attribution pipeline: PDF intake, watermark extraction, ML-DSA-65 & ledger proof."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any
import uuid
from uuid import UUID

from fastapi import UploadFile, status
import pymupdf
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.app.core.config import REPO_ROOT, Settings
from backend.app.core.exceptions import VeritasAPIError
from backend.app.services.ledger_service import build_mtls_config
from backend.app.models.distribution import DocumentDistribution
from backend.app.models.document import Document
from backend.app.models.investigation import InvestigationReport
from backend.app.models.provenance import ProvenanceEventRecord
from backend.app.models.recipient import Recipient
from backend.app.schemas.investigation import (
    ATTRIBUTION_REPORT_VERSION,
    FORENSIC_LIMITATIONS,
    ChainVerificationStatus,
    EvidenceCheckItem,
    ForensicAttributionReport,
    InvestigationEvidenceResponse,
    InvestigationListResponse,
    InvestigationSummaryItem,
    LedgerInclusionStatus,
    OverallAttributionStatus,
    ProvenanceSignatureStatus,
    compute_attribution_report_hash,
    verify_attribution_report_hash,
)
from crypto_engine.hashing import hash_document_bytes, public_key_fingerprint
from crypto_engine.signatures import SIGNATURE_ALGORITHM
from ledger.coordinator import ClientFactory, LedgerCoordinator
from ledger.exceptions import LedgerError, ValidatorIdentityError, ValidatorTLSError
from ledger.keystore import load_genesis_config
from shared.ledger import (
    BLOCK_VERSION,
    CommittedLedgerBlock,
    GenesisConfig,
    LedgerBlock,
    LedgerValidationError,
    QuorumCertificate,
    SignedRegistrySnapshot,
    TrustedRegistrySnapshot,
    validate_provenance_event_against_registry,
    verify_quorum_certificate,
    verify_signed_registry_snapshot,
)
from shared.provenance import (
    ProvenanceValidationError,
    SignedProvenanceRecord,
    normalize_utc_timestamp,
    verify_signed_provenance_record,
)
from watermark_engine import (
    DEFAULT_MAX_PAGES,
    DEFAULT_MAX_PAGE_PIXELS,
    DEFAULT_MAX_PDF_BYTES,
    InvalidPDFError,
    ResourceLimitError,
    WatermarkExtractError,
    WatermarkExtractionResult,
    extract_watermark_bytes,
)

_CHUNK_SIZE = 64 * 1024  # 64 KiB bounded read chunks


async def read_and_validate_pdf_upload(
    file: UploadFile,
    *,
    max_upload_bytes: int,
) -> bytes:
    """Safely stream an uploaded PDF into memory with strict header/type/size checks and cleanup."""
    filename = Path(file.filename or "").name
    if filename:
        suffix = Path(filename).suffix.lower()
        if suffix and suffix != ".pdf":
            raise VeritasAPIError(
                "Only PDF uploads (.pdf) are accepted for forensic attribution.",
                code="UNSUPPORTED_MEDIA_TYPE",
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            )

    content_type = (file.content_type or "").lower().strip()
    allowed_types = {"", "application/pdf", "application/x-pdf", "application/octet-stream"}
    if content_type and content_type not in allowed_types:
        raise VeritasAPIError(
            f"Unsupported content type '{content_type}'; expected application/pdf.",
            code="UNSUPPORTED_MEDIA_TYPE",
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )

    effective_limit = min(max_upload_bytes, DEFAULT_MAX_PDF_BYTES)
    chunks: list[bytes] = []
    total_size = 0
    try:
        while True:
            chunk = await file.read(_CHUNK_SIZE)
            if not chunk:
                break
            total_size += len(chunk)
            if total_size > effective_limit:
                raise VeritasAPIError(
                    f"Uploaded PDF exceeds maximum allowed size of {effective_limit} bytes.",
                    code="UPLOAD_TOO_LARGE",
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                )
            chunks.append(chunk)
    finally:
        await file.close()

    raw = b"".join(chunks)
    if len(raw) == 0:
        raise VeritasAPIError(
            "Uploaded PDF file is empty.",
            code="EMPTY_PDF_UPLOAD",
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )
    if not raw.startswith(b"%PDF-"):
        raise VeritasAPIError(
            "Uploaded file is not a valid PDF document (%PDF- header missing).",
            code="INVALID_PDF_FILE",
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )
    return raw


@dataclass(frozen=True)
class _AuditedClusterChains:
    """Verified genesis-to-tip block bundles collected across reachable validators."""

    status: ChainVerificationStatus
    genesis: GenesisConfig | None
    bundles_by_height: dict[int, CommittedLedgerBlock]
    agreeing_validators_by_height: dict[int, list[str]]
    checks: list[EvidenceCheckItem]


def _fetch_validator_blocks(coordinator: LedgerCoordinator, endpoint_url: str) -> list[dict[str, Any]]:
    """Fetch full ordered blocks starting at genesis from one reachable validator."""
    all_items: list[dict[str, Any]] = []
    from_height = 0
    page_limit = 500
    with coordinator._client(endpoint_url) as client:
        while True:
            resp = client.get("/chain/blocks", params={"from_height": from_height, "limit": page_limit})
            if resp.status_code != 200:
                raise LedgerError(f"Unexpected status {resp.status_code} fetching chain blocks.")
            items = list(resp.json().get("items", []))
            if not items:
                break
            all_items.extend(items)
            if len(items) < page_limit:
                break
            from_height += len(items)
    return all_items


def _load_and_audit_cluster_chains(
    *,
    settings: Settings,
    client_factory: ClientFactory | None = None,
) -> _AuditedClusterChains:
    """Load and independently audit genesis-to-tip chains across reachable validators."""
    checks: list[EvidenceCheckItem] = []

    try:
        genesis = load_genesis_config(settings.genesis_config_path)
    except ValidatorIdentityError as exc:
        checks.append(
            EvidenceCheckItem(
                step="ledger_genesis",
                category="assumption_boundary",
                passed=False,
                status="UNAVAILABLE",
                detail=f"Trusted ledger genesis configuration unavailable: {exc}",
            )
        )
        return _AuditedClusterChains("UNAVAILABLE", None, {}, {}, checks)

    try:
        coordinator = LedgerCoordinator(
            genesis,
            timeout_seconds=settings.ledger_request_timeout_seconds,
            client_factory=client_factory,
            mtls_config=build_mtls_config(settings),
        )
    except ValidatorTLSError as exc:
        checks.append(
            EvidenceCheckItem(
                step="ledger_mtls_configuration",
                category="cryptographically_verified",
                passed=False,
                status="FAILED",
                detail=f"Validator mTLS configuration failed: {exc}",
            )
        )
        return _AuditedClusterChains("FAILED", genesis, {}, {}, checks)

    cluster_report = coordinator.verify_cluster_chains()
    tampered = list(cluster_report.get("tampered_validators", []))
    tls_failed = list(cluster_report.get("tls_failed_validators", []))
    conflict = bool(cluster_report.get("conflict_detected", False))
    reachable_verified = int(cluster_report.get("reachable_verified_count", 0))

    if tampered or conflict:
        checks.append(
            EvidenceCheckItem(
                step="ledger_cluster_chain_verification",
                category="cryptographically_verified",
                passed=False,
                status="FAILED",
                detail=(
                    f"Ledger tampering or fork conflict detected: tampered_validators={tampered}, "
                    f"conflict_detected={conflict}."
                ),
            )
        )
        return _AuditedClusterChains("FAILED", genesis, {}, {}, checks)

    if reachable_verified < genesis.quorum_threshold:
        if tls_failed and reachable_verified + len(tls_failed) >= genesis.quorum_threshold:
            checks.append(
                EvidenceCheckItem(
                    step="ledger_mtls_peer_verification",
                    category="cryptographically_verified",
                    passed=False,
                    status="FAILED",
                    detail=(
                        f"Validator mTLS certificate verification failed for node(s) {tls_failed}; "
                        f"only {reachable_verified} verified peers remain (need >= {genesis.quorum_threshold})."
                    ),
                )
            )
            return _AuditedClusterChains("FAILED", genesis, {}, {}, checks)
        checks.append(
            EvidenceCheckItem(
                step="ledger_quorum_reachability",
                category="assumption_boundary",
                passed=False,
                status="UNAVAILABLE",
                detail=(
                    f"Only {reachable_verified} of {genesis.validator_count} verified validators reachable "
                    f"(need >= {genesis.quorum_threshold}); cannot confirm chain without quorum."
                ),
            )
        )
        return _AuditedClusterChains("UNAVAILABLE", genesis, {}, {}, checks)

    valid_validators = [v for v in cluster_report["validators"] if v.get("valid")]
    blocks_by_validator: dict[str, list[dict[str, Any]]] = {}
    for v_info in valid_validators:
        vid = str(v_info["validator_id"])
        entry = genesis.get_validator(vid)
        if entry is None:
            continue
        try:
            blocks_by_validator[vid] = _fetch_validator_blocks(coordinator, entry.endpoint_url)
        except Exception:
            continue

    if len(blocks_by_validator) < genesis.quorum_threshold:
        checks.append(
            EvidenceCheckItem(
                step="ledger_block_retrieval",
                category="assumption_boundary",
                passed=False,
                status="UNAVAILABLE",
                detail="Fewer than 3 reachable validators returned chain blocks during forensic verification.",
            )
        )
        return _AuditedClusterChains("UNAVAILABLE", genesis, {}, {}, checks)

    bundles_by_height: dict[int, CommittedLedgerBlock] = {}
    agreeing_validators_by_height: dict[int, list[str]] = {}
    verified_hashes_by_height: dict[int, str] = {}

    for vid, raw_items in blocks_by_validator.items():
        if not raw_items:
            checks.append(
                EvidenceCheckItem(
                    step="ledger_chain_verification",
                    category="cryptographically_verified",
                    passed=False,
                    status="FAILED",
                    detail=f"Validator {vid} returned empty block chain.",
                )
            )
            return _AuditedClusterChains("FAILED", genesis, {}, {}, checks)
        try:
            prev_hash: str | None = None
            node_hashes: dict[int, str] = {}
            node_bundles: dict[int, CommittedLedgerBlock] = {}
            for idx, item in enumerate(raw_items):
                blk = LedgerBlock.from_dict(item["block"])
                if blk.height != idx or blk.block_version != BLOCK_VERSION or blk.chain_id != genesis.chain_id:
                    raise LedgerValidationError(
                        f"Chain gap or unsupported block metadata on {vid} at index {idx}."
                    )
                if idx == 0:
                    if blk.block_hash != genesis.genesis_block_hash:
                        raise LedgerValidationError(f"Genesis block hash mismatch on {vid}.")
                    prev_hash = blk.block_hash
                    node_hashes[0] = blk.block_hash
                    continue
                if prev_hash is None or blk.previous_block_hash != prev_hash:
                    raise LedgerValidationError(
                        f"Broken previous_block_hash link on {vid} at height {idx}."
                    )
                committed = CommittedLedgerBlock(
                    block=blk,
                    certificate=QuorumCertificate.from_dict(item["certificate"]),
                    events=tuple(
                        SignedProvenanceRecord.from_dict(ev_item)
                        for ev_item in item["events"]
                    ),
                    signed_registry_snapshot=SignedRegistrySnapshot.from_dict(
                        item["signed_registry_snapshot"]
                    ),
                )
                if not verify_quorum_certificate(
                    committed.certificate,
                    block=committed.block,
                    genesis_config=genesis,
                ):
                    raise LedgerValidationError(
                        f"Invalid 3-of-4 validator quorum certificate on {vid} at height {idx}."
                    )
                if not verify_signed_registry_snapshot(committed.signed_registry_snapshot, genesis):
                    raise LedgerValidationError(
                        f"Invalid registry snapshot signature on {vid} at height {idx}."
                    )
                prev_hash = blk.block_hash
                node_hashes[blk.height] = blk.block_hash
                node_bundles[blk.height] = committed

            for h_idx, h_val in node_hashes.items():
                if h_idx in verified_hashes_by_height and verified_hashes_by_height[h_idx] != h_val:
                    checks.append(
                        EvidenceCheckItem(
                            step="ledger_consensus_consistency",
                            category="cryptographically_verified",
                            passed=False,
                            status="FAILED",
                            detail=f"Validator {vid} disagrees on block_hash at height {h_idx}.",
                        )
                    )
                    return _AuditedClusterChains("FAILED", genesis, {}, {}, checks)
                verified_hashes_by_height[h_idx] = h_val

            for h_idx, committed_bundle in node_bundles.items():
                bundles_by_height.setdefault(h_idx, committed_bundle)
                agreeing_validators_by_height.setdefault(h_idx, []).append(vid)
        except (KeyError, TypeError, ValueError, LedgerValidationError, ProvenanceValidationError) as exc:
            checks.append(
                EvidenceCheckItem(
                    step="ledger_independent_chain_audit",
                    category="cryptographically_verified",
                    passed=False,
                    status="FAILED",
                    detail=f"Independent ledger audit failed on {vid}: {exc}",
                )
            )
            return _AuditedClusterChains("FAILED", genesis, {}, {}, checks)

    return _AuditedClusterChains(
        status="VERIFIED",
        genesis=genesis,
        bundles_by_height=bundles_by_height,
        agreeing_validators_by_height=agreeing_validators_by_height,
        checks=[],
    )


def _scan_cluster_for_watermark(
    audit: _AuditedClusterChains,
    watermark_id: str,
) -> list[tuple[CommittedLedgerBlock, SignedProvenanceRecord]]:
    """Scan audited quorum-backed ledger blocks for events matching watermark_id."""
    if audit.genesis is None:
        return []
    target_wm = watermark_id.lower()
    matches: list[tuple[CommittedLedgerBlock, SignedProvenanceRecord]] = []
    for height in sorted(audit.bundles_by_height):
        if len(audit.agreeing_validators_by_height.get(height, [])) < audit.genesis.quorum_threshold:
            continue
        bundle = audit.bundles_by_height[height]
        for ev_record in bundle.events:
            if ev_record.event.watermark_id.lower() == target_wm:
                matches.append((bundle, ev_record))
    return matches


def _verify_recipient_signature_and_registry(
    db: Session,
    signed_record: SignedProvenanceRecord,
    *,
    snapshot: TrustedRegistrySnapshot | None = None,
) -> tuple[str | None, bool]:
    """Verify ML-DSA-65 signature and registry bindings from SQLite or signed snapshot."""
    ev = signed_record.event
    recipient = db.scalar(select(Recipient).where(Recipient.id == ev.recipient_id))
    document = db.scalar(select(Document).where(Document.id == ev.document_id))
    distribution = db.scalar(
        select(DocumentDistribution).where(
            DocumentDistribution.document_id == ev.document_id,
            DocumentDistribution.recipient_id == ev.recipient_id,
        )
    )

    used_snapshot_fallback = False
    snap_recipient = snapshot.get_recipient(ev.recipient_id) if snapshot is not None else None
    snap_document = snapshot.get_document(ev.document_id) if snapshot is not None else None
    snap_distribution = (
        snapshot.get_distribution(ev.document_id, ev.recipient_id)
        if snapshot is not None
        else None
    )

    if recipient is not None:
        dsa_algorithm = recipient.dsa_algorithm
        dsa_public_key = recipient.dsa_public_key
        dsa_fingerprint = recipient.dsa_key_fingerprint
    elif snap_recipient is not None:
        used_snapshot_fallback = True
        dsa_algorithm = snap_recipient.dsa_algorithm
        dsa_public_key = snap_recipient.dsa_public_key_bytes
        dsa_fingerprint = snap_recipient.dsa_key_fingerprint
    else:
        return f"Registered recipient {ev.recipient_id} not found.", False

    if document is not None:
        doc_sha256 = document.original_sha256
        doc_enc_alg = document.encryption_algorithm
    elif snap_document is not None:
        used_snapshot_fallback = True
        doc_sha256 = snap_document.original_sha256
        doc_enc_alg = snap_document.encryption_algorithm
    else:
        return f"Registered document {ev.document_id} not found.", used_snapshot_fallback

    if distribution is not None:
        dist_kem_alg = distribution.kem_algorithm
        dist_hkdf_alg = distribution.hkdf_algorithm
    elif snap_distribution is not None:
        used_snapshot_fallback = True
        dist_kem_alg = snap_distribution.kem_algorithm
        dist_hkdf_alg = snap_distribution.hkdf_algorithm
    else:
        return (
            f"No distribution record authorizes recipient {ev.recipient_id} for document {ev.document_id}.",
            used_snapshot_fallback,
        )

    if dsa_algorithm != SIGNATURE_ALGORITHM or ev.signature_algorithm != SIGNATURE_ALGORITHM:
        return "Unsupported signature algorithm (expected ML-DSA-65).", used_snapshot_fallback
    if (
        public_key_fingerprint(dsa_public_key) != dsa_fingerprint
        or dsa_fingerprint != ev.key_fingerprint
    ):
        return "Recipient ML-DSA-65 public-key fingerprint mismatch.", used_snapshot_fallback
    if (
        doc_sha256 != ev.original_sha256
        or doc_enc_alg != ev.encryption_algorithm
        or dist_kem_alg != ev.kem_algorithm
        or dist_hkdf_alg != ev.kdf_algorithm
    ):
        return (
            "Document hash or cryptographic parameters mismatch distribution record.",
            used_snapshot_fallback,
        )
    if not verify_signed_provenance_record(
        signed_record,
        dsa_public_key=dsa_public_key,
        expected_fingerprint=dsa_fingerprint,
    ):
        return (
            "ML-DSA-65 signature over canonical provenance bytes failed verification.",
            used_snapshot_fallback,
        )
    return None, used_snapshot_fallback


def _verify_event_ledger_inclusion(
    *,
    signed_record: SignedProvenanceRecord,
    row: ProvenanceEventRecord | None,
    settings: Settings,
    client_factory: ClientFactory | None = None,
    audit: _AuditedClusterChains | None = None,
    recovered_block_height: int | None = None,
    recovered_block_hash: str | None = None,
) -> tuple[
    LedgerInclusionStatus,
    ChainVerificationStatus,
    dict[str, Any] | None,
    list[EvidenceCheckItem],
    str | None,
]:
    """Independently verify ledger block inclusion, 3-of-4 certificate, and genesis chain continuity."""
    checks: list[EvidenceCheckItem] = []

    if (
        row is not None
        and row.ledger_status in {"pending_ledger", "proposed", "ledger_error", "rejected"}
        and row.anchored_block_height is None
    ):
        checks.append(
            EvidenceCheckItem(
                step="ledger_inclusion",
                category="observed",
                passed=False,
                status="NOT_ANCHORED",
                detail=(
                    f"Matched provenance event {row.event_id} currently has status "
                    f"{row.ledger_status!r} and has not been anchored into a ledger block yet."
                ),
            )
        )
        return "NOT_ANCHORED", "NOT_CHECKED", None, checks, None

    if audit is None:
        audit = _load_and_audit_cluster_chains(settings=settings, client_factory=client_factory)

    if audit.status != "VERIFIED" or audit.genesis is None:
        inclusion_status: LedgerInclusionStatus = (
            "INVALID" if audit.status == "FAILED" else "UNAVAILABLE"
        )
        return inclusion_status, audit.status, None, [*checks, *audit.checks], None

    genesis = audit.genesis
    target_height = row.anchored_block_height if row is not None else recovered_block_height
    if target_height is None or target_height < 1:
        checks.append(
            EvidenceCheckItem(
                step="ledger_inclusion",
                category="cryptographically_verified",
                passed=False,
                status="INVALID",
                detail="Database marked event anchored without a valid anchored_block_height >= 1.",
            )
        )
        return "INVALID", "VERIFIED", None, checks, None

    verified_target_bundle = audit.bundles_by_height.get(target_height)
    agreeing_validators = audit.agreeing_validators_by_height.get(target_height, [])
    if verified_target_bundle is None or len(agreeing_validators) < genesis.quorum_threshold:
        checks.append(
            EvidenceCheckItem(
                step="ledger_block_presence",
                category="cryptographically_verified",
                passed=False,
                status="INVALID",
                detail=(
                    f"Target block height {target_height} verified on only "
                    f"{len(agreeing_validators)} reachable validators (need >= {genesis.quorum_threshold})."
                ),
            )
        )
        return "INVALID", "FAILED", None, checks, None
    blk = verified_target_bundle.block
    cert = verified_target_bundle.certificate

    if row is not None and row.anchored_block_hash is not None and blk.block_hash != row.anchored_block_hash:
        checks.append(
            EvidenceCheckItem(
                step="backend_anchor_hash_match",
                category="cryptographically_verified",
                passed=False,
                status="INVALID",
                detail="Backend anchored_block_hash does not match verified ledger block hash.",
            )
        )
        return "INVALID", "FAILED", None, checks, None

    if recovered_block_hash is not None and blk.block_hash != recovered_block_hash:
        checks.append(
            EvidenceCheckItem(
                step="ledger_block_hash_match",
                category="cryptographically_verified",
                passed=False,
                status="INVALID",
                detail="Recovered block_hash disagrees with verified ledger block hash.",
            )
        )
        return "INVALID", "FAILED", None, checks, None

    ev_id = signed_record.event.event_id
    ev_hash = signed_record.event_hash_hex()
    if ev_id not in blk.event_ids:
        checks.append(
            EvidenceCheckItem(
                step="ledger_event_inclusion",
                category="cryptographically_verified",
                passed=False,
                status="INVALID",
                detail=f"Event ID {ev_id} is not present in block height {blk.height}.",
            )
        )
        return "INVALID", "VERIFIED", None, checks, None

    idx = blk.event_ids.index(ev_id)
    if blk.event_hashes[idx] != ev_hash or verified_target_bundle.events[idx].event_hash_hex() != ev_hash:
        checks.append(
            EvidenceCheckItem(
                step="ledger_event_hash_commitment",
                category="cryptographically_verified",
                passed=False,
                status="INVALID",
                detail="Committed block event hash does not match canonical provenance event hash.",
            )
        )
        return "INVALID", "VERIFIED", None, checks, None

    try:
        validate_provenance_event_against_registry(
            signed_record,
            verified_target_bundle.signed_registry_snapshot.snapshot,
        )
    except LedgerValidationError as exc:
        checks.append(
            EvidenceCheckItem(
                step="ledger_snapshot_registry_check",
                category="cryptographically_verified",
                passed=False,
                status="INVALID",
                detail=f"Committed registry snapshot validation failed: {exc}",
            )
        )
        return "INVALID", "VERIFIED", None, checks, None

    cert_summary = {
        "chain_id": blk.chain_id,
        "block_version": blk.block_version,
        "block_height": blk.height,
        "block_hash": blk.block_hash,
        "previous_block_hash": blk.previous_block_hash,
        "block_timestamp": blk.block_timestamp,
        "merkle_root": blk.merkle_root,
        "registry_snapshot_hash": blk.registry_snapshot_hash,
        "threshold": cert.threshold,
        "quorum_signature_count": len(cert.signatures),
        "validator_ids": [v.validator_id for v in cert.signatures],
        "validator_fingerprints": [v.key_fingerprint for v in cert.signatures],
        "agreeing_reachable_validators": agreeing_validators,
    }
    checks.extend(
        [
            EvidenceCheckItem(
                step="ledger_event_inclusion",
                category="cryptographically_verified",
                passed=True,
                status="VERIFIED",
                detail=(
                    f"Event {ev_id} (hash {ev_hash[:16]}...) committed inside Merkle root "
                    f"{blk.merkle_root[:16]}... at height {blk.height}."
                ),
            ),
            EvidenceCheckItem(
                step="ledger_quorum_certificate",
                category="cryptographically_verified",
                passed=True,
                status="VERIFIED",
                detail=(
                    f"Verified {len(cert.signatures)}-of-{genesis.validator_count} ML-DSA-65 "
                    f"validator signatures ({', '.join(v.validator_id for v in cert.signatures)})."
                ),
            ),
            EvidenceCheckItem(
                step="ledger_chain_verification",
                category="cryptographically_verified",
                passed=True,
                status="VERIFIED",
                detail=(
                    f"Full hash chain verified from genesis {genesis.genesis_block_hash[:16]}... "
                    f"across {len(agreeing_validators)} reachable validators."
                ),
            ),
        ]
    )
    return "VERIFIED", "VERIFIED", cert_summary, checks, blk.block_hash


def _build_trust_posture(settings: Settings | None) -> dict[str, Any]:
    """Summarize deployment key-isolation, transport mTLS, and clock trust boundaries."""
    if settings is None:
        return {
            "deployment_mode": "offline",
            "deployment_profile": "local_demo",
            "registry_key_isolation": "co_located_local_storage",
            "validator_transport": "loopback_http",
            "timestamp_source": "investigator_backend_utc_clock_untrusted",
            "external_tsa_present": False,
            "report_signing": "backend_sha256_only_not_validator_signed",
        }

    default_storage_root = (REPO_ROOT / "storage").resolve()
    try:
        resolved_auth = settings.registry_authority_dir.resolve()
        is_co_located = resolved_auth.is_relative_to(default_storage_root)
    except OSError:
        is_co_located = True

    if settings.registry_authority_signing_hook:
        key_isolation = "external_signing_hook"
    elif not is_co_located:
        key_isolation = "isolated_offline_path"
    else:
        key_isolation = "co_located_local_storage"

    return {
        "deployment_mode": settings.mode,
        "deployment_profile": settings.deployment_profile,
        "registry_key_isolation": key_isolation,
        "validator_transport": "mtls_enforced" if settings.validator_mtls_enabled else "loopback_http",
        "timestamp_source": "investigator_backend_utc_clock_untrusted",
        "external_tsa_present": False,
        "clock_trust_note": (
            settings.clock_trust_note
            or "Report and block timestamps reflect local backend/validator UTC system clocks without external TSA notarization."
        ),
        "report_signing": "backend_sha256_only_not_validator_signed",
    }


def _finalize_and_persist_report(
    db: Session,
    *,
    settings: Settings | None = None,
    uploaded_file_sha256: str,
    uploaded_file_size_bytes: int,
    extraction_status: str,
    watermark_id: str | None = None,
    watermark_version: int | None = None,
    extraction_confidence: float | None = None,
    bit_agreement_ratio: float | None = None,
    ecc_corrected_bits: int | None = None,
    pages_analyzed: int | None = None,
    event_id: str | None = None,
    document_id: str | None = None,
    recipient_id: str | None = None,
    recipient_key_fingerprint: str | None = None,
    session_id: str | None = None,
    original_sha256: str | None = None,
    watermarked_sha256: str | None = None,
    provenance_event_timestamp: str | None = None,
    provenance_signature_status: ProvenanceSignatureStatus = "NOT_CHECKED",
    ledger_inclusion_status: LedgerInclusionStatus = "NOT_CHECKED",
    block_height: int | None = None,
    block_hash: str | None = None,
    merkle_root: str | None = None,
    quorum_signature_count: int | None = None,
    validator_ids: list[str] | None = None,
    chain_verification_status: ChainVerificationStatus = "NOT_CHECKED",
    overall_attribution_status: OverallAttributionStatus,
    summary: str,
    evidence_chain: list[str],
    evidence_checks: list[EvidenceCheckItem],
    provenance_record_summary: dict[str, Any] | None = None,
    ledger_certificate_summary: dict[str, Any] | None = None,
) -> ForensicAttributionReport:
    report_id = str(uuid.uuid4())
    created_at = normalize_utc_timestamp()
    observed = [item for item in evidence_checks if item.category == "observed"]
    crypto_verified = [
        item for item in evidence_checks if item.category == "cryptographically_verified"
    ]

    draft_dict: dict[str, Any] = {
        "report_id": report_id,
        "report_version": ATTRIBUTION_REPORT_VERSION,
        "created_at": created_at,
        "timestamp_source": "investigator_backend_utc_clock_untrusted",
        "uploaded_file_sha256": uploaded_file_sha256,
        "uploaded_file_size_bytes": uploaded_file_size_bytes,
        "extraction_status": extraction_status,
        "watermark_id": watermark_id,
        "watermark_version": watermark_version,
        "extraction_confidence": extraction_confidence,
        "bit_agreement_ratio": bit_agreement_ratio,
        "ecc_corrected_bits": ecc_corrected_bits,
        "pages_analyzed": pages_analyzed,
        "event_id": event_id,
        "document_id": document_id,
        "recipient_id": recipient_id,
        "recipient_key_fingerprint": recipient_key_fingerprint,
        "session_id": session_id,
        "original_sha256": original_sha256,
        "watermarked_sha256": watermarked_sha256,
        "provenance_event_timestamp": provenance_event_timestamp,
        "provenance_signature_status": provenance_signature_status,
        "ledger_inclusion_status": ledger_inclusion_status,
        "block_height": block_height,
        "block_hash": block_hash,
        "merkle_root": merkle_root,
        "quorum_signature_count": quorum_signature_count,
        "validator_ids": list(validator_ids or []),
        "chain_verification_status": chain_verification_status,
        "overall_attribution_status": overall_attribution_status,
        "summary": summary,
        "evidence_chain": evidence_chain,
        "observed_evidence": [item.model_dump() for item in observed],
        "cryptographically_verified_evidence": [item.model_dump() for item in crypto_verified],
        "evidence_checks": [item.model_dump() for item in evidence_checks],
        "limitations": list(FORENSIC_LIMITATIONS),
        "provenance_record_summary": provenance_record_summary,
        "ledger_certificate_summary": ledger_certificate_summary,
        "trust_posture": _build_trust_posture(settings),
    }
    report_hash = compute_attribution_report_hash(draft_dict)
    draft_dict["report_hash"] = report_hash
    report = ForensicAttributionReport.model_validate(draft_dict)

    db_row = InvestigationReport(
        report_id=report.report_id,
        report_version=report.report_version,
        created_at=report.created_at,
        uploaded_file_sha256=report.uploaded_file_sha256,
        uploaded_file_size_bytes=report.uploaded_file_size_bytes,
        overall_attribution_status=report.overall_attribution_status,
        extraction_status=report.extraction_status,
        watermark_id=report.watermark_id,
        event_id=report.event_id,
        document_id=report.document_id,
        recipient_id=report.recipient_id,
        block_height=report.block_height,
        report_hash=report.report_hash,
        report_json=json.dumps(report.model_dump(), sort_keys=True),
    )
    db.add(db_row)
    db.commit()
    return report


def attribute_pdf_bytes(
    db: Session,
    settings: Settings,
    *,
    pdf_bytes: bytes,
    client_factory: ClientFactory | None = None,
) -> ForensicAttributionReport:
    """Execute the complete forensic attribution pipeline over validated PDF bytes."""
    file_sha256 = hash_document_bytes(pdf_bytes)
    file_size = len(pdf_bytes)
    max_pdf_bytes = min(settings.max_upload_bytes, DEFAULT_MAX_PDF_BYTES)

    try:
        extraction: WatermarkExtractionResult = extract_watermark_bytes(
            pdf_bytes,
            max_pdf_bytes=max_pdf_bytes,
            max_pages=DEFAULT_MAX_PAGES,
            max_page_pixels=DEFAULT_MAX_PAGE_PIXELS,
            allow_legacy_v1=True,
        )
    except InvalidPDFError as exc:
        raise VeritasAPIError(
            str(exc),
            code="INVALID_PDF_FILE",
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        ) from exc
    except ResourceLimitError as exc:
        raise VeritasAPIError(
            str(exc),
            code="PDF_RESOURCE_LIMIT",
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        ) from exc
    except WatermarkExtractError as exc:
        raise VeritasAPIError(
            str(exc),
            code="WATERMARK_EXTRACTION_ERROR",
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        ) from exc
    finally:
        # Never keep raw suspected leaked PDF bytes referenced beyond extraction.
        pdf_bytes = b""

    checks: list[EvidenceCheckItem] = []
    evidence_chain: list[str] = [f"Leaked PDF (SHA-256 {file_sha256[:16]}...)"]

    if extraction.status != "EXTRACTED" or not extraction.watermark_id_hex:
        status_map: dict[str, OverallAttributionStatus] = {
            "NOT_FOUND": "WATERMARK_NOT_FOUND",
            "CORRUPTED": "WATERMARK_CORRUPTED",
            "AUTH_FAILED": "WATERMARK_CORRUPTED",
            "UNSUPPORTED_VERSION": "UNSUPPORTED_WATERMARK_VERSION",
        }
        overall = status_map.get(extraction.status, "WATERMARK_CORRUPTED")
        checks.append(
            EvidenceCheckItem(
                step="watermark_extraction",
                category="observed",
                passed=False,
                status=extraction.status,
                detail=extraction.message,
            )
        )
        return _finalize_and_persist_report(
            db,
            settings=settings,
            uploaded_file_sha256=file_sha256,
            uploaded_file_size_bytes=file_size,
            extraction_status=extraction.status,
            watermark_id=None,
            watermark_version=extraction.payload_version,
            extraction_confidence=extraction.confidence,
            bit_agreement_ratio=extraction.bit_agreement_ratio,
            ecc_corrected_bits=extraction.ecc_corrected_bits,
            pages_analyzed=extraction.pages_analyzed,
            overall_attribution_status=overall,
            summary=f"Watermark extraction did not yield a valid session ID ({extraction.status}): {extraction.message}",
            evidence_chain=[*evidence_chain, f"Extraction: {extraction.status}"],
            evidence_checks=checks,
        )

    wm_id = extraction.watermark_id_hex
    wm_ver = extraction.payload_version
    evidence_chain.append(f"Extracted Watermark ID ({wm_id}, v{wm_ver})")
    checks.append(
        EvidenceCheckItem(
            step="watermark_extraction",
            category="observed",
            passed=True,
            status=extraction.status,
            detail=(
                f"Extracted unkeyed session identifier {wm_id} (v{wm_ver}, "
                f"confidence={extraction.confidence:.4f}, bit_agreement={extraction.bit_agreement_ratio:.4f})."
            ),
        )
    )

    matching_rows = db.scalars(
        select(ProvenanceEventRecord).where(ProvenanceEventRecord.watermark_id == wm_id.lower())
    ).all()

    if len(matching_rows) > 1:
        checks.append(
            EvidenceCheckItem(
                step="provenance_lookup",
                category="observed",
                passed=False,
                status="AMBIGUOUS",
                detail=f"Integrity anomaly: {len(matching_rows)} provenance records matched watermark_id {wm_id}.",
            )
        )
        return _finalize_and_persist_report(
            db,
            settings=settings,
            uploaded_file_sha256=file_sha256,
            uploaded_file_size_bytes=file_size,
            extraction_status=extraction.status,
            watermark_id=wm_id,
            watermark_version=wm_ver,
            extraction_confidence=extraction.confidence,
            bit_agreement_ratio=extraction.bit_agreement_ratio,
            ecc_corrected_bits=extraction.ecc_corrected_bits,
            pages_analyzed=extraction.pages_analyzed,
            overall_attribution_status="AMBIGUOUS_MATCH",
            summary=f"Ambiguous forensic match: {len(matching_rows)} conflicting provenance events share watermark_id {wm_id}.",
            evidence_chain=[*evidence_chain, f"Provenance Lookup: AMBIGUOUS ({len(matching_rows)} rows)"],
            evidence_checks=checks,
        )

    row: ProvenanceEventRecord | None = None
    cluster_audit: _AuditedClusterChains | None = None
    recovered_bundle: CommittedLedgerBlock | None = None
    recovered_block_height: int | None = None
    recovered_block_hash: str | None = None

    if len(matching_rows) == 1:
        row = matching_rows[0]
        evidence_chain.append(f"Signed Provenance Event ({row.event_id})")

        # Re-parse canonical signed provenance event and check watermark version/ID binding
        try:
            signed_record = SignedProvenanceRecord.from_dict(
                {
                    "event": json.loads(row.canonical_event_json),
                    "signature_algorithm": row.signature_algorithm,
                    "key_fingerprint": row.key_fingerprint,
                    "signature_b64": row.signature_b64,
                    "domain": row.signature_domain,
                }
            )
            canonical_hash = signed_record.event_hash_hex()
        except (TypeError, ValueError, ProvenanceValidationError) as exc:
            checks.append(
                EvidenceCheckItem(
                    step="provenance_canonical_validation",
                    category="cryptographically_verified",
                    passed=False,
                    status="INVALID",
                    detail=f"Matched provenance event failed canonical schema validation: {exc}",
                )
            )
            return _finalize_and_persist_report(
                db,
                settings=settings,
                uploaded_file_sha256=file_sha256,
                uploaded_file_size_bytes=file_size,
                extraction_status=extraction.status,
                watermark_id=wm_id,
                watermark_version=wm_ver,
                extraction_confidence=extraction.confidence,
                bit_agreement_ratio=extraction.bit_agreement_ratio,
                ecc_corrected_bits=extraction.ecc_corrected_bits,
                pages_analyzed=extraction.pages_analyzed,
                event_id=row.event_id,
                provenance_signature_status="INVALID",
                overall_attribution_status="PROVENANCE_SIGNATURE_INVALID",
                summary=f"Matched event {row.event_id} failed canonical provenance schema validation.",
                evidence_chain=[*evidence_chain, "Schema Validation: FAILED"],
                evidence_checks=checks,
            )
    else:
        # Ledger-first fallback: SQLite had no row (e.g. DB cleared/rebuilt); scan committed validator blocks.
        cluster_audit = _load_and_audit_cluster_chains(
            settings=settings,
            client_factory=client_factory,
        )
        if cluster_audit.status == "FAILED":
            checks.append(
                EvidenceCheckItem(
                    step="provenance_lookup",
                    category="observed",
                    passed=False,
                    status="NOT_FOUND",
                    detail=(
                        f"No SQLite row matched watermark_id {wm_id}; validator fallback scan aborted "
                        "due to ledger verification failure."
                    ),
                )
            )
            checks.extend(cluster_audit.checks)
            return _finalize_and_persist_report(
                db,
                settings=settings,
                uploaded_file_sha256=file_sha256,
                uploaded_file_size_bytes=file_size,
                extraction_status=extraction.status,
                watermark_id=wm_id,
                watermark_version=wm_ver,
                extraction_confidence=extraction.confidence,
                bit_agreement_ratio=extraction.bit_agreement_ratio,
                ecc_corrected_bits=extraction.ecc_corrected_bits,
                pages_analyzed=extraction.pages_analyzed,
                ledger_inclusion_status="INVALID",
                chain_verification_status="FAILED",
                overall_attribution_status="LEDGER_VERIFICATION_FAILED",
                summary=(
                    f"Watermark ID {wm_id} matched no local SQLite event and validator cluster audit failed."
                ),
                evidence_chain=[*evidence_chain, "Ledger Fallback Verification: FAILED"],
                evidence_checks=checks,
            )

        if cluster_audit.status == "UNAVAILABLE":
            checks.append(
                EvidenceCheckItem(
                    step="provenance_lookup",
                    category="assumption_boundary",
                    passed=False,
                    status="UNAVAILABLE",
                    detail=(
                        f"No SQLite row matched watermark_id {wm_id} and fewer than quorum "
                        "verified validators were reachable to scan committed ledger blocks."
                    ),
                )
            )
            checks.extend(cluster_audit.checks)
            return _finalize_and_persist_report(
                db,
                settings=settings,
                uploaded_file_sha256=file_sha256,
                uploaded_file_size_bytes=file_size,
                extraction_status=extraction.status,
                watermark_id=wm_id,
                watermark_version=wm_ver,
                extraction_confidence=extraction.confidence,
                bit_agreement_ratio=extraction.bit_agreement_ratio,
                ecc_corrected_bits=extraction.ecc_corrected_bits,
                pages_analyzed=extraction.pages_analyzed,
                ledger_inclusion_status="UNAVAILABLE",
                chain_verification_status="UNAVAILABLE",
                overall_attribution_status="LEDGER_UNAVAILABLE",
                summary=(
                    f"Watermark ID {wm_id} matched no local SQLite event and quorum validators are unavailable."
                ),
                evidence_chain=[*evidence_chain, "Ledger Fallback Scan: UNAVAILABLE"],
                evidence_checks=checks,
            )

        ledger_matches = _scan_cluster_for_watermark(cluster_audit, wm_id)
        if len(ledger_matches) == 0:
            checks.append(
                EvidenceCheckItem(
                    step="provenance_lookup",
                    category="observed",
                    passed=False,
                    status="NOT_FOUND",
                    detail=(
                        f"No stored SQLite event or committed ledger block matched watermark_id {wm_id} "
                        f"across {len(cluster_audit.bundles_by_height)} verified block(s)."
                    ),
                )
            )
            return _finalize_and_persist_report(
                db,
                settings=settings,
                uploaded_file_sha256=file_sha256,
                uploaded_file_size_bytes=file_size,
                extraction_status=extraction.status,
                watermark_id=wm_id,
                watermark_version=wm_ver,
                extraction_confidence=extraction.confidence,
                bit_agreement_ratio=extraction.bit_agreement_ratio,
                ecc_corrected_bits=extraction.ecc_corrected_bits,
                pages_analyzed=extraction.pages_analyzed,
                overall_attribution_status="WATERMARK_FOUND_NO_EVENT",
                summary=f"Watermark ID {wm_id} was extracted, but no matching signed provenance record exists in SQLite or the ledger.",
                evidence_chain=[*evidence_chain, "Provenance Lookup: 0 matches (SQLite + Ledger)"],
                evidence_checks=checks,
            )

        if len(ledger_matches) > 1:
            checks.append(
                EvidenceCheckItem(
                    step="provenance_lookup",
                    category="observed",
                    passed=False,
                    status="AMBIGUOUS",
                    detail=(
                        f"Integrity anomaly: {len(ledger_matches)} committed ledger provenance records "
                        f"matched watermark_id {wm_id}."
                    ),
                )
            )
            return _finalize_and_persist_report(
                db,
                settings=settings,
                uploaded_file_sha256=file_sha256,
                uploaded_file_size_bytes=file_size,
                extraction_status=extraction.status,
                watermark_id=wm_id,
                watermark_version=wm_ver,
                extraction_confidence=extraction.confidence,
                bit_agreement_ratio=extraction.bit_agreement_ratio,
                ecc_corrected_bits=extraction.ecc_corrected_bits,
                pages_analyzed=extraction.pages_analyzed,
                overall_attribution_status="AMBIGUOUS_MATCH",
                summary=(
                    f"Ambiguous forensic match: {len(ledger_matches)} conflicting ledger provenance events "
                    f"share watermark_id {wm_id}."
                ),
                evidence_chain=[*evidence_chain, f"Ledger Provenance Lookup: AMBIGUOUS ({len(ledger_matches)} events)"],
                evidence_checks=checks,
            )

        recovered_bundle, signed_record = ledger_matches[0]
        canonical_hash = signed_record.event_hash_hex()
        recovered_block_height = recovered_bundle.block.height
        recovered_block_hash = recovered_bundle.block.block_hash
        evidence_chain.append(
            f"Ledger-Recovered Provenance Event ({signed_record.event.event_id}, height {recovered_block_height})"
        )
        checks.append(
            EvidenceCheckItem(
                step="provenance_lookup",
                category="cryptographically_verified",
                passed=True,
                status="RECOVERED_FROM_LEDGER",
                detail=(
                    f"No SQLite row existed for watermark_id {wm_id}; recovered committed provenance event "
                    f"{signed_record.event.event_id} directly from verified ledger block height "
                    f"{recovered_block_height}."
                ),
            )
        )

    ev = signed_record.event
    prov_summary = {
        "event_id": ev.event_id,
        "schema_version": ev.schema_version,
        "document_id": ev.document_id,
        "recipient_id": ev.recipient_id,
        "session_id": ev.session_id,
        "watermark_id": ev.watermark_id,
        "watermark_version": ev.watermark_version,
        "original_sha256": ev.original_sha256,
        "watermarked_sha256": ev.watermarked_sha256,
        "signature_algorithm": ev.signature_algorithm,
        "key_fingerprint": ev.key_fingerprint,
        "signature_domain": signed_record.domain,
        "canonical_event_hash": canonical_hash,
        "event_timestamp": ev.event_timestamp,
    }

    if (
        (row is not None and (canonical_hash != row.canonical_event_hash or ev.event_id != row.event_id))
        or ev.watermark_id != wm_id
        or ev.watermark_version != wm_ver
    ):
        checks.append(
            EvidenceCheckItem(
                step="provenance_payload_consistency",
                category="cryptographically_verified",
                passed=False,
                status="INVALID",
                detail="Event hash, watermark ID, or watermark version disagrees with canonical provenance record.",
            )
        )
        return _finalize_and_persist_report(
            db,
            settings=settings,
            uploaded_file_sha256=file_sha256,
            uploaded_file_size_bytes=file_size,
            extraction_status=extraction.status,
            watermark_id=wm_id,
            watermark_version=wm_ver,
            extraction_confidence=extraction.confidence,
            bit_agreement_ratio=extraction.bit_agreement_ratio,
            ecc_corrected_bits=extraction.ecc_corrected_bits,
            pages_analyzed=extraction.pages_analyzed,
            event_id=ev.event_id,
            document_id=ev.document_id,
            recipient_id=ev.recipient_id,
            recipient_key_fingerprint=ev.key_fingerprint,
            session_id=ev.session_id,
            original_sha256=ev.original_sha256,
            watermarked_sha256=ev.watermarked_sha256,
            provenance_event_timestamp=ev.event_timestamp,
            provenance_signature_status="INVALID",
            overall_attribution_status="PROVENANCE_SIGNATURE_INVALID",
            summary=f"Provenance event {ev.event_id} failed payload or watermark version binding verification.",
            evidence_chain=[*evidence_chain, "Payload Consistency: FAILED"],
            evidence_checks=checks,
            provenance_record_summary=prov_summary,
        )

    # Independent Recipient ML-DSA-65 & Registry Binding Verification
    snapshot_for_binding = (
        recovered_bundle.signed_registry_snapshot.snapshot
        if recovered_bundle is not None
        else None
    )
    sig_failure_reason, used_snapshot_fallback = _verify_recipient_signature_and_registry(
        db,
        signed_record,
        snapshot=snapshot_for_binding,
    )

    if sig_failure_reason is not None:
        checks.append(
            EvidenceCheckItem(
                step="recipient_signature_verification",
                category="cryptographically_verified",
                passed=False,
                status="INVALID",
                detail=sig_failure_reason,
            )
        )
        return _finalize_and_persist_report(
            db,
            settings=settings,
            uploaded_file_sha256=file_sha256,
            uploaded_file_size_bytes=file_size,
            extraction_status=extraction.status,
            watermark_id=wm_id,
            watermark_version=wm_ver,
            extraction_confidence=extraction.confidence,
            bit_agreement_ratio=extraction.bit_agreement_ratio,
            ecc_corrected_bits=extraction.ecc_corrected_bits,
            pages_analyzed=extraction.pages_analyzed,
            event_id=ev.event_id,
            document_id=ev.document_id,
            recipient_id=ev.recipient_id,
            recipient_key_fingerprint=ev.key_fingerprint,
            session_id=ev.session_id,
            original_sha256=ev.original_sha256,
            watermarked_sha256=ev.watermarked_sha256,
            provenance_event_timestamp=ev.event_timestamp,
            provenance_signature_status="INVALID",
            overall_attribution_status="PROVENANCE_SIGNATURE_INVALID",
            summary=f"Recipient signature or registry verification failed for event {ev.event_id}: {sig_failure_reason}",
            evidence_chain=[*evidence_chain, "Recipient Public-Key Verification: FAILED"],
            evidence_checks=checks,
            provenance_record_summary=prov_summary,
        )

    binding_source = (
        "committed signed registry snapshot and registered distribution"
        if used_snapshot_fallback
        else "registered recipient key fingerprint and authorized distribution"
    )
    evidence_chain.append(f"Recipient ML-DSA-65 Verified ({ev.key_fingerprint[:16]}...)")
    checks.append(
        EvidenceCheckItem(
            step="recipient_signature_verification",
            category="cryptographically_verified",
            passed=True,
            status="VERIFIED",
            detail=(
                f"Detached ML-DSA-65 signature verified over canonical event bytes using "
                f"{binding_source} ({ev.key_fingerprint[:16]}...)."
            ),
        )
    )

    # Independent Ledger Inclusion, Quorum Certificate & Full Chain Verification
    inclusion_status, chain_status, cert_summary, ledger_checks, verified_block_hash = (
        _verify_event_ledger_inclusion(
            signed_record=signed_record,
            row=row,
            settings=settings,
            client_factory=client_factory,
            audit=cluster_audit,
            recovered_block_height=recovered_block_height,
            recovered_block_hash=recovered_block_hash,
        )
    )
    checks.extend(ledger_checks)
    resolved_block_height = (
        row.anchored_block_height if row is not None else recovered_block_height
    )

    if inclusion_status == "NOT_ANCHORED":
        return _finalize_and_persist_report(
            db,
            settings=settings,
            uploaded_file_sha256=file_sha256,
            uploaded_file_size_bytes=file_size,
            extraction_status=extraction.status,
            watermark_id=wm_id,
            watermark_version=wm_ver,
            extraction_confidence=extraction.confidence,
            bit_agreement_ratio=extraction.bit_agreement_ratio,
            ecc_corrected_bits=extraction.ecc_corrected_bits,
            pages_analyzed=extraction.pages_analyzed,
            event_id=ev.event_id,
            document_id=ev.document_id,
            recipient_id=ev.recipient_id,
            recipient_key_fingerprint=ev.key_fingerprint,
            session_id=ev.session_id,
            original_sha256=ev.original_sha256,
            watermarked_sha256=ev.watermarked_sha256,
            provenance_event_timestamp=ev.event_timestamp,
            provenance_signature_status="VERIFIED",
            ledger_inclusion_status="NOT_ANCHORED",
            chain_verification_status=chain_status,
            overall_attribution_status="EVENT_NOT_ANCHORED",
            summary=(
                f"Provenance event {ev.event_id} has a valid ML-DSA-65 signature, "
                "but it is not yet anchored in the replicated 4-validator ledger."
            ),
            evidence_chain=[*evidence_chain, "Ledger Block: NOT_ANCHORED"],
            evidence_checks=checks,
            provenance_record_summary=prov_summary,
        )

    if inclusion_status == "UNAVAILABLE":
        return _finalize_and_persist_report(
            db,
            settings=settings,
            uploaded_file_sha256=file_sha256,
            uploaded_file_size_bytes=file_size,
            extraction_status=extraction.status,
            watermark_id=wm_id,
            watermark_version=wm_ver,
            extraction_confidence=extraction.confidence,
            bit_agreement_ratio=extraction.bit_agreement_ratio,
            ecc_corrected_bits=extraction.ecc_corrected_bits,
            pages_analyzed=extraction.pages_analyzed,
            event_id=ev.event_id,
            document_id=ev.document_id,
            recipient_id=ev.recipient_id,
            recipient_key_fingerprint=ev.key_fingerprint,
            session_id=ev.session_id,
            original_sha256=ev.original_sha256,
            watermarked_sha256=ev.watermarked_sha256,
            provenance_event_timestamp=ev.event_timestamp,
            provenance_signature_status="VERIFIED",
            ledger_inclusion_status="UNAVAILABLE",
            block_height=resolved_block_height,
            chain_verification_status=chain_status,
            overall_attribution_status="LEDGER_UNAVAILABLE",
            summary=(
                f"Provenance event {ev.event_id} signature verified, but fewer than 3 validators "
                "were reachable to independently verify ledger inclusion and chain integrity."
            ),
            evidence_chain=[*evidence_chain, "Ledger Verification: UNAVAILABLE"],
            evidence_checks=checks,
            provenance_record_summary=prov_summary,
        )

    if inclusion_status != "VERIFIED" or cert_summary is None:
        return _finalize_and_persist_report(
            db,
            settings=settings,
            uploaded_file_sha256=file_sha256,
            uploaded_file_size_bytes=file_size,
            extraction_status=extraction.status,
            watermark_id=wm_id,
            watermark_version=wm_ver,
            extraction_confidence=extraction.confidence,
            bit_agreement_ratio=extraction.bit_agreement_ratio,
            ecc_corrected_bits=extraction.ecc_corrected_bits,
            pages_analyzed=extraction.pages_analyzed,
            event_id=ev.event_id,
            document_id=ev.document_id,
            recipient_id=ev.recipient_id,
            recipient_key_fingerprint=ev.key_fingerprint,
            session_id=ev.session_id,
            original_sha256=ev.original_sha256,
            watermarked_sha256=ev.watermarked_sha256,
            provenance_event_timestamp=ev.event_timestamp,
            provenance_signature_status="VERIFIED",
            ledger_inclusion_status="INVALID",
            block_height=resolved_block_height,
            chain_verification_status=chain_status,
            overall_attribution_status="LEDGER_VERIFICATION_FAILED",
            summary=(
                f"Provenance event {ev.event_id} failed independent ledger inclusion, "
                "quorum certificate, or chain integrity verification."
            ),
            evidence_chain=[*evidence_chain, "Ledger Verification: FAILED"],
            evidence_checks=checks,
            provenance_record_summary=prov_summary,
        )

    assert verified_block_hash is not None
    evidence_chain.extend(
        [
            f"Ledger Block (height {cert_summary['block_height']}, {verified_block_hash[:16]}...)",
            f"3-of-4 Quorum Certificate ({', '.join(cert_summary['validator_ids'])})",
            "Verified Attribution Result (ATTRIBUTION_VERIFIED)",
        ]
    )
    return _finalize_and_persist_report(
        db,
        settings=settings,
        uploaded_file_sha256=file_sha256,
        uploaded_file_size_bytes=file_size,
        extraction_status=extraction.status,
        watermark_id=wm_id,
        watermark_version=wm_ver,
        extraction_confidence=extraction.confidence,
        bit_agreement_ratio=extraction.bit_agreement_ratio,
        ecc_corrected_bits=extraction.ecc_corrected_bits,
        pages_analyzed=extraction.pages_analyzed,
        event_id=ev.event_id,
        document_id=ev.document_id,
        recipient_id=ev.recipient_id,
        recipient_key_fingerprint=ev.key_fingerprint,
        session_id=ev.session_id,
        original_sha256=ev.original_sha256,
        watermarked_sha256=ev.watermarked_sha256,
        provenance_event_timestamp=ev.event_timestamp,
        provenance_signature_status="VERIFIED",
        ledger_inclusion_status="VERIFIED",
        block_height=int(cert_summary["block_height"]),
        block_hash=verified_block_hash,
        merkle_root=str(cert_summary["merkle_root"]),
        quorum_signature_count=int(cert_summary["quorum_signature_count"]),
        validator_ids=list(cert_summary["validator_ids"]),
        chain_verification_status="VERIFIED",
        overall_attribution_status="ATTRIBUTION_VERIFIED",
        summary=(
            f"Forensic attribution verified: watermark {wm_id} maps to ML-DSA-65 provenance event "
            f"{ev.event_id} (recipient {ev.recipient_id}, document {ev.document_id}) anchored at "
            f"ledger height {cert_summary['block_height']} with {cert_summary['quorum_signature_count']} "
            "validator signatures."
        ),
        evidence_chain=evidence_chain,
        evidence_checks=checks,
        provenance_record_summary=prov_summary,
        ledger_certificate_summary=cert_summary,
    )


def get_investigation_report(db: Session, report_id: UUID) -> ForensicAttributionReport:
    """Retrieve a previously persisted metadata-only attribution report by report UUID."""
    row = db.get(InvestigationReport, str(report_id))
    if row is None:
        raise VeritasAPIError(
            f"Investigation report '{report_id}' not found.",
            code="INVESTIGATION_REPORT_NOT_FOUND",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    raw = json.loads(row.report_json)
    if not verify_attribution_report_hash(raw):
        raise VeritasAPIError(
            f"Investigation report '{report_id}' failed canonical report_hash integrity check.",
            code="INVESTIGATION_REPORT_TAMPERED",
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )
    return ForensicAttributionReport.model_validate(raw)


def get_investigation_evidence(db: Session, report_id: UUID) -> InvestigationEvidenceResponse:
    """Return the cryptographic evidence & limitation breakdown for a stored report."""
    row = db.get(InvestigationReport, str(report_id))
    if row is None:
        raise VeritasAPIError(
            f"Investigation report '{report_id}' not found.",
            code="INVESTIGATION_REPORT_NOT_FOUND",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    raw = json.loads(row.report_json)
    hash_valid = verify_attribution_report_hash(raw)
    report = ForensicAttributionReport.model_validate(raw)
    return InvestigationEvidenceResponse(
        report_id=report.report_id,
        report_version=report.report_version,
        created_at=report.created_at,
        overall_attribution_status=report.overall_attribution_status,
        report_hash=report.report_hash,
        report_hash_valid=hash_valid,
        evidence_chain=report.evidence_chain,
        observed_evidence=report.observed_evidence,
        cryptographically_verified_evidence=report.cryptographically_verified_evidence,
        evidence_checks=report.evidence_checks,
        provenance_record_summary=report.provenance_record_summary,
        ledger_certificate_summary=report.ledger_certificate_summary,
        trust_posture=report.trust_posture,
        limitations=report.limitations,
    )


def list_investigation_reports(
    db: Session,
    settings: Settings,
    *,
    page: int = 1,
    page_size: int = 20,
    status_filter: OverallAttributionStatus | None = None,
) -> InvestigationListResponse:
    """List persisted metadata-only forensic attribution reports without exposing unverified recipient attributions."""
    base_stmt = select(InvestigationReport)
    if status_filter is not None:
        base_stmt = base_stmt.where(InvestigationReport.overall_attribution_status == status_filter)

    total = int(db.scalar(select(func.count()).select_from(base_stmt.subquery())) or 0)
    verified_count = int(
        db.scalar(
            select(func.count())
            .select_from(InvestigationReport)
            .where(InvestigationReport.overall_attribution_status == "ATTRIBUTION_VERIFIED")
        )
        or 0
    )
    all_total = int(db.scalar(select(func.count()).select_from(InvestigationReport)) or 0)
    unverified_count = max(0, all_total - verified_count)

    rows = db.scalars(
        base_stmt.order_by(
            InvestigationReport.created_at.desc(), InvestigationReport.report_id.desc()
        )
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    items = [
        InvestigationSummaryItem(
            report_id=row.report_id,
            report_version=row.report_version,
            created_at=row.created_at,
            uploaded_file_sha256=row.uploaded_file_sha256,
            uploaded_file_size_bytes=row.uploaded_file_size_bytes,
            overall_attribution_status=row.overall_attribution_status,  # type: ignore[arg-type]
            extraction_status=row.extraction_status,
            watermark_id=row.watermark_id,
            event_id=row.event_id,
            document_id=row.document_id,
            recipient_id=(
                row.recipient_id
                if row.overall_attribution_status == "ATTRIBUTION_VERIFIED"
                else None
            ),
            block_height=row.block_height,
            report_hash=row.report_hash,
        )
        for row in rows
    ]
    return InvestigationListResponse(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        verified_count=verified_count,
        unverified_count=unverified_count,
        max_upload_bytes=min(settings.max_upload_bytes, DEFAULT_MAX_PDF_BYTES),
    )


def render_investigation_report_pdf_bytes(
    db: Session,
    report_id: UUID,
) -> tuple[bytes, str]:
    """Render a metadata-only human-readable PDF report in memory after verifying canonical report_hash."""
    report = get_investigation_report(db, report_id)
    doc = pymupdf.open()
    try:
        lines: list[str] = [
            "VERITAS FORENSIC ATTRIBUTION REPORT",
            f"Report ID: {report.report_id}   |   Schema: {report.report_version}",
            f"Generated At (Backend UTC Clock - Not Externally Trusted): {report.created_at}",
            f"Overall Attribution Status: {report.overall_attribution_status}",
            f"Summary: {report.summary}",
            "",
            "--- UPLOADED PDF METADATA (CONTENT NOT RETAINED) ---",
            f"Uploaded File SHA-256: {report.uploaded_file_sha256}",
            f"Uploaded File Size: {report.uploaded_file_size_bytes} bytes",
            "",
            "--- WATERMARK EXTRACTION ---",
            f"Extraction Status: {report.extraction_status}   |   Version: {report.watermark_version}",
            f"Extracted Watermark ID (Unkeyed Session Identifier): {report.watermark_id or 'None'}",
            f"Confidence: {report.extraction_confidence}   |   Bit Agreement: {report.bit_agreement_ratio}",
            "",
            "--- PROVENANCE & SIGNATURE VERIFICATION ---",
            f"Signature Status: {report.provenance_signature_status}",
            f"Event ID: {report.event_id or 'N/A'}",
            f"Document ID: {report.document_id or 'N/A'}   |   Session ID: {report.session_id or 'N/A'}",
            f"Recipient ID (Verified Only): {report.recipient_id if report.overall_attribution_status == 'ATTRIBUTION_VERIFIED' else 'Not Verified / Withheld'}",
            f"Signer Key Fingerprint (ML-DSA-65): {report.recipient_key_fingerprint or 'N/A'}",
            f"Original SHA-256: {report.original_sha256 or 'N/A'}",
            f"Watermarked SHA-256: {report.watermarked_sha256 or 'N/A'}",
            f"Device-Reported Event Timestamp: {report.provenance_event_timestamp or 'N/A'}",
            "",
            "--- LEDGER INCLUSION & 3-OF-4 VALIDATOR PROOF ---",
            f"Ledger Inclusion: {report.ledger_inclusion_status}   |   Chain Audit: {report.chain_verification_status}",
            f"Block Height: {report.block_height if report.block_height is not None else 'N/A'}",
            f"Block Hash: {report.block_hash or 'N/A'}",
            f"Merkle Root: {report.merkle_root or 'N/A'}",
            f"Quorum Signatures: {report.quorum_signature_count if report.quorum_signature_count is not None else 0} / 4 (Threshold 3 of 4)",
            f"Validator IDs: {', '.join(report.validator_ids) if report.validator_ids else 'None'}",
            "",
            "--- EVIDENCE CHAIN ---",
            *[f"  {idx + 1}. {step}" for idx, step in enumerate(report.evidence_chain)],
            "",
            "--- EVIDENCE CHECKS ---",
            *[
                f"  [{'PASS' if chk.passed else 'FAIL'}] {chk.step} ({chk.category}): {chk.detail}"
                for chk in report.evidence_checks
            ],
            "",
            "--- REPORT INTEGRITY (NOT A VALIDATOR SIGNATURE) ---",
            f"Canonical Report SHA-256: {report.report_hash}",
            "Note: This SHA-256 digest detects post-generation edits to the report; it is NOT an independent validator signature.",
            "",
            "--- LIMITATIONS & INTERPRETATION ---",
            "VERITAS verifies cryptographic evidence linking an extracted session watermark to a recipient-signed provenance event and a validator-approved ledger record. This does not independently establish physical custody, human identity, or malicious intent.",
            *[f"  * {lim}" for lim in report.limitations],
        ]

        wrapped_lines: list[str] = []
        for line in lines:
            if len(line) <= 92:
                wrapped_lines.append(line)
            else:
                remaining = line
                while len(remaining) > 92:
                    wrapped_lines.append(remaining[:92])
                    remaining = "  " + remaining[92:]
                if remaining:
                    wrapped_lines.append(remaining)

        line_height = 12
        margin_x = 42
        start_y = 48
        max_lines_per_page = 57
        for offset in range(0, len(wrapped_lines), max_lines_per_page):
            page = doc.new_page(width=612, height=792)
            chunk = wrapped_lines[offset : offset + max_lines_per_page]
            y = start_y
            for text_line in chunk:
                page.insert_text((margin_x, y), text_line, fontsize=8.5, fontname="cour")
                y += line_height

        return doc.tobytes(), f"veritas_attribution_{report.report_id}.pdf"
    finally:
        doc.close()
