"""Backend ledger coordinator service: signed registry snapshots, 3-of-4 anchoring, and verification."""

from __future__ import annotations

from datetime import datetime, timezone
import importlib
import json
from pathlib import Path
import subprocess
from typing import Any
from uuid import UUID

from fastapi import status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.app.core.config import Settings
from backend.app.core.exceptions import VeritasAPIError
from backend.app.models.distribution import DocumentDistribution
from backend.app.models.document import Document
from backend.app.models.ledger_anchor import LedgerAnchorBlock
from backend.app.models.provenance import ProvenanceEventRecord
from backend.app.models.recipient import Recipient
from backend.app.schemas.ledger import (
    LedgerAnchorResponse,
    LedgerBlockListResponse,
    LedgerBlockSummary,
    LedgerEventStatusResponse,
    LedgerStatusResponse,
    LedgerVerifyResponse,
    ValidatorStatusItem,
    ValidatorsStatusResponse,
)
from ledger.coordinator import ClientFactory, LedgerCoordinator
from ledger.exceptions import (
    ChainConflictError,
    ChainTamperError,
    LedgerError,
    ProposalValidationError,
    QuorumError,
    ValidatorIdentityError,
    ValidatorTLSError,
    VoteLockConflictError,
)
from ledger.keystore import load_genesis_config, load_registry_authority_identity
from ledger.tls import ValidatorMTLSConfig
from shared.ledger import (
    LEDGER_CHAIN_ID,
    REGISTRY_SNAPSHOT_VERSION,
    CommittedLedgerBlock,
    GenesisConfig,
    LedgerValidationError,
    QuorumCertificate,
    SignedRegistrySnapshot,
    TrustedDistributionEntry,
    TrustedDocumentEntry,
    TrustedRecipientEntry,
    TrustedRegistrySnapshot,
    sign_registry_snapshot,
    verify_quorum_certificate,
    verify_signed_registry_snapshot,
)
from shared.provenance import SignedProvenanceRecord, normalize_utc_timestamp


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _load_genesis(settings: Settings) -> GenesisConfig:
    try:
        return load_genesis_config(settings.genesis_config_path)
    except ValidatorIdentityError as exc:
        raise VeritasAPIError(
            str(exc),
            code="LEDGER_GENESIS_NOT_INITIALIZED",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        ) from exc


def build_mtls_config(settings: Settings) -> ValidatorMTLSConfig:
    """Resolve validator mTLS settings from backend runtime configuration."""
    return ValidatorMTLSConfig(
        enabled=settings.validator_mtls_enabled,
        ca_cert_path=settings.validator_mtls_ca_cert,
        cert_path=settings.validator_mtls_client_cert,
        key_path=settings.validator_mtls_client_key,
    )


def _build_coordinator(
    settings: Settings,
    *,
    client_factory: ClientFactory | None = None,
) -> tuple[GenesisConfig, LedgerCoordinator]:
    genesis = _load_genesis(settings)
    try:
        return genesis, LedgerCoordinator(
            genesis,
            timeout_seconds=settings.ledger_request_timeout_seconds,
            client_factory=client_factory,
            mtls_config=build_mtls_config(settings),
        )
    except ValidatorTLSError as exc:
        raise VeritasAPIError(
            str(exc),
            code="LEDGER_VERIFICATION_FAILED",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        ) from exc


def _sign_snapshot_via_hook(
    hook_spec: str,
    snapshot: TrustedRegistrySnapshot,
    genesis_config: GenesisConfig,
) -> SignedRegistrySnapshot:
    """Invoke an offline external signer (callable `mod:func` or executable script)."""
    try:
        if ":" in hook_spec and not Path(hook_spec).exists():
            mod_name, func_name = hook_spec.split(":", 1)
            fn = getattr(importlib.import_module(mod_name), func_name)
            signed_raw = fn(snapshot.to_dict(), genesis_config.to_dict())
            signed = (
                signed_raw
                if isinstance(signed_raw, SignedRegistrySnapshot)
                else SignedRegistrySnapshot.from_dict(signed_raw)
            )
        else:
            hook_path = Path(hook_spec).resolve()
            if not hook_path.is_file():
                raise ValidatorIdentityError(
                    f"Registry authority signing hook executable not found: {hook_path}"
                )
            proc = subprocess.run(
                [str(hook_path)],
                input=json.dumps(snapshot.to_dict()),
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if proc.returncode != 0:
                raise ValidatorIdentityError(
                    f"Registry authority signing hook failed ({proc.returncode}): {proc.stderr.strip()}"
                )
            stdout_text = proc.stdout.strip()
            json_start = stdout_text.find("{")
            if json_start == -1:
                raise ValidatorIdentityError(
                    "Registry authority signing hook returned empty or non-JSON output."
                )
            signed = SignedRegistrySnapshot.from_dict(json.loads(stdout_text[json_start:]))

        if not verify_signed_registry_snapshot(signed, genesis_config):
            raise ValidatorIdentityError(
                "Registry authority signing hook returned an invalid or mismatched signature."
            )
        return signed
    except ValidatorIdentityError:
        raise
    except (OSError, ValueError, TypeError, subprocess.SubprocessError, LedgerValidationError) as exc:
        raise ValidatorIdentityError(
            f"Offline registry authority signing hook error: {exc}"
        ) from exc


def build_signed_registry_snapshot(
    db: Session,
    settings: Settings,
    *,
    genesis_config: GenesisConfig,
) -> SignedRegistrySnapshot:
    """Export current registered recipients, document hashes, and distributions as a signed snapshot."""
    recipients = db.scalars(select(Recipient)).all()
    documents = db.scalars(select(Document)).all()
    distributions = db.scalars(select(DocumentDistribution)).all()

    import base64

    rec_entries = tuple(
        TrustedRecipientEntry(
            recipient_id=r.id,
            dsa_algorithm=r.dsa_algorithm,
            dsa_public_key_b64=base64.b64encode(r.dsa_public_key).decode("ascii"),
            dsa_key_fingerprint=r.dsa_key_fingerprint,
            status=r.status,
        )
        for r in recipients
    )
    doc_entries = tuple(
        TrustedDocumentEntry(
            document_id=d.id,
            original_sha256=d.original_sha256,
            encryption_algorithm=d.encryption_algorithm,
        )
        for d in documents
    )
    dist_entries = tuple(
        TrustedDistributionEntry(
            document_id=dist.document_id,
            recipient_id=dist.recipient_id,
            kem_algorithm=dist.kem_algorithm,
            hkdf_algorithm=dist.hkdf_algorithm,
            status=dist.status,
        )
        for dist in distributions
    )
    existing_blocks = db.scalar(select(func.count()).select_from(LedgerAnchorBlock)) or 0
    snapshot = TrustedRegistrySnapshot(
        snapshot_version=REGISTRY_SNAPSHOT_VERSION,
        chain_id=LEDGER_CHAIN_ID,
        snapshot_sequence=int(existing_blocks) + 1,
        generated_at=normalize_utc_timestamp(),
        recipients=rec_entries,
        documents=doc_entries,
        distributions=dist_entries,
    )
    if settings.registry_authority_signing_hook:
        try:
            return _sign_snapshot_via_hook(
                settings.registry_authority_signing_hook,
                snapshot,
                genesis_config,
            )
        except ValidatorIdentityError as exc:
            raise VeritasAPIError(
                str(exc),
                code="REGISTRY_AUTHORITY_UNAVAILABLE",
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            ) from exc

    try:
        authority = load_registry_authority_identity(
            settings.registry_authority_dir,
            genesis_config,
        )
    except ValidatorIdentityError as exc:
        raise VeritasAPIError(
            str(exc),
            code="REGISTRY_AUTHORITY_UNAVAILABLE",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        ) from exc

    return sign_registry_snapshot(
        snapshot,
        authority_id=authority.authority_id,
        dsa_secret_key=authority.keypair.secret_key,
        dsa_public_key=authority.keypair.public_key,
    )


def _row_to_signed_record(row: ProvenanceEventRecord) -> SignedProvenanceRecord:
    return SignedProvenanceRecord.from_dict(
        {
            "event": json.loads(row.canonical_event_json),
            "signature_algorithm": row.signature_algorithm,
            "key_fingerprint": row.key_fingerprint,
            "signature_b64": row.signature_b64,
            "domain": row.signature_domain,
        }
    )


def get_validators_status(
    settings: Settings,
    *,
    client_factory: ClientFactory | None = None,
) -> ValidatorsStatusResponse:
    genesis, coordinator = _build_coordinator(settings, client_factory=client_factory)
    items = [ValidatorStatusItem(**st) for st in coordinator.get_validator_statuses()]
    reachable = sum(1 for item in items if item.reachable and item.fingerprint_verified)
    return ValidatorsStatusResponse(
        chain_id=genesis.chain_id,
        quorum_threshold=genesis.quorum_threshold,
        validator_count=genesis.validator_count,
        reachable_count=reachable,
        validators=items,
    )


def get_ledger_status(
    db: Session,
    settings: Settings,
    *,
    client_factory: ClientFactory | None = None,
) -> LedgerStatusResponse:
    genesis, coordinator = _build_coordinator(settings, client_factory=client_factory)
    validators = [ValidatorStatusItem(**st) for st in coordinator.get_validator_statuses()]
    healthy_nodes = [v for v in validators if v.reachable and v.fingerprint_verified]

    committed_height = 0
    tip_hash = genesis.genesis_block_hash
    heights = [v.height for v in healthy_nodes if v.height is not None]
    if heights:
        committed_height = max(heights)
        for v in healthy_nodes:
            if v.height == committed_height and v.tip_hash:
                tip_hash = v.tip_hash
                break

    counts = {
        status_name: int(
            db.scalar(
                select(func.count())
                .select_from(ProvenanceEventRecord)
                .where(ProvenanceEventRecord.ledger_status == status_name)
            )
            or 0
        )
        for status_name in ("pending_ledger", "proposed", "anchored", "ledger_error")
    }

    return LedgerStatusResponse(
        chain_id=genesis.chain_id,
        quorum_threshold=genesis.quorum_threshold,
        validator_count=genesis.validator_count,
        reachable_validators=len(healthy_nodes),
        healthy_for_commit=len(healthy_nodes) >= genesis.quorum_threshold,
        committed_height=committed_height,
        tip_hash=tip_hash,
        genesis_block_hash=genesis.genesis_block_hash,
        registry_authority_fingerprint=genesis.registry_authority.dsa_key_fingerprint,
        pending_events_count=counts["pending_ledger"],
        proposed_events_count=counts["proposed"],
        anchored_events_count=counts["anchored"],
        error_events_count=counts["ledger_error"],
        validators=validators,
    )


def anchor_provenance_events(
    db: Session,
    settings: Settings,
    *,
    event_ids: list[UUID] | None = None,
    client_factory: ClientFactory | None = None,
) -> LedgerAnchorResponse:
    """Coordinate a 3-of-4 validator proposal, collect signatures, replicate commit, and mark anchored."""
    genesis, coordinator = _build_coordinator(settings, client_factory=client_factory)

    if event_ids is not None:
        requested_strs = list(dict.fromkeys(str(eid) for eid in event_ids))
        rows = db.scalars(
            select(ProvenanceEventRecord).where(ProvenanceEventRecord.event_id.in_(requested_strs))
        ).all()
        by_id = {r.event_id: r for r in rows}
        missing = [eid for eid in requested_strs if eid not in by_id]
        if missing:
            raise VeritasAPIError(
                f"Provenance event(s) not found: {', '.join(missing)}.",
                code="PROVENANCE_NOT_FOUND",
                status_code=status.HTTP_404_NOT_FOUND,
            )
        already = [eid for eid in requested_strs if by_id[eid].ledger_status == "anchored"]
        if already:
            raise VeritasAPIError(
                f"Provenance event(s) already anchored and cannot be re-included: {', '.join(already)}.",
                code="EVENT_ALREADY_ANCHORED",
                status_code=status.HTTP_409_CONFLICT,
            )
        target_rows = [
            by_id[eid]
            for eid in sorted(requested_strs)
            if by_id[eid].ledger_status in {"pending_ledger", "ledger_error", "proposed"}
        ]
    else:
        target_rows = db.scalars(
            select(ProvenanceEventRecord)
            .where(ProvenanceEventRecord.ledger_status.in_(["pending_ledger", "ledger_error"]))
            .order_by(ProvenanceEventRecord.event_id.asc())
        ).all()

    if not target_rows:
        # Idempotent clean no-op when called repeatedly with no pending events left.
        status_snapshot = get_ledger_status(db, settings, client_factory=client_factory)
        return LedgerAnchorResponse(
            status="no_pending_events",
            idempotent_replay=True,
            new_block_committed=False,
            events_anchored=0,
            anchored_event_ids=[],
            block_height=status_snapshot.committed_height,
            block_hash=status_snapshot.tip_hash,
        )

    for row in target_rows:
        row.ledger_status = "proposed"
        row.ledger_error_message = None
    db.commit()

    try:
        signed_snapshot = build_signed_registry_snapshot(db, settings, genesis_config=genesis)
        signed_records = [_row_to_signed_record(row) for row in target_rows]
        outcome = coordinator.anchor_events(signed_records, signed_snapshot)
        committed: CommittedLedgerBlock = outcome["committed_block"]

        # Independently verify 3-of-4 certificate before marking any provenance row anchored.
        if not verify_quorum_certificate(
            committed.certificate,
            block=committed.block,
            genesis_config=genesis,
        ):
            raise QuorumError("Backend verification of 3-of-4 validator commit certificate failed.")

        anchored_ts = _utc_now()
        blk = committed.block
        cert = committed.certificate
        sig_count = len(cert.signatures)

        anchor_row = db.get(LedgerAnchorBlock, blk.height)
        if anchor_row is None:
            anchor_row = LedgerAnchorBlock(
                height=blk.height,
                chain_id=blk.chain_id,
                block_hash=blk.block_hash,
                previous_block_hash=blk.previous_block_hash,
                block_timestamp=blk.block_timestamp,
                proposer_id=blk.proposer_id,
                event_count=blk.event_count,
                merkle_root=blk.merkle_root,
                registry_snapshot_hash=blk.registry_snapshot_hash,
                quorum_signatures_count=sig_count,
                block_json=json.dumps(blk.to_dict(), sort_keys=True),
                certificate_json=json.dumps(cert.to_dict(), sort_keys=True),
                anchored_at=anchored_ts,
            )
            db.add(anchor_row)

        for row in target_rows:
            row.ledger_status = "anchored"
            row.anchored_block_height = blk.height
            row.anchored_block_hash = blk.block_hash
            row.anchored_at = anchored_ts
            row.quorum_signatures_count = sig_count
            row.ledger_error_message = None
        db.commit()

        return LedgerAnchorResponse(
            status="anchored",
            idempotent_replay=False,
            new_block_committed=True,
            events_anchored=len(target_rows),
            anchored_event_ids=list(blk.event_ids),
            block_height=blk.height,
            block_hash=blk.block_hash,
            merkle_root=blk.merkle_root,
            quorum_signatures_count=sig_count,
            signing_validators=[v.validator_id for v in cert.signatures],
            replicated_validators=outcome["replicated_validators"],
            replication_warnings=outcome["replication_warnings"],
            vote_warnings=outcome["vote_warnings"],
            catchup_applied=outcome["catchup_applied"],
        )
    except LedgerError as exc:
        db.rollback()
        for row in target_rows:
            db_row = db.get(ProvenanceEventRecord, row.id)
            if db_row is not None and db_row.ledger_status != "anchored":
                db_row.ledger_status = "ledger_error"
                db_row.ledger_error_message = str(exc)[:500]
        db.commit()

        if isinstance(exc, (VoteLockConflictError, ChainConflictError)):
            http_code, err_code = status.HTTP_409_CONFLICT, "LEDGER_CONFLICT"
        elif isinstance(exc, ProposalValidationError):
            http_code, err_code = status.HTTP_422_UNPROCESSABLE_CONTENT, "LEDGER_PROPOSAL_REJECTED"
        elif isinstance(exc, ValidatorTLSError):
            http_code, err_code = status.HTTP_503_SERVICE_UNAVAILABLE, "LEDGER_VERIFICATION_FAILED"
        elif isinstance(exc, QuorumError):
            http_code, err_code = status.HTTP_503_SERVICE_UNAVAILABLE, "LEDGER_QUORUM_UNREACHABLE"
        elif isinstance(exc, ChainTamperError):
            http_code, err_code = status.HTTP_500_INTERNAL_SERVER_ERROR, "LEDGER_TAMPER_DETECTED"
        else:
            http_code, err_code = status.HTTP_400_BAD_REQUEST, "LEDGER_ERROR"
        raise VeritasAPIError(str(exc), code=err_code, status_code=http_code) from exc


def list_ledger_blocks(
    settings: Settings,
    *,
    client_factory: ClientFactory | None = None,
) -> LedgerBlockListResponse:
    genesis, coordinator = _build_coordinator(settings, client_factory=client_factory)
    try:
        raw_blocks = coordinator.fetch_all_blocks()
    except ValidatorTLSError as exc:
        raise VeritasAPIError(
            str(exc),
            code="LEDGER_VERIFICATION_FAILED",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        ) from exc
    except LedgerError as exc:
        raise VeritasAPIError(
            str(exc),
            code="LEDGER_UNAVAILABLE",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        ) from exc

    summaries: list[LedgerBlockSummary] = []
    for item in raw_blocks:
        blk = item["block"]
        cert = item.get("certificate")
        sigs = cert.get("signatures", []) if isinstance(cert, dict) else []
        summaries.append(
            LedgerBlockSummary(
                height=int(blk["height"]),
                chain_id=str(blk["chain_id"]),
                block_hash=str(blk["block_hash"]),
                previous_block_hash=str(blk["previous_block_hash"]),
                block_timestamp=str(blk["block_timestamp"]),
                proposer_id=str(blk["proposer_id"]),
                event_count=int(blk["event_count"]),
                event_ids=list(blk["event_ids"]),
                merkle_root=str(blk["merkle_root"]),
                registry_snapshot_hash=str(blk["registry_snapshot_hash"]),
                quorum_signatures_count=len(sigs) if cert else 0,
                signing_validators=[str(s["validator_id"]) for s in sigs],
            )
        )
    return LedgerBlockListResponse(
        chain_id=genesis.chain_id,
        total=len(summaries),
        items=summaries,
    )


def get_ledger_block_detail(
    settings: Settings,
    height: int,
    *,
    client_factory: ClientFactory | None = None,
) -> dict[str, Any]:
    if height < 0:
        raise VeritasAPIError(
            "Block height must be >= 0.",
            code="INVALID_BLOCK_HEIGHT",
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    blocks_resp = list_ledger_blocks(settings, client_factory=client_factory)
    for item in blocks_resp.items:
        if item.height == height:
            # Fetch full block bundle from validator
            _, coordinator = _build_coordinator(settings, client_factory=client_factory)
            for raw in coordinator.fetch_all_blocks():
                if int(raw["block"]["height"]) == height:
                    return raw
    raise VeritasAPIError(
        f"Block height {height} not found on ledger.",
        code="BLOCK_NOT_FOUND",
        status_code=status.HTTP_404_NOT_FOUND,
    )


def get_event_ledger_status(
    db: Session,
    event_id: UUID,
) -> LedgerEventStatusResponse:
    row = db.scalar(
        select(ProvenanceEventRecord).where(ProvenanceEventRecord.event_id == str(event_id))
    )
    if row is None:
        raise VeritasAPIError(
            f"Provenance event '{event_id}' not found.",
            code="PROVENANCE_NOT_FOUND",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    signing_validators: list[str] = []
    if row.anchored_block_height is not None:
        anchor_row = db.get(LedgerAnchorBlock, row.anchored_block_height)
        if anchor_row is not None:
            cert = json.loads(anchor_row.certificate_json)
            signing_validators = [str(s["validator_id"]) for s in cert.get("signatures", [])]

    return LedgerEventStatusResponse(
        event_id=row.event_id,
        document_id=row.document_id,
        recipient_id=row.recipient_id,
        watermark_id=row.watermark_id,
        canonical_event_hash=row.canonical_event_hash,
        verified_by_server=row.verified_by_server,
        ledger_status=row.ledger_status,
        anchored_block_height=row.anchored_block_height,
        anchored_block_hash=row.anchored_block_hash,
        anchored_at=row.anchored_at,
        quorum_signatures_count=row.quorum_signatures_count,
        signing_validators=signing_validators,
        ledger_error_message=row.ledger_error_message,
    )


def verify_ledger_cluster(
    db: Session,
    settings: Settings,
    *,
    client_factory: ClientFactory | None = None,
) -> LedgerVerifyResponse:
    genesis, coordinator = _build_coordinator(settings, client_factory=client_factory)
    report = coordinator.verify_cluster_chains()

    # Cross-check cached backend LedgerAnchorBlock hashes against verified validators.
    backend_mismatch = False
    valid_nodes = [v for v in report["validators"] if v.get("valid")]
    if valid_nodes:
        try:
            blocks = coordinator.fetch_all_blocks()
            validator_hashes = {
                int(item["block"]["height"]): str(item["block"]["block_hash"])
                for item in blocks
                if int(item["block"]["height"]) >= 1
            }
            for anchor in db.scalars(select(LedgerAnchorBlock)).all():
                if validator_hashes.get(anchor.height) != anchor.block_hash:
                    backend_mismatch = True
                    break
        except LedgerError:
            backend_mismatch = True

    overall_valid = bool(report["valid"]) and not backend_mismatch
    return LedgerVerifyResponse(
        valid=overall_valid,
        conflict_detected=bool(report["conflict_detected"]),
        backend_receipt_mismatch=backend_mismatch,
        tampered_validators=list(report["tampered_validators"]),
        tls_failed_validators=list(report.get("tls_failed_validators", [])),
        unreachable_validators=list(report["unreachable_validators"]),
        reachable_verified_count=int(report["reachable_verified_count"]),
        quorum_threshold=genesis.quorum_threshold,
        validators=list(report["validators"]),
    )
