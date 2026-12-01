"""Standalone FastAPI application for each independent VERITAS validator process."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from ledger.exceptions import (
    ChainConflictError,
    ChainTamperError,
    LedgerError,
    ProposalValidationError,
    ValidatorIdentityError,
    ValidatorStorageError,
    VoteLockConflictError,
)
from ledger.keystore import ValidatorIdentity, load_genesis_config, load_validator_identity
from ledger.storage import ValidatorLedgerStore
from shared.ledger import (
    CommittedLedgerBlock,
    GenesisConfig,
    LedgerBlock,
    LedgerValidationError,
    SignedRegistrySnapshot,
)
from shared.provenance import SignedProvenanceRecord

MAX_VALIDATOR_BODY_BYTES = 10 * 1024 * 1024  # 10 MiB safety cap per request


class ProposalVoteRequest(BaseModel):
    """Strict proposal vote request sent by the coordinator to an individual validator."""

    model_config = ConfigDict(extra="forbid")

    block: dict[str, Any]
    signed_events: list[dict[str, Any]] = Field(..., min_length=1, max_length=500)
    signed_registry_snapshot: dict[str, Any]


class CommitBlockRequest(BaseModel):
    """Strict commit-certificate replication request containing 3-of-4 validator signatures."""

    model_config = ConfigDict(extra="forbid")

    committed_block: dict[str, Any]
    catchup_blocks: list[dict[str, Any]] = Field(default_factory=list, max_length=256)


@dataclass(frozen=True)
class ValidatorRuntime:
    """Runtime dependencies bound into a single validator FastAPI process."""

    validator_id: str
    genesis_config: GenesisConfig
    identity: ValidatorIdentity
    store: ValidatorLedgerStore


def create_validator_app(
    *,
    validator_id: str,
    validator_dir: Path,
    genesis_config_path: Path,
) -> FastAPI:
    """Create and verify an independent validator FastAPI application.

    Fails loudly on missing/tampered keys, genesis mismatch, or chain corruption
    instead of silently regenerating keys or wiping vote locks.
    """
    genesis_config = load_genesis_config(genesis_config_path)
    identity = load_validator_identity(
        validator_dir / "keys",
        genesis_config,
        expected_validator_id=validator_id,
    )
    store = ValidatorLedgerStore(
        validator_dir / "ledger" / "validator.db",
        genesis_config=genesis_config,
        validator_id=validator_id,
    )
    store.verify_ready()

    runtime = ValidatorRuntime(
        validator_id=validator_id,
        genesis_config=genesis_config,
        identity=identity,
        store=store,
    )
    return build_validator_fastapi(runtime)


def build_validator_fastapi(runtime: ValidatorRuntime) -> FastAPI:
    """Build FastAPI endpoints around an already-verified ValidatorRuntime."""
    app = FastAPI(
        title=f"VERITAS Validator ({runtime.validator_id})",
        version="0.1.0",
        description="Independent ML-DSA-65 ledger validator process for VERITAS.",
    )
    app.state.validator = runtime

    @app.middleware("http")
    async def _enforce_body_size(request: Request, call_next):
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > MAX_VALIDATOR_BODY_BYTES:
                    return JSONResponse(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        content={"error": {"code": "PAYLOAD_TOO_LARGE", "message": "Request body exceeds 10 MiB limit."}},
                    )
            except ValueError:
                pass
        return await call_next(request)

    @app.exception_handler(LedgerError)
    async def _handle_ledger_error(_request: Request, exc: LedgerError) -> JSONResponse:
        if isinstance(exc, VoteLockConflictError):
            code, http_status = "VOTE_LOCK_CONFLICT", status.HTTP_409_CONFLICT
        elif isinstance(exc, ChainConflictError):
            code, http_status = "CHAIN_CONFLICT", status.HTTP_409_CONFLICT
        elif isinstance(exc, ProposalValidationError):
            code, http_status = "INVALID_PROPOSAL", status.HTTP_422_UNPROCESSABLE_CONTENT
        elif isinstance(exc, (ChainTamperError, ValidatorStorageError, ValidatorIdentityError)):
            code, http_status = "CHAIN_INTEGRITY_ERROR", status.HTTP_500_INTERNAL_SERVER_ERROR
        else:
            code, http_status = "LEDGER_ERROR", status.HTTP_400_BAD_REQUEST
        return JSONResponse(
            status_code=http_status,
            content={"error": {"code": code, "message": str(exc)}},
        )

    @app.get("/health")
    def health() -> dict[str, Any]:
        tip = runtime.store.get_tip()
        return {
            "status": "online",
            "validator_id": runtime.validator_id,
            "chain_id": runtime.genesis_config.chain_id,
            "key_fingerprint": runtime.identity.key_fingerprint,
            "height": tip["height"],
            "tip_hash": tip["tip_hash"],
            "anchored_events_count": tip["anchored_events_count"],
        }

    @app.get("/identity")
    def get_identity() -> dict[str, Any]:
        entry = runtime.genesis_config.get_validator(runtime.validator_id)
        assert entry is not None
        return entry.to_dict()

    @app.get("/config")
    def get_config() -> dict[str, Any]:
        return runtime.genesis_config.to_dict()

    @app.get("/chain/tip")
    def get_chain_tip() -> dict[str, Any]:
        return runtime.store.get_tip()

    @app.get("/chain/blocks")
    def list_blocks(
        from_height: int = Query(0, ge=0),
        limit: int = Query(100, ge=1, le=500),
    ) -> dict[str, Any]:
        blocks = runtime.store.list_block_records(from_height=from_height, limit=limit)
        return {
            "validator_id": runtime.validator_id,
            "chain_id": runtime.genesis_config.chain_id,
            "items": blocks,
            "count": len(blocks),
        }

    @app.get("/chain/blocks/{height}")
    def get_block(height: int) -> dict[str, Any]:
        if height < 0:
            raise HTTPException(status_code=400, detail="Block height must be >= 0.")
        record = runtime.store.get_block_record(height)
        if record is None:
            raise HTTPException(status_code=404, detail=f"Block height {height} not found.")
        return record

    @app.get("/chain/verify")
    def verify_chain() -> dict[str, Any]:
        return runtime.store.verify_chain_from_genesis()

    @app.post("/proposals/vote")
    def vote_on_proposal(payload: ProposalVoteRequest) -> dict[str, Any]:
        try:
            block = LedgerBlock.from_dict(payload.block)
            signed_events = tuple(
                SignedProvenanceRecord.from_dict(item) for item in payload.signed_events
            )
            signed_snapshot = SignedRegistrySnapshot.from_dict(payload.signed_registry_snapshot)
        except Exception as exc:
            raise ProposalValidationError(f"Malformed proposal payload: {exc}") from exc

        vote = runtime.store.vote_on_proposal(
            identity=runtime.identity,
            block=block,
            signed_events=signed_events,
            signed_snapshot=signed_snapshot,
        )
        return vote.to_dict()

    @app.post("/blocks/commit")
    def commit_block(payload: CommitBlockRequest) -> dict[str, Any]:
        try:
            committed = CommittedLedgerBlock.from_dict(payload.committed_block)
            catchup = tuple(
                CommittedLedgerBlock.from_dict(item) for item in payload.catchup_blocks
            )
        except LedgerValidationError as exc:
            raise ProposalValidationError(f"Malformed commit certificate bundle: {exc}") from exc
        except Exception as exc:
            raise ProposalValidationError(f"Malformed commit request: {exc}") from exc

        return runtime.store.commit_blocks([*catchup, committed])

    return app
