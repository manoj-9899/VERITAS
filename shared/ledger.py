"""Canonical ledger block schemas, deterministic Merkle roots, 3-of-4 certificates, and signed registry snapshots.

Shared cleanly between the four standalone validator processes (`ledger/`),
the FastAPI coordinator (`backend/`), and verification tests.
"""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass
import re
from typing import Any
from uuid import UUID

from crypto_engine.hashing import public_key_fingerprint, sha256_bytes, sha256_hex
from crypto_engine.serialization import canonical_json_str, canonical_serialize
from crypto_engine.signatures import (
    PUBLIC_KEY_BYTES,
    SIGNATURE_ALGORITHM,
    SIGNATURE_BYTES,
    sign_payload,
    verify_payload,
)
from shared.provenance import (
    ProvenanceValidationError,
    SignedProvenanceRecord,
    normalize_utc_timestamp,
    verify_signed_provenance_record,
)

LEDGER_CHAIN_ID = "veritas-provenance-ledger-v1"
BLOCK_VERSION = "veritas-block-v1"
GENESIS_SCHEMA_VERSION = "veritas-genesis-v1"
REGISTRY_SNAPSHOT_VERSION = "veritas-registry-snapshot-v1"
VALIDATOR_VOTE_DOMAIN = "VERITAS-VALIDATOR-VOTE-v1"
REGISTRY_SNAPSHOT_DOMAIN = "VERITAS-REGISTRY-SNAPSHOT-v1"
MERKLE_EMPTY_DOMAIN = b"VERITAS-MERKLE-EMPTY-v1"
MERKLE_LEAF_PREFIX = b"\x00"
MERKLE_NODE_PREFIX = b"\x01"

QUORUM_THRESHOLD = 3
VALIDATOR_COUNT = 4
ZERO_PREV_HASH = "0" * 64
GENESIS_PROPOSER_ID = "genesis-trusted-setup"

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_VALIDATOR_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,47}$")


class LedgerValidationError(ValueError):
    """Raised when a ledger config, block, vote, certificate, or registry snapshot is invalid."""


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise LedgerValidationError(f"{field_name} must be a trimmed non-empty string.")
    return value


def _require_int(value: Any, field_name: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise LedgerValidationError(f"{field_name} must be an integer >= {minimum}.")
    return value


def _require_hex64(value: Any, field_name: str) -> str:
    text = _require_non_empty_str(value, field_name)
    if not _HEX64_RE.fullmatch(text):
        raise LedgerValidationError(
            f"{field_name} must be a 64-character lowercase hexadecimal SHA-256 string."
        )
    return text


def _require_uuid_str(value: Any, field_name: str) -> str:
    text = _require_non_empty_str(value, field_name)
    try:
        parsed = UUID(text)
    except ValueError as exc:
        raise LedgerValidationError(f"{field_name} must be a valid UUID string.") from exc
    if str(parsed) != text.lower():
        raise LedgerValidationError(f"{field_name} must be a canonical lowercase UUID string.")
    return text.lower()


def _decode_b64_exact(value: Any, field_name: str, expected_len: int) -> bytes:
    if not isinstance(value, str) or not value.strip():
        raise LedgerValidationError(f"{field_name} must be a non-empty base64 string.")
    try:
        decoded = base64.b64decode(value.encode("ascii"), validate=True)
    except Exception as exc:
        raise LedgerValidationError(f"{field_name} is not valid base64.") from exc
    if len(decoded) != expected_len:
        raise LedgerValidationError(
            f"{field_name} must decode to {expected_len} bytes, got {len(decoded)}."
        )
    return decoded


def compute_merkle_root(event_hashes: list[str]) -> str:
    """Compute domain-separated SHA-256 Merkle root over an ordered list of 64-char event hashes."""
    if not isinstance(event_hashes, list):
        raise LedgerValidationError("event_hashes must be a list of SHA-256 hex strings.")
    if not event_hashes:
        return sha256_hex(MERKLE_EMPTY_DOMAIN)

    level: list[bytes] = []
    for idx, item in enumerate(event_hashes):
        normalized = _require_hex64(item, f"event_hashes[{idx}]")
        level.append(sha256_bytes(MERKLE_LEAF_PREFIX + bytes.fromhex(normalized)))

    while len(level) > 1:
        next_level: list[bytes] = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if idx + 1 < len(level) else left
            next_level.append(sha256_bytes(MERKLE_NODE_PREFIX + left + right))
        level = next_level

    return level[0].hex()


@dataclass(frozen=True)
class GenesisValidatorEntry:
    """Public identity entry for one trusted genesis validator."""

    validator_id: str
    dsa_algorithm: str
    dsa_public_key_b64: str
    dsa_key_fingerprint: str
    endpoint_url: str

    def __post_init__(self) -> None:
        vid = _require_non_empty_str(self.validator_id, "validator_id")
        if not _VALIDATOR_ID_RE.fullmatch(vid):
            raise LedgerValidationError(
                f"validator_id {vid!r} must match [a-z0-9][a-z0-9_-]{{1,47}}."
            )
        alg = _require_non_empty_str(self.dsa_algorithm, "dsa_algorithm")
        if alg != SIGNATURE_ALGORITHM:
            raise LedgerValidationError(
                f"Unsupported validator signature algorithm {alg!r}; expected {SIGNATURE_ALGORITHM!r}."
            )
        pub_bytes = _decode_b64_exact(
            self.dsa_public_key_b64, "dsa_public_key_b64", PUBLIC_KEY_BYTES
        )
        fp = _require_hex64(self.dsa_key_fingerprint, "dsa_key_fingerprint")
        if public_key_fingerprint(pub_bytes) != fp:
            raise LedgerValidationError(
                f"Validator {vid} dsa_key_fingerprint does not match dsa_public_key_b64."
            )
        endpoint = _require_non_empty_str(self.endpoint_url, "endpoint_url").rstrip("/")
        object.__setattr__(self, "validator_id", vid)
        object.__setattr__(self, "dsa_algorithm", alg)
        object.__setattr__(self, "dsa_key_fingerprint", fp)
        object.__setattr__(self, "endpoint_url", endpoint)

    @property
    def dsa_public_key_bytes(self) -> bytes:
        return base64.b64decode(self.dsa_public_key_b64.encode("ascii"), validate=True)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Any) -> "GenesisValidatorEntry":
        if not isinstance(data, dict):
            raise LedgerValidationError("Validator genesis entry must be a JSON object.")
        expected = {
            "validator_id",
            "dsa_algorithm",
            "dsa_public_key_b64",
            "dsa_key_fingerprint",
            "endpoint_url",
        }
        if set(data.keys()) != expected:
            raise LedgerValidationError("Validator genesis entry has missing or extra keys.")
        return cls(**{k: data[k] for k in expected})


@dataclass(frozen=True)
class RegistryAuthorityPublic:
    """Pinned ML-DSA-65 public identity of the registry snapshot authority."""

    authority_id: str
    dsa_algorithm: str
    dsa_public_key_b64: str
    dsa_key_fingerprint: str

    def __post_init__(self) -> None:
        aid = _require_non_empty_str(self.authority_id, "authority_id")
        alg = _require_non_empty_str(self.dsa_algorithm, "dsa_algorithm")
        if alg != SIGNATURE_ALGORITHM:
            raise LedgerValidationError(f"Unsupported registry authority algorithm {alg!r}.")
        pub_bytes = _decode_b64_exact(
            self.dsa_public_key_b64, "dsa_public_key_b64", PUBLIC_KEY_BYTES
        )
        fp = _require_hex64(self.dsa_key_fingerprint, "dsa_key_fingerprint")
        if public_key_fingerprint(pub_bytes) != fp:
            raise LedgerValidationError(
                "Registry authority dsa_key_fingerprint does not match dsa_public_key_b64."
            )
        object.__setattr__(self, "authority_id", aid)
        object.__setattr__(self, "dsa_algorithm", alg)
        object.__setattr__(self, "dsa_key_fingerprint", fp)

    @property
    def dsa_public_key_bytes(self) -> bytes:
        return base64.b64decode(self.dsa_public_key_b64.encode("ascii"), validate=True)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Any) -> "RegistryAuthorityPublic":
        if not isinstance(data, dict):
            raise LedgerValidationError("Registry authority entry must be a JSON object.")
        expected = {
            "authority_id",
            "dsa_algorithm",
            "dsa_public_key_b64",
            "dsa_key_fingerprint",
        }
        if set(data.keys()) != expected:
            raise LedgerValidationError("Registry authority entry has missing or extra keys.")
        return cls(**{k: data[k] for k in expected})


@dataclass(frozen=True)
class GenesisConfig:
    """Trusted genesis setup defining chain identity, 4 validators, quorum, and registry key."""

    schema_version: str
    chain_id: str
    quorum_threshold: int
    validator_count: int
    validators: tuple[GenesisValidatorEntry, ...]
    registry_authority: RegistryAuthorityPublic
    genesis_timestamp: str
    genesis_block_hash: str

    def __post_init__(self) -> None:
        sv = _require_non_empty_str(self.schema_version, "schema_version")
        if sv != GENESIS_SCHEMA_VERSION:
            raise LedgerValidationError(
                f"Unsupported genesis schema_version {sv!r}; expected {GENESIS_SCHEMA_VERSION!r}."
            )
        cid = _require_non_empty_str(self.chain_id, "chain_id")
        if cid != LEDGER_CHAIN_ID:
            raise LedgerValidationError(
                f"Unsupported genesis chain_id {cid!r}; expected {LEDGER_CHAIN_ID!r}."
            )
        qt = _require_int(self.quorum_threshold, "quorum_threshold", minimum=1)
        vc = _require_int(self.validator_count, "validator_count", minimum=1)
        if vc != VALIDATOR_COUNT or qt != QUORUM_THRESHOLD:
            raise LedgerValidationError(
                f"Expected validator_count={VALIDATOR_COUNT} and quorum_threshold={QUORUM_THRESHOLD}."
            )
        if not isinstance(self.validators, (tuple, list)) or len(self.validators) != VALIDATOR_COUNT:
            raise LedgerValidationError(f"Genesis must define exactly {VALIDATOR_COUNT} validators.")

        sorted_validators = tuple(
            sorted(self.validators, key=lambda v: v.validator_id)
        )
        ids = {v.validator_id for v in sorted_validators}
        fps = {v.dsa_key_fingerprint for v in sorted_validators}
        if len(ids) != VALIDATOR_COUNT:
            raise LedgerValidationError("Genesis validator_id values must be distinct.")
        if len(fps) != VALIDATOR_COUNT:
            raise LedgerValidationError("Genesis validator signing key fingerprints must be distinct.")

        if not isinstance(self.registry_authority, RegistryAuthorityPublic):
            raise LedgerValidationError("registry_authority must be a RegistryAuthorityPublic.")
        if self.registry_authority.dsa_key_fingerprint in fps:
            raise LedgerValidationError(
                "Registry authority signing key must be distinct from all validator keys."
            )

        ts = normalize_utc_timestamp(self.genesis_timestamp)
        gh = _require_hex64(self.genesis_block_hash, "genesis_block_hash")

        object.__setattr__(self, "schema_version", sv)
        object.__setattr__(self, "chain_id", cid)
        object.__setattr__(self, "quorum_threshold", qt)
        object.__setattr__(self, "validator_count", vc)
        object.__setattr__(self, "validators", sorted_validators)
        object.__setattr__(self, "genesis_timestamp", ts)
        object.__setattr__(self, "genesis_block_hash", gh)

        expected_genesis = build_genesis_block(
            chain_id=cid,
            schema_version=sv,
            quorum_threshold=qt,
            validator_count=vc,
            validators=sorted_validators,
            registry_authority=self.registry_authority,
            genesis_timestamp=ts,
        )
        if expected_genesis.block_hash != gh:
            raise LedgerValidationError(
                "genesis_block_hash does not match deterministic genesis commitment."
            )

    def validator_map(self) -> dict[str, GenesisValidatorEntry]:
        return {v.validator_id: v for v in self.validators}

    def get_validator(self, validator_id: str) -> GenesisValidatorEntry | None:
        return self.validator_map().get(validator_id)

    def build_genesis_block(self) -> "LedgerBlock":
        return build_genesis_block(
            chain_id=self.chain_id,
            schema_version=self.schema_version,
            quorum_threshold=self.quorum_threshold,
            validator_count=self.validator_count,
            validators=self.validators,
            registry_authority=self.registry_authority,
            genesis_timestamp=self.genesis_timestamp,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "chain_id": self.chain_id,
            "quorum_threshold": self.quorum_threshold,
            "validator_count": self.validator_count,
            "validators": [v.to_dict() for v in self.validators],
            "registry_authority": self.registry_authority.to_dict(),
            "genesis_timestamp": self.genesis_timestamp,
            "genesis_block_hash": self.genesis_block_hash,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "GenesisConfig":
        if not isinstance(data, dict):
            raise LedgerValidationError("Genesis configuration must be a JSON object.")
        expected = {
            "schema_version",
            "chain_id",
            "quorum_threshold",
            "validator_count",
            "validators",
            "registry_authority",
            "genesis_timestamp",
            "genesis_block_hash",
        }
        if set(data.keys()) != expected:
            raise LedgerValidationError("Genesis configuration has missing or extra keys.")
        validators = [GenesisValidatorEntry.from_dict(item) for item in data["validators"]]
        authority = RegistryAuthorityPublic.from_dict(data["registry_authority"])
        return cls(
            schema_version=data["schema_version"],
            chain_id=data["chain_id"],
            quorum_threshold=data["quorum_threshold"],
            validator_count=data["validator_count"],
            validators=tuple(validators),
            registry_authority=authority,
            genesis_timestamp=data["genesis_timestamp"],
            genesis_block_hash=data["genesis_block_hash"],
        )


def compute_genesis_commitment(
    *,
    chain_id: str,
    schema_version: str,
    quorum_threshold: int,
    validator_count: int,
    validators: tuple[GenesisValidatorEntry, ...],
    registry_authority: RegistryAuthorityPublic,
    genesis_timestamp: str,
) -> str:
    """Compute canonical SHA-256 commitment for trusted genesis setup."""
    sorted_validators = sorted(validators, key=lambda v: v.validator_id)
    payload = {
        "schema_version": schema_version,
        "chain_id": chain_id,
        "quorum_threshold": quorum_threshold,
        "validator_count": validator_count,
        "validators": [v.to_dict() for v in sorted_validators],
        "registry_authority": registry_authority.to_dict(),
        "genesis_timestamp": normalize_utc_timestamp(genesis_timestamp),
    }
    return sha256_hex(canonical_serialize(payload))


def create_genesis_config(
    *,
    validators: list[GenesisValidatorEntry] | tuple[GenesisValidatorEntry, ...],
    registry_authority: RegistryAuthorityPublic,
    genesis_timestamp: str | None = None,
    chain_id: str = LEDGER_CHAIN_ID,
) -> GenesisConfig:
    """Construct a valid deterministic GenesisConfig with calculated genesis_block_hash."""
    ts = normalize_utc_timestamp(genesis_timestamp)
    sorted_validators = tuple(sorted(validators, key=lambda v: v.validator_id))
    genesis_block = build_genesis_block(
        chain_id=chain_id,
        schema_version=GENESIS_SCHEMA_VERSION,
        quorum_threshold=QUORUM_THRESHOLD,
        validator_count=VALIDATOR_COUNT,
        validators=sorted_validators,
        registry_authority=registry_authority,
        genesis_timestamp=ts,
    )
    return GenesisConfig(
        schema_version=GENESIS_SCHEMA_VERSION,
        chain_id=chain_id,
        quorum_threshold=QUORUM_THRESHOLD,
        validator_count=VALIDATOR_COUNT,
        validators=sorted_validators,
        registry_authority=registry_authority,
        genesis_timestamp=ts,
        genesis_block_hash=genesis_block.block_hash,
    )


def build_block_header_dict(
    *,
    block_version: str,
    chain_id: str,
    height: int,
    previous_block_hash: str,
    block_timestamp: str,
    proposer_id: str,
    event_count: int,
    event_ids: list[str],
    event_hashes: list[str],
    merkle_root: str,
    registry_snapshot_hash: str,
) -> dict[str, Any]:
    """Return canonical block header payload excluding block_hash and validator signatures."""
    return {
        "block_version": block_version,
        "chain_id": chain_id,
        "height": height,
        "previous_block_hash": previous_block_hash,
        "block_timestamp": block_timestamp,
        "proposer_id": proposer_id,
        "event_count": event_count,
        "event_ids": list(event_ids),
        "event_hashes": list(event_hashes),
        "merkle_root": merkle_root,
        "registry_snapshot_hash": registry_snapshot_hash,
    }


def compute_block_hash(header_dict: dict[str, Any]) -> str:
    """Compute canonical SHA-256 block hash from header data excluding validator signatures."""
    return sha256_hex(canonical_serialize(header_dict))


@dataclass(frozen=True)
class LedgerBlock:
    """Versioned canonical provenance ledger block with signature-free deterministic block_hash."""

    block_version: str
    chain_id: str
    height: int
    previous_block_hash: str
    block_timestamp: str
    proposer_id: str
    event_count: int
    event_ids: tuple[str, ...]
    event_hashes: tuple[str, ...]
    merkle_root: str
    registry_snapshot_hash: str
    block_hash: str

    def __post_init__(self) -> None:
        bv = _require_non_empty_str(self.block_version, "block_version")
        if bv != BLOCK_VERSION:
            raise LedgerValidationError(
                f"Unsupported block_version {bv!r}; expected {BLOCK_VERSION!r}."
            )
        cid = _require_non_empty_str(self.chain_id, "chain_id")
        if cid != LEDGER_CHAIN_ID:
            raise LedgerValidationError(
                f"Unsupported chain_id {cid!r}; expected {LEDGER_CHAIN_ID!r}."
            )
        height = _require_int(self.height, "height", minimum=0)
        prev_hash = _require_hex64(self.previous_block_hash, "previous_block_hash")
        ts = normalize_utc_timestamp(self.block_timestamp)
        proposer = _require_non_empty_str(self.proposer_id, "proposer_id")
        ev_count = _require_int(self.event_count, "event_count", minimum=0)

        if not isinstance(self.event_ids, (list, tuple)) or not isinstance(
            self.event_hashes, (list, tuple)
        ):
            raise LedgerValidationError("event_ids and event_hashes must be sequences.")

        normalized_ids = tuple(
            _require_uuid_str(val, f"event_ids[{idx}]")
            for idx, val in enumerate(self.event_ids)
        )
        normalized_hashes = tuple(
            _require_hex64(val, f"event_hashes[{idx}]")
            for idx, val in enumerate(self.event_hashes)
        )
        if len(normalized_ids) != ev_count or len(normalized_hashes) != ev_count:
            raise LedgerValidationError(
                "event_count must match lengths of event_ids and event_hashes."
            )
        if len(set(normalized_ids)) != len(normalized_ids):
            raise LedgerValidationError("Duplicate event_ids are forbidden within a block.")

        if height == 0:
            if prev_hash != ZERO_PREV_HASH or ev_count != 0:
                raise LedgerValidationError(
                    "Genesis block (height=0) must have ZERO_PREV_HASH and event_count=0."
                )
        else:
            if ev_count < 1:
                raise LedgerValidationError("Non-genesis blocks must anchor at least 1 event.")
            if normalized_ids != tuple(sorted(normalized_ids)):
                raise LedgerValidationError(
                    "Block event_ids must be strictly sorted for deterministic ordering."
                )
            expected_merkle = compute_merkle_root(list(normalized_hashes))
            if self.merkle_root != expected_merkle:
                raise LedgerValidationError(
                    "Block merkle_root does not match computed SHA-256 Merkle root."
                )

        merkle_root = _require_hex64(self.merkle_root, "merkle_root")
        snapshot_hash = _require_hex64(self.registry_snapshot_hash, "registry_snapshot_hash")
        block_hash = _require_hex64(self.block_hash, "block_hash")

        header = build_block_header_dict(
            block_version=bv,
            chain_id=cid,
            height=height,
            previous_block_hash=prev_hash,
            block_timestamp=ts,
            proposer_id=proposer,
            event_count=ev_count,
            event_ids=list(normalized_ids),
            event_hashes=list(normalized_hashes),
            merkle_root=merkle_root,
            registry_snapshot_hash=snapshot_hash,
        )
        expected_hash = compute_block_hash(header)
        if block_hash != expected_hash:
            raise LedgerValidationError(
                f"Block hash mismatch at height {height}: expected {expected_hash}, got {block_hash}."
            )

        object.__setattr__(self, "block_version", bv)
        object.__setattr__(self, "chain_id", cid)
        object.__setattr__(self, "previous_block_hash", prev_hash)
        object.__setattr__(self, "block_timestamp", ts)
        object.__setattr__(self, "proposer_id", proposer)
        object.__setattr__(self, "event_ids", normalized_ids)
        object.__setattr__(self, "event_hashes", normalized_hashes)
        object.__setattr__(self, "merkle_root", merkle_root)
        object.__setattr__(self, "registry_snapshot_hash", snapshot_hash)
        object.__setattr__(self, "block_hash", block_hash)

    def to_header_dict(self) -> dict[str, Any]:
        return build_block_header_dict(
            block_version=self.block_version,
            chain_id=self.chain_id,
            height=self.height,
            previous_block_hash=self.previous_block_hash,
            block_timestamp=self.block_timestamp,
            proposer_id=self.proposer_id,
            event_count=self.event_count,
            event_ids=list(self.event_ids),
            event_hashes=list(self.event_hashes),
            merkle_root=self.merkle_root,
            registry_snapshot_hash=self.registry_snapshot_hash,
        )

    def to_dict(self) -> dict[str, Any]:
        payload = self.to_header_dict()
        payload["block_hash"] = self.block_hash
        return payload

    @classmethod
    def from_dict(cls, data: Any) -> "LedgerBlock":
        if not isinstance(data, dict):
            raise LedgerValidationError("LedgerBlock must be a JSON object.")
        expected = {
            "block_version",
            "chain_id",
            "height",
            "previous_block_hash",
            "block_timestamp",
            "proposer_id",
            "event_count",
            "event_ids",
            "event_hashes",
            "merkle_root",
            "registry_snapshot_hash",
            "block_hash",
        }
        if set(data.keys()) != expected:
            raise LedgerValidationError("LedgerBlock has missing or extra keys.")
        return cls(
            block_version=data["block_version"],
            chain_id=data["chain_id"],
            height=data["height"],
            previous_block_hash=data["previous_block_hash"],
            block_timestamp=data["block_timestamp"],
            proposer_id=data["proposer_id"],
            event_count=data["event_count"],
            event_ids=tuple(data["event_ids"]) if isinstance(data["event_ids"], list) else data["event_ids"],
            event_hashes=tuple(data["event_hashes"]) if isinstance(data["event_hashes"], list) else data["event_hashes"],
            merkle_root=data["merkle_root"],
            registry_snapshot_hash=data["registry_snapshot_hash"],
            block_hash=data["block_hash"],
        )


def build_genesis_block(
    *,
    chain_id: str,
    schema_version: str,
    quorum_threshold: int,
    validator_count: int,
    validators: tuple[GenesisValidatorEntry, ...],
    registry_authority: RegistryAuthorityPublic,
    genesis_timestamp: str,
) -> LedgerBlock:
    """Build deterministic height-0 genesis block derived from trusted genesis configuration."""
    ts = normalize_utc_timestamp(genesis_timestamp)
    commitment = compute_genesis_commitment(
        chain_id=chain_id,
        schema_version=schema_version,
        quorum_threshold=quorum_threshold,
        validator_count=validator_count,
        validators=validators,
        registry_authority=registry_authority,
        genesis_timestamp=ts,
    )
    header = build_block_header_dict(
        block_version=BLOCK_VERSION,
        chain_id=chain_id,
        height=0,
        previous_block_hash=ZERO_PREV_HASH,
        block_timestamp=ts,
        proposer_id=GENESIS_PROPOSER_ID,
        event_count=0,
        event_ids=[],
        event_hashes=[],
        merkle_root=commitment,
        registry_snapshot_hash=ZERO_PREV_HASH,
    )
    block_hash = compute_block_hash(header)
    return LedgerBlock(**header, block_hash=block_hash)


def build_proposal_block(
    *,
    height: int,
    previous_block_hash: str,
    proposer_id: str,
    signed_records: list[SignedProvenanceRecord],
    registry_snapshot_hash: str,
    block_timestamp: str | None = None,
    chain_id: str = LEDGER_CHAIN_ID,
) -> tuple[LedgerBlock, tuple[SignedProvenanceRecord, ...]]:
    """Build a deterministically ordered proposal block and ordered signed provenance tuple."""
    if height < 1:
        raise LedgerValidationError("Proposal block height must be >= 1.")
    if not signed_records:
        raise LedgerValidationError("Proposal block must include at least one signed provenance event.")

    ordered = tuple(sorted(signed_records, key=lambda rec: rec.event.event_id))
    event_ids = [rec.event.event_id for rec in ordered]
    if len(set(event_ids)) != len(event_ids):
        raise LedgerValidationError("Duplicate provenance event_id values in proposal.")
    event_hashes = [rec.event_hash_hex() for rec in ordered]
    merkle_root = compute_merkle_root(event_hashes)
    ts = normalize_utc_timestamp(block_timestamp)

    header = build_block_header_dict(
        block_version=BLOCK_VERSION,
        chain_id=chain_id,
        height=height,
        previous_block_hash=previous_block_hash,
        block_timestamp=ts,
        proposer_id=proposer_id,
        event_count=len(event_ids),
        event_ids=event_ids,
        event_hashes=event_hashes,
        merkle_root=merkle_root,
        registry_snapshot_hash=registry_snapshot_hash,
    )
    block_hash = compute_block_hash(header)
    block = LedgerBlock(**header, block_hash=block_hash)
    return block, ordered


def vote_signing_payload(*, chain_id: str, height: int, block_hash: str) -> dict[str, Any]:
    """Canonical payload signed by each validator for a given block height and hash."""
    return {
        "chain_id": _require_non_empty_str(chain_id, "chain_id"),
        "height": _require_int(height, "height", minimum=1),
        "block_hash": _require_hex64(block_hash, "block_hash"),
    }


@dataclass(frozen=True)
class ValidatorVote:
    """Single validator's detached ML-DSA-65 signature over `(chain_id, height, block_hash)`."""

    validator_id: str
    chain_id: str
    height: int
    block_hash: str
    signature_algorithm: str
    key_fingerprint: str
    signature_b64: str
    domain: str
    voted_at: str

    def __post_init__(self) -> None:
        vid = _require_non_empty_str(self.validator_id, "validator_id")
        cid = _require_non_empty_str(self.chain_id, "chain_id")
        if cid != LEDGER_CHAIN_ID:
            raise LedgerValidationError(f"Unsupported vote chain_id {cid!r}.")
        height = _require_int(self.height, "height", minimum=1)
        bh = _require_hex64(self.block_hash, "block_hash")
        alg = _require_non_empty_str(self.signature_algorithm, "signature_algorithm")
        if alg != SIGNATURE_ALGORITHM:
            raise LedgerValidationError(f"Unsupported validator signature algorithm {alg!r}.")
        fp = _require_hex64(self.key_fingerprint, "key_fingerprint")
        _decode_b64_exact(self.signature_b64, "signature_b64", SIGNATURE_BYTES)
        dom = _require_non_empty_str(self.domain, "domain")
        if dom != VALIDATOR_VOTE_DOMAIN:
            raise LedgerValidationError(f"Unsupported vote domain {dom!r}.")
        vt = normalize_utc_timestamp(self.voted_at)

        object.__setattr__(self, "validator_id", vid)
        object.__setattr__(self, "chain_id", cid)
        object.__setattr__(self, "block_hash", bh)
        object.__setattr__(self, "signature_algorithm", alg)
        object.__setattr__(self, "key_fingerprint", fp)
        object.__setattr__(self, "domain", dom)
        object.__setattr__(self, "voted_at", vt)
        _ = height

    @property
    def signature_bytes(self) -> bytes:
        return base64.b64decode(self.signature_b64.encode("ascii"), validate=True)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Any) -> "ValidatorVote":
        if not isinstance(data, dict):
            raise LedgerValidationError("ValidatorVote must be a JSON object.")
        expected = {
            "validator_id",
            "chain_id",
            "height",
            "block_hash",
            "signature_algorithm",
            "key_fingerprint",
            "signature_b64",
            "domain",
            "voted_at",
        }
        if set(data.keys()) != expected:
            raise LedgerValidationError("ValidatorVote has missing or extra keys.")
        return cls(**{k: data[k] for k in expected})


def sign_validator_vote(
    *,
    validator_id: str,
    chain_id: str,
    height: int,
    block_hash: str,
    dsa_secret_key: bytes,
    dsa_public_key: bytes,
    voted_at: str | None = None,
) -> ValidatorVote:
    """Create a canonical ML-DSA-65 validator signature bound to `(chain_id, height, block_hash)`."""
    payload = vote_signing_payload(chain_id=chain_id, height=height, block_hash=block_hash)
    signature = sign_payload(dsa_secret_key, payload, domain=VALIDATOR_VOTE_DOMAIN)
    fp = public_key_fingerprint(dsa_public_key)
    vote = ValidatorVote(
        validator_id=validator_id,
        chain_id=chain_id,
        height=height,
        block_hash=block_hash,
        signature_algorithm=SIGNATURE_ALGORITHM,
        key_fingerprint=fp,
        signature_b64=base64.b64encode(signature).decode("ascii"),
        domain=VALIDATOR_VOTE_DOMAIN,
        voted_at=normalize_utc_timestamp(voted_at),
    )
    if not verify_payload(
        dsa_public_key, payload, signature, domain=VALIDATOR_VOTE_DOMAIN
    ):
        raise LedgerValidationError("Self-verification of newly signed validator vote failed.")
    return vote


def verify_validator_vote(vote: ValidatorVote, genesis_config: GenesisConfig) -> bool:
    """Verify that a ValidatorVote matches a trusted genesis validator and verifies under ML-DSA-65."""
    if not isinstance(vote, ValidatorVote):
        return False
    entry = genesis_config.get_validator(vote.validator_id)
    if entry is None:
        return False
    if vote.chain_id != genesis_config.chain_id:
        return False
    if vote.key_fingerprint != entry.dsa_key_fingerprint:
        return False
    if vote.signature_algorithm != entry.dsa_algorithm:
        return False

    payload = vote_signing_payload(
        chain_id=vote.chain_id,
        height=vote.height,
        block_hash=vote.block_hash,
    )
    return verify_payload(
        entry.dsa_public_key_bytes,
        payload,
        vote.signature_bytes,
        domain=vote.domain,
    )


@dataclass(frozen=True)
class QuorumCertificate:
    """3-of-4 threshold signature certificate proving >= 3 distinct genesis validators approved a block."""

    chain_id: str
    height: int
    block_hash: str
    threshold: int
    signatures: tuple[ValidatorVote, ...]

    def __post_init__(self) -> None:
        cid = _require_non_empty_str(self.chain_id, "chain_id")
        if cid != LEDGER_CHAIN_ID:
            raise LedgerValidationError(f"Unsupported certificate chain_id {cid!r}.")
        height = _require_int(self.height, "height", minimum=1)
        bh = _require_hex64(self.block_hash, "block_hash")
        threshold = _require_int(self.threshold, "threshold", minimum=QUORUM_THRESHOLD)
        if threshold != QUORUM_THRESHOLD:
            raise LedgerValidationError(
                f"Certificate threshold must equal {QUORUM_THRESHOLD}, got {threshold}."
            )
        if not isinstance(self.signatures, (tuple, list)):
            raise LedgerValidationError("Certificate signatures must be a list or tuple.")
        ordered = tuple(sorted(self.signatures, key=lambda v: v.validator_id))
        if len(ordered) < QUORUM_THRESHOLD:
            raise LedgerValidationError(
                f"Quorum certificate requires at least {QUORUM_THRESHOLD} validator signatures, got {len(ordered)}."
            )

        seen_ids: set[str] = set()
        seen_fps: set[str] = set()
        for vote in ordered:
            if not isinstance(vote, ValidatorVote):
                raise LedgerValidationError("Certificate signatures must contain ValidatorVote objects.")
            if vote.chain_id != cid or vote.height != height or vote.block_hash != bh:
                raise LedgerValidationError(
                    "Certificate vote metadata does not match certificate chain_id/height/block_hash."
                )
            if vote.validator_id in seen_ids or vote.key_fingerprint in seen_fps:
                raise LedgerValidationError(
                    f"Duplicate validator signature in certificate for {vote.validator_id}."
                )
            seen_ids.add(vote.validator_id)
            seen_fps.add(vote.key_fingerprint)

        object.__setattr__(self, "chain_id", cid)
        object.__setattr__(self, "block_hash", bh)
        object.__setattr__(self, "signatures", ordered)

    def to_dict(self) -> dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "height": self.height,
            "block_hash": self.block_hash,
            "threshold": self.threshold,
            "signatures": [v.to_dict() for v in self.signatures],
        }

    @classmethod
    def from_dict(cls, data: Any) -> "QuorumCertificate":
        if not isinstance(data, dict):
            raise LedgerValidationError("QuorumCertificate must be a JSON object.")
        expected = {"chain_id", "height", "block_hash", "threshold", "signatures"}
        if set(data.keys()) != expected:
            raise LedgerValidationError("QuorumCertificate has missing or extra keys.")
        votes = [ValidatorVote.from_dict(item) for item in data["signatures"]]
        return cls(
            chain_id=data["chain_id"],
            height=data["height"],
            block_hash=data["block_hash"],
            threshold=data["threshold"],
            signatures=tuple(votes),
        )


def verify_quorum_certificate(
    certificate: QuorumCertificate,
    *,
    block: LedgerBlock,
    genesis_config: GenesisConfig,
) -> bool:
    """Verify certificate binding, distinct validator identities, >= 3 signatures, and ML-DSA-65 validity."""
    if not isinstance(certificate, QuorumCertificate) or not isinstance(block, LedgerBlock):
        return False
    if block.height < 1:
        return False
    if (
        certificate.chain_id != block.chain_id
        or certificate.chain_id != genesis_config.chain_id
        or certificate.height != block.height
        or certificate.block_hash != block.block_hash
    ):
        return False
    if len(certificate.signatures) < genesis_config.quorum_threshold:
        return False

    seen_validators: set[str] = set()
    for vote in certificate.signatures:
        if vote.validator_id in seen_validators:
            return False
        if not verify_validator_vote(vote, genesis_config):
            return False
        seen_validators.add(vote.validator_id)

    return len(seen_validators) >= genesis_config.quorum_threshold


@dataclass(frozen=True)
class TrustedRecipientEntry:
    recipient_id: str
    dsa_algorithm: str
    dsa_public_key_b64: str
    dsa_key_fingerprint: str
    status: str

    def __post_init__(self) -> None:
        rid = _require_uuid_str(self.recipient_id, "recipient_id")
        alg = _require_non_empty_str(self.dsa_algorithm, "dsa_algorithm")
        if alg != SIGNATURE_ALGORITHM:
            raise LedgerValidationError(f"Unsupported recipient signature algorithm {alg!r}.")
        pub = _decode_b64_exact(self.dsa_public_key_b64, "dsa_public_key_b64", PUBLIC_KEY_BYTES)
        fp = _require_hex64(self.dsa_key_fingerprint, "dsa_key_fingerprint")
        if public_key_fingerprint(pub) != fp:
            raise LedgerValidationError(
                f"Registry recipient {rid} fingerprint mismatch against public key."
            )
        status_val = _require_non_empty_str(self.status, "status")
        if status_val not in {"active", "inactive", "revoked"}:
            raise LedgerValidationError(f"Invalid recipient registry status {status_val!r}.")
        object.__setattr__(self, "recipient_id", rid)
        object.__setattr__(self, "dsa_algorithm", alg)
        object.__setattr__(self, "dsa_key_fingerprint", fp)
        object.__setattr__(self, "status", status_val)

    @property
    def dsa_public_key_bytes(self) -> bytes:
        return base64.b64decode(self.dsa_public_key_b64.encode("ascii"), validate=True)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Any) -> "TrustedRecipientEntry":
        if not isinstance(data, dict):
            raise LedgerValidationError("TrustedRecipientEntry must be a JSON object.")
        expected = {
            "recipient_id",
            "dsa_algorithm",
            "dsa_public_key_b64",
            "dsa_key_fingerprint",
            "status",
        }
        if set(data.keys()) != expected:
            raise LedgerValidationError("TrustedRecipientEntry has missing or extra keys.")
        return cls(**{k: data[k] for k in expected})


@dataclass(frozen=True)
class TrustedDocumentEntry:
    document_id: str
    original_sha256: str
    encryption_algorithm: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "document_id", _require_uuid_str(self.document_id, "document_id"))
        object.__setattr__(
            self, "original_sha256", _require_hex64(self.original_sha256, "original_sha256")
        )
        object.__setattr__(
            self,
            "encryption_algorithm",
            _require_non_empty_str(self.encryption_algorithm, "encryption_algorithm"),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Any) -> "TrustedDocumentEntry":
        if not isinstance(data, dict):
            raise LedgerValidationError("TrustedDocumentEntry must be a JSON object.")
        expected = {"document_id", "original_sha256", "encryption_algorithm"}
        if set(data.keys()) != expected:
            raise LedgerValidationError("TrustedDocumentEntry has missing or extra keys.")
        return cls(**{k: data[k] for k in expected})


@dataclass(frozen=True)
class TrustedDistributionEntry:
    document_id: str
    recipient_id: str
    kem_algorithm: str
    hkdf_algorithm: str
    status: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "document_id", _require_uuid_str(self.document_id, "document_id"))
        object.__setattr__(
            self, "recipient_id", _require_uuid_str(self.recipient_id, "recipient_id")
        )
        object.__setattr__(
            self, "kem_algorithm", _require_non_empty_str(self.kem_algorithm, "kem_algorithm")
        )
        object.__setattr__(
            self, "hkdf_algorithm", _require_non_empty_str(self.hkdf_algorithm, "hkdf_algorithm")
        )
        object.__setattr__(self, "status", _require_non_empty_str(self.status, "status"))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Any) -> "TrustedDistributionEntry":
        if not isinstance(data, dict):
            raise LedgerValidationError("TrustedDistributionEntry must be a JSON object.")
        expected = {"document_id", "recipient_id", "kem_algorithm", "hkdf_algorithm", "status"}
        if set(data.keys()) != expected:
            raise LedgerValidationError("TrustedDistributionEntry has missing or extra keys.")
        return cls(**{k: data[k] for k in expected})


@dataclass(frozen=True)
class TrustedRegistrySnapshot:
    """Canonical registry snapshot containing recipient keys, document hashes, and distributions."""

    snapshot_version: str
    chain_id: str
    snapshot_sequence: int
    generated_at: str
    recipients: tuple[TrustedRecipientEntry, ...]
    documents: tuple[TrustedDocumentEntry, ...]
    distributions: tuple[TrustedDistributionEntry, ...]

    def __post_init__(self) -> None:
        sv = _require_non_empty_str(self.snapshot_version, "snapshot_version")
        if sv != REGISTRY_SNAPSHOT_VERSION:
            raise LedgerValidationError(f"Unsupported snapshot_version {sv!r}.")
        cid = _require_non_empty_str(self.chain_id, "chain_id")
        if cid != LEDGER_CHAIN_ID:
            raise LedgerValidationError(f"Unsupported snapshot chain_id {cid!r}.")
        seq = _require_int(self.snapshot_sequence, "snapshot_sequence", minimum=1)
        ts = normalize_utc_timestamp(self.generated_at)

        recs = tuple(sorted(self.recipients, key=lambda r: r.recipient_id))
        docs = tuple(sorted(self.documents, key=lambda d: d.document_id))
        dists = tuple(
            sorted(self.distributions, key=lambda item: (item.document_id, item.recipient_id))
        )
        if len({r.recipient_id for r in recs}) != len(recs):
            raise LedgerValidationError("Duplicate recipient_id entries in registry snapshot.")
        if len({d.document_id for d in docs}) != len(docs):
            raise LedgerValidationError("Duplicate document_id entries in registry snapshot.")
        if len({(d.document_id, d.recipient_id) for d in dists}) != len(dists):
            raise LedgerValidationError("Duplicate distribution pairs in registry snapshot.")

        object.__setattr__(self, "snapshot_version", sv)
        object.__setattr__(self, "chain_id", cid)
        object.__setattr__(self, "snapshot_sequence", seq)
        object.__setattr__(self, "generated_at", ts)
        object.__setattr__(self, "recipients", recs)
        object.__setattr__(self, "documents", docs)
        object.__setattr__(self, "distributions", dists)

    def to_dict(self) -> dict[str, Any]:
        return {
            "snapshot_version": self.snapshot_version,
            "chain_id": self.chain_id,
            "snapshot_sequence": self.snapshot_sequence,
            "generated_at": self.generated_at,
            "recipients": [r.to_dict() for r in self.recipients],
            "documents": [d.to_dict() for d in self.documents],
            "distributions": [item.to_dict() for item in self.distributions],
        }

    def hash_hex(self) -> str:
        return sha256_hex(canonical_serialize(self.to_dict()))

    def get_recipient(self, recipient_id: str) -> TrustedRecipientEntry | None:
        for item in self.recipients:
            if item.recipient_id == recipient_id:
                return item
        return None

    def get_document(self, document_id: str) -> TrustedDocumentEntry | None:
        for item in self.documents:
            if item.document_id == document_id:
                return item
        return None

    def get_distribution(
        self, document_id: str, recipient_id: str
    ) -> TrustedDistributionEntry | None:
        for item in self.distributions:
            if item.document_id == document_id and item.recipient_id == recipient_id:
                return item
        return None

    @classmethod
    def from_dict(cls, data: Any) -> "TrustedRegistrySnapshot":
        if not isinstance(data, dict):
            raise LedgerValidationError("TrustedRegistrySnapshot must be a JSON object.")
        expected = {
            "snapshot_version",
            "chain_id",
            "snapshot_sequence",
            "generated_at",
            "recipients",
            "documents",
            "distributions",
        }
        if set(data.keys()) != expected:
            raise LedgerValidationError("TrustedRegistrySnapshot has missing or extra keys.")
        return cls(
            snapshot_version=data["snapshot_version"],
            chain_id=data["chain_id"],
            snapshot_sequence=data["snapshot_sequence"],
            generated_at=data["generated_at"],
            recipients=tuple(TrustedRecipientEntry.from_dict(r) for r in data["recipients"]),
            documents=tuple(TrustedDocumentEntry.from_dict(d) for d in data["documents"]),
            distributions=tuple(
                TrustedDistributionEntry.from_dict(item) for item in data["distributions"]
            ),
        )


@dataclass(frozen=True)
class SignedRegistrySnapshot:
    """ML-DSA-65 signed registry snapshot authenticated against genesis registry authority."""

    snapshot: TrustedRegistrySnapshot
    snapshot_sha256: str
    authority_id: str
    signature_algorithm: str
    authority_fingerprint: str
    signature_b64: str
    domain: str = REGISTRY_SNAPSHOT_DOMAIN

    def __post_init__(self) -> None:
        if not isinstance(self.snapshot, TrustedRegistrySnapshot):
            raise LedgerValidationError("snapshot must be TrustedRegistrySnapshot.")
        sh = _require_hex64(self.snapshot_sha256, "snapshot_sha256")
        if sh != self.snapshot.hash_hex():
            raise LedgerValidationError(
                "snapshot_sha256 does not match canonical hash of snapshot payload."
            )
        aid = _require_non_empty_str(self.authority_id, "authority_id")
        alg = _require_non_empty_str(self.signature_algorithm, "signature_algorithm")
        if alg != SIGNATURE_ALGORITHM:
            raise LedgerValidationError(f"Unsupported registry snapshot algorithm {alg!r}.")
        afp = _require_hex64(self.authority_fingerprint, "authority_fingerprint")
        _decode_b64_exact(self.signature_b64, "signature_b64", SIGNATURE_BYTES)
        dom = _require_non_empty_str(self.domain, "domain")
        if dom != REGISTRY_SNAPSHOT_DOMAIN:
            raise LedgerValidationError(f"Unsupported registry snapshot domain {dom!r}.")

        object.__setattr__(self, "snapshot_sha256", sh)
        object.__setattr__(self, "authority_id", aid)
        object.__setattr__(self, "signature_algorithm", alg)
        object.__setattr__(self, "authority_fingerprint", afp)
        object.__setattr__(self, "domain", dom)

    @property
    def signature_bytes(self) -> bytes:
        return base64.b64decode(self.signature_b64.encode("ascii"), validate=True)

    def to_dict(self) -> dict[str, Any]:
        return {
            "snapshot": self.snapshot.to_dict(),
            "snapshot_sha256": self.snapshot_sha256,
            "authority_id": self.authority_id,
            "signature_algorithm": self.signature_algorithm,
            "authority_fingerprint": self.authority_fingerprint,
            "signature_b64": self.signature_b64,
            "domain": self.domain,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "SignedRegistrySnapshot":
        if not isinstance(data, dict):
            raise LedgerValidationError("SignedRegistrySnapshot must be a JSON object.")
        expected = {
            "snapshot",
            "snapshot_sha256",
            "authority_id",
            "signature_algorithm",
            "authority_fingerprint",
            "signature_b64",
            "domain",
        }
        if set(data.keys()) != expected:
            raise LedgerValidationError("SignedRegistrySnapshot has missing or extra keys.")
        return cls(
            snapshot=TrustedRegistrySnapshot.from_dict(data["snapshot"]),
            snapshot_sha256=data["snapshot_sha256"],
            authority_id=data["authority_id"],
            signature_algorithm=data["signature_algorithm"],
            authority_fingerprint=data["authority_fingerprint"],
            signature_b64=data["signature_b64"],
            domain=data["domain"],
        )


def sign_registry_snapshot(
    snapshot: TrustedRegistrySnapshot,
    *,
    authority_id: str,
    dsa_secret_key: bytes,
    dsa_public_key: bytes,
) -> SignedRegistrySnapshot:
    """Sign a canonical TrustedRegistrySnapshot with the trusted registry authority key."""
    fp = public_key_fingerprint(dsa_public_key)
    sig = sign_payload(dsa_secret_key, snapshot.to_dict(), domain=REGISTRY_SNAPSHOT_DOMAIN)
    signed = SignedRegistrySnapshot(
        snapshot=snapshot,
        snapshot_sha256=snapshot.hash_hex(),
        authority_id=authority_id,
        signature_algorithm=SIGNATURE_ALGORITHM,
        authority_fingerprint=fp,
        signature_b64=base64.b64encode(sig).decode("ascii"),
        domain=REGISTRY_SNAPSHOT_DOMAIN,
    )
    if not verify_payload(
        dsa_public_key, snapshot.to_dict(), sig, domain=REGISTRY_SNAPSHOT_DOMAIN
    ):
        raise LedgerValidationError("Self-verification of signed registry snapshot failed.")
    return signed


def verify_signed_registry_snapshot(
    signed_snapshot: SignedRegistrySnapshot,
    genesis_config: GenesisConfig,
) -> bool:
    """Verify signed registry snapshot against pinned genesis registry authority public key."""
    if not isinstance(signed_snapshot, SignedRegistrySnapshot):
        return False
    auth = genesis_config.registry_authority
    if signed_snapshot.snapshot.chain_id != genesis_config.chain_id:
        return False
    if signed_snapshot.authority_id != auth.authority_id:
        return False
    if signed_snapshot.authority_fingerprint != auth.dsa_key_fingerprint:
        return False
    if signed_snapshot.signature_algorithm != auth.dsa_algorithm:
        return False
    return verify_payload(
        auth.dsa_public_key_bytes,
        signed_snapshot.snapshot.to_dict(),
        signed_snapshot.signature_bytes,
        domain=signed_snapshot.domain,
    )


def validate_provenance_event_against_registry(
    record: SignedProvenanceRecord,
    snapshot: TrustedRegistrySnapshot,
    *,
    pinned_recipient_fingerprint: str | None = None,
) -> None:
    """Validate one signed provenance event independently against trusted registry state.

    Notice: revoked recipients remain valid if their registered public key and
    original document distribution link validate properly, so revocation cannot
    erase historical attribution.
    """
    if not isinstance(record, SignedProvenanceRecord):
        raise LedgerValidationError("Expected a SignedProvenanceRecord instance.")
    ev = record.event
    recipient = snapshot.get_recipient(ev.recipient_id)
    if recipient is None:
        raise LedgerValidationError(
            f"Recipient {ev.recipient_id} not present in trusted registry snapshot."
        )
    if recipient.dsa_key_fingerprint != ev.key_fingerprint:
        raise LedgerValidationError(
            f"Event key_fingerprint {ev.key_fingerprint} does not match trusted registry fingerprint for {ev.recipient_id}."
        )
    if (
        pinned_recipient_fingerprint is not None
        and pinned_recipient_fingerprint != recipient.dsa_key_fingerprint
    ):
        raise LedgerValidationError(
            f"Snapshot public key fingerprint changed unexpectedly for pinned recipient {ev.recipient_id}."
        )

    document = snapshot.get_document(ev.document_id)
    if document is None:
        raise LedgerValidationError(
            f"Document {ev.document_id} not present in trusted registry snapshot."
        )
    if document.original_sha256 != ev.original_sha256:
        raise LedgerValidationError(
            f"Event original_sha256 does not match registered document {ev.document_id}."
        )
    if document.encryption_algorithm != ev.encryption_algorithm:
        raise LedgerValidationError(
            f"Event encryption_algorithm {ev.encryption_algorithm!r} mismatches registered {document.encryption_algorithm!r}."
        )

    dist = snapshot.get_distribution(ev.document_id, ev.recipient_id)
    if dist is None:
        raise LedgerValidationError(
            f"No authorized distribution binds document {ev.document_id} to recipient {ev.recipient_id}."
        )
    if dist.kem_algorithm != ev.kem_algorithm or dist.hkdf_algorithm != ev.kdf_algorithm:
        raise LedgerValidationError(
            "Event KEM/KDF algorithms do not match registered distribution parameters."
        )

    try:
        verified = verify_signed_provenance_record(
            record,
            dsa_public_key=recipient.dsa_public_key_bytes,
            expected_fingerprint=recipient.dsa_key_fingerprint,
        )
    except ProvenanceValidationError as exc:
        raise LedgerValidationError(str(exc)) from exc

    if not verified:
        raise LedgerValidationError(
            f"Recipient ML-DSA-65 signature invalid for provenance event {ev.event_id}."
        )


@dataclass(frozen=True)
class CommittedLedgerBlock:
    """Self-contained committed ledger block + 3-of-4 validator certificate + provenance records."""

    block: LedgerBlock
    certificate: QuorumCertificate
    events: tuple[SignedProvenanceRecord, ...]
    signed_registry_snapshot: SignedRegistrySnapshot

    def __post_init__(self) -> None:
        if not isinstance(self.block, LedgerBlock):
            raise LedgerValidationError("block must be LedgerBlock.")
        if self.block.height < 1:
            raise LedgerValidationError("CommittedLedgerBlock applies to height >= 1 blocks.")
        if not isinstance(self.certificate, QuorumCertificate):
            raise LedgerValidationError("certificate must be QuorumCertificate.")
        if not isinstance(self.signed_registry_snapshot, SignedRegistrySnapshot):
            raise LedgerValidationError("signed_registry_snapshot must be SignedRegistrySnapshot.")
        if self.block.registry_snapshot_hash != self.signed_registry_snapshot.snapshot_sha256:
            raise LedgerValidationError(
                "Committed block registry_snapshot_hash mismatches embedded snapshot."
            )
        if not isinstance(self.events, (tuple, list)):
            raise LedgerValidationError("events must be a sequence of SignedProvenanceRecord.")
        ordered = tuple(sorted(self.events, key=lambda rec: rec.event.event_id))
        if tuple(rec.event.event_id for rec in ordered) != self.block.event_ids:
            raise LedgerValidationError("Committed events do not match block.event_ids order.")
        if tuple(rec.event_hash_hex() for rec in ordered) != self.block.event_hashes:
            raise LedgerValidationError("Committed events do not match block.event_hashes.")
        object.__setattr__(self, "events", ordered)

    def to_dict(self) -> dict[str, Any]:
        return {
            "block": self.block.to_dict(),
            "certificate": self.certificate.to_dict(),
            "events": [rec.to_dict() for rec in self.events],
            "signed_registry_snapshot": self.signed_registry_snapshot.to_dict(),
        }

    def canonical_json(self) -> str:
        return canonical_json_str(self.to_dict())

    @classmethod
    def from_dict(cls, data: Any) -> "CommittedLedgerBlock":
        if not isinstance(data, dict):
            raise LedgerValidationError("CommittedLedgerBlock must be a JSON object.")
        expected = {"block", "certificate", "events", "signed_registry_snapshot"}
        if set(data.keys()) != expected:
            raise LedgerValidationError("CommittedLedgerBlock has missing or extra keys.")
        return cls(
            block=LedgerBlock.from_dict(data["block"]),
            certificate=QuorumCertificate.from_dict(data["certificate"]),
            events=tuple(SignedProvenanceRecord.from_dict(item) for item in data["events"]),
            signed_registry_snapshot=SignedRegistrySnapshot.from_dict(
                data["signed_registry_snapshot"]
            ),
        )
