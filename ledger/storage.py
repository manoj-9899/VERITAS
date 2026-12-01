"""Independent per-validator persistent SQLite chain storage, vote locks, and tamper verification."""

from __future__ import annotations

from contextlib import contextmanager
import json
import os
from pathlib import Path
import sqlite3
from typing import Any, Iterator

from crypto_engine.signatures import SIGNATURE_ALGORITHM
from ledger.exceptions import (
    ChainConflictError,
    ChainTamperError,
    ProposalValidationError,
    ValidatorStorageError,
    VoteLockConflictError,
)
from ledger.keystore import ValidatorIdentity
from shared.ledger import (
    VALIDATOR_VOTE_DOMAIN,
    CommittedLedgerBlock,
    GenesisConfig,
    LedgerBlock,
    LedgerValidationError,
    QuorumCertificate,
    SignedRegistrySnapshot,
    ValidatorVote,
    sign_validator_vote,
    validate_provenance_event_against_registry,
    verify_quorum_certificate,
    verify_signed_registry_snapshot,
)
from shared.provenance import SignedProvenanceRecord, normalize_utc_timestamp

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS node_meta (
    meta_key TEXT PRIMARY KEY,
    meta_value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS height_votes (
    height INTEGER PRIMARY KEY CHECK (height >= 1),
    chain_id TEXT NOT NULL,
    block_hash TEXT NOT NULL,
    validator_id TEXT NOT NULL,
    key_fingerprint TEXT NOT NULL,
    signature_b64 TEXT NOT NULL,
    voted_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS committed_blocks (
    height INTEGER PRIMARY KEY CHECK (height >= 0),
    chain_id TEXT NOT NULL,
    block_hash TEXT NOT NULL UNIQUE,
    previous_block_hash TEXT NOT NULL,
    block_timestamp TEXT NOT NULL,
    proposer_id TEXT NOT NULL,
    event_count INTEGER NOT NULL CHECK (event_count >= 0),
    merkle_root TEXT NOT NULL,
    registry_snapshot_hash TEXT NOT NULL,
    block_json TEXT NOT NULL,
    certificate_json TEXT,
    events_json TEXT NOT NULL,
    snapshot_json TEXT,
    committed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS anchored_events (
    event_id TEXT PRIMARY KEY,
    block_height INTEGER NOT NULL REFERENCES committed_blocks(height),
    block_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL,
    document_id TEXT NOT NULL,
    recipient_id TEXT NOT NULL,
    watermark_id TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS trusted_recipients_pin (
    recipient_id TEXT PRIMARY KEY,
    dsa_key_fingerprint TEXT NOT NULL,
    dsa_public_key_b64 TEXT NOT NULL,
    first_seen_height INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS trusted_snapshots (
    snapshot_hash TEXT PRIMARY KEY,
    snapshot_sequence INTEGER NOT NULL,
    snapshot_json TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);
"""


class ValidatorLedgerStore:
    """Isolated SQLite storage manager for one independent validator node."""

    def __init__(
        self,
        db_path: Path,
        *,
        genesis_config: GenesisConfig,
        validator_id: str,
    ) -> None:
        self.db_path = db_path
        self.genesis_config = genesis_config
        self.validator_id = validator_id
        entry = genesis_config.get_validator(validator_id)
        if entry is None:
            raise ValidatorStorageError(
                f"Validator {validator_id!r} is absent from genesis configuration."
            )
        self.validator_entry = entry

    @contextmanager
    def _connect(self, *, immediate: bool = False) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=10.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys=ON;")
            conn.execute("PRAGMA busy_timeout=5000;")
            if immediate:
                conn.execute("BEGIN IMMEDIATE;")
            else:
                conn.execute("BEGIN;")
            yield conn
            if conn.in_transaction:
                conn.execute("COMMIT;")
        except Exception:
            if conn.in_transaction:
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
            raise
        finally:
            conn.close()

    def initialize_fresh(self, *, overwrite: bool = False) -> LedgerBlock:
        """Create a fresh SQLite ledger DB seeded with genesis block height 0."""
        if self.db_path.exists():
            if not overwrite:
                raise ValidatorStorageError(
                    f"Validator ledger database already exists at {self.db_path}; refusing silent reinitialization."
                )
            self.db_path.unlink()
            for suffix in ("-wal", "-shm"):
                extra = Path(f"{self.db_path}{suffix}")
                if extra.exists():
                    extra.unlink()

        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.db_path.parent, 0o700)
        except OSError:
            pass

        genesis_block = self.genesis_config.build_genesis_block()
        now_ts = normalize_utc_timestamp()
        with self._connect(immediate=True) as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.executescript(_SCHEMA_SQL)
            meta_rows = [
                ("chain_id", self.genesis_config.chain_id),
                ("validator_id", self.validator_id),
                ("key_fingerprint", self.validator_entry.dsa_key_fingerprint),
                ("genesis_block_hash", self.genesis_config.genesis_block_hash),
                ("initialized_at", now_ts),
            ]
            conn.executemany(
                "INSERT INTO node_meta (meta_key, meta_value) VALUES (?, ?)",
                meta_rows,
            )
            conn.execute(
                """
                INSERT INTO committed_blocks (
                    height, chain_id, block_hash, previous_block_hash, block_timestamp,
                    proposer_id, event_count, merkle_root, registry_snapshot_hash,
                    block_json, certificate_json, events_json, snapshot_json, committed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    0,
                    genesis_block.chain_id,
                    genesis_block.block_hash,
                    genesis_block.previous_block_hash,
                    genesis_block.block_timestamp,
                    genesis_block.proposer_id,
                    0,
                    genesis_block.merkle_root,
                    genesis_block.registry_snapshot_hash,
                    json.dumps(genesis_block.to_dict(), sort_keys=True),
                    None,
                    "[]",
                    None,
                    now_ts,
                ),
            )
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass
        return genesis_block

    def verify_ready(self) -> dict[str, Any]:
        """Ensure DB exists cleanly, matches genesis meta, and passes full chain verification."""
        if not self.db_path.is_file():
            raise ValidatorStorageError(
                f"Validator DB missing at {self.db_path}. Initialize validators explicitly; refusing silent creation."
            )
        return self.verify_chain_from_genesis()

    def get_tip(self) -> dict[str, Any]:
        """Return current committed height and block hash."""
        if not self.db_path.is_file():
            raise ValidatorStorageError(f"Validator DB missing at {self.db_path}.")
        with self._connect() as conn:
            row = conn.execute(
                "SELECT height, block_hash, chain_id, block_timestamp, event_count FROM committed_blocks ORDER BY height DESC LIMIT 1"
            ).fetchone()
            if row is None:
                raise ValidatorStorageError("committed_blocks is empty; genesis block missing.")
            total_events = conn.execute("SELECT COUNT(*) FROM anchored_events").fetchone()[0]
            return {
                "validator_id": self.validator_id,
                "chain_id": str(row["chain_id"]),
                "height": int(row["height"]),
                "tip_hash": str(row["block_hash"]),
                "tip_timestamp": str(row["block_timestamp"]),
                "anchored_events_count": int(total_events),
            }

    def list_votes(self) -> list[dict[str, Any]]:
        """Return persisted per-height vote locks."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT height, chain_id, block_hash, validator_id, key_fingerprint, signature_b64, voted_at FROM height_votes ORDER BY height ASC"
            ).fetchall()
            return [dict(row) for row in rows]

    def get_block_record(self, height: int) -> dict[str, Any] | None:
        """Fetch raw stored block/certificate bundle at given height."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM committed_blocks WHERE height = ?",
                (height,),
            ).fetchone()
            if row is None:
                return None
            return self._row_to_public_block_dict(row)

    def list_block_records(
        self,
        *,
        from_height: int = 0,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """List committed block records ordered ascending by height."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM committed_blocks WHERE height >= ? ORDER BY height ASC LIMIT ?",
                (from_height, limit),
            ).fetchall()
            return [self._row_to_public_block_dict(row) for row in rows]

    def get_committed_block(self, height: int) -> CommittedLedgerBlock | None:
        """Load a non-genesis CommittedLedgerBlock for catch-up replication."""
        if height < 1:
            raise ValidatorStorageError("CommittedLedgerBlock only applies to height >= 1.")
        with self._connect() as conn:
            row = conn.execute(
                "SELECT block_json, certificate_json, events_json, snapshot_json FROM committed_blocks WHERE height = ?",
                (height,),
            ).fetchone()
            if row is None:
                return None
            try:
                return CommittedLedgerBlock(
                    block=LedgerBlock.from_dict(json.loads(row["block_json"])),
                    certificate=QuorumCertificate.from_dict(json.loads(row["certificate_json"])),
                    events=tuple(
                        SignedProvenanceRecord.from_dict(item)
                        for item in json.loads(row["events_json"])
                    ),
                    signed_registry_snapshot=SignedRegistrySnapshot.from_dict(
                        json.loads(row["snapshot_json"])
                    ),
                )
            except (TypeError, ValueError, LedgerValidationError) as exc:
                raise ChainTamperError(
                    f"Stored committed block at height {height} is corrupted: {exc}"
                ) from exc

    def _row_to_public_block_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        block_obj = json.loads(row["block_json"])
        cert_obj = json.loads(row["certificate_json"]) if row["certificate_json"] else None
        events_obj = json.loads(row["events_json"])
        snapshot_obj = json.loads(row["snapshot_json"]) if row["snapshot_json"] else None
        return {
            "block": block_obj,
            "certificate": cert_obj,
            "events": events_obj,
            "signed_registry_snapshot": snapshot_obj,
            "committed_at": str(row["committed_at"]),
        }

    def vote_on_proposal(
        self,
        *,
        identity: ValidatorIdentity,
        block: LedgerBlock,
        signed_events: tuple[SignedProvenanceRecord, ...],
        signed_snapshot: SignedRegistrySnapshot,
    ) -> ValidatorVote:
        """Validate full proposal + provenance signatures and durably persist height vote before signing."""
        if identity.validator_id != self.validator_id:
            raise ProposalValidationError("Validator identity mismatch for this store.")

        self._validate_proposal_contents(
            block=block,
            signed_events=signed_events,
            signed_snapshot=signed_snapshot,
        )

        # Exclusive write transaction eliminates concurrent double-vote race conditions.
        with self._connect(immediate=True) as conn:
            self._check_node_meta_conn(conn)
            tip_row = conn.execute(
                "SELECT height, block_hash FROM committed_blocks ORDER BY height DESC LIMIT 1"
            ).fetchone()
            if tip_row is None:
                raise ValidatorStorageError("Genesis block missing from committed_blocks.")

            tip_height = int(tip_row["height"])
            tip_hash = str(tip_row["block_hash"])
            if block.height != tip_height + 1:
                raise ProposalValidationError(
                    f"Validator {self.validator_id} expected height {tip_height + 1}, got {block.height}."
                )
            if block.previous_block_hash != tip_hash:
                raise ProposalValidationError(
                    f"Validator {self.validator_id} previous_block_hash mismatch at height {block.height}."
                )

            # Enforce key-pinning & non-duplication against local DB state.
            self._check_events_and_pins_conn(
                conn=conn,
                signed_events=signed_events,
                signed_snapshot=signed_snapshot,
            )

            existing_vote = conn.execute(
                "SELECT block_hash, signature_b64, voted_at FROM height_votes WHERE height = ?",
                (block.height,),
            ).fetchone()
            if existing_vote is not None:
                locked_hash = str(existing_vote["block_hash"])
                if locked_hash == block.block_hash:
                    return ValidatorVote(
                        validator_id=self.validator_id,
                        chain_id=block.chain_id,
                        height=block.height,
                        block_hash=locked_hash,
                        signature_algorithm=SIGNATURE_ALGORITHM,
                        key_fingerprint=identity.key_fingerprint,
                        signature_b64=str(existing_vote["signature_b64"]),
                        domain=VALIDATOR_VOTE_DOMAIN,
                        voted_at=str(existing_vote["voted_at"]),
                    )
                raise VoteLockConflictError(
                    f"Validator {self.validator_id} already voted for block_hash={locked_hash} at height={block.height}; "
                    f"refusing conflicting proposal {block.block_hash}."
                )

            vote = sign_validator_vote(
                validator_id=self.validator_id,
                chain_id=block.chain_id,
                height=block.height,
                block_hash=block.block_hash,
                dsa_secret_key=identity.keypair.secret_key,
                dsa_public_key=identity.keypair.public_key,
            )

            # Durable write inside BEGIN IMMEDIATE transaction BEFORE returning signature.
            conn.execute(
                """
                INSERT INTO height_votes (
                    height, chain_id, block_hash, validator_id,
                    key_fingerprint, signature_b64, voted_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    vote.height,
                    vote.chain_id,
                    vote.block_hash,
                    vote.validator_id,
                    vote.key_fingerprint,
                    vote.signature_b64,
                    vote.voted_at,
                ),
            )
            return vote

    def commit_blocks(
        self,
        blocks: list[CommittedLedgerBlock] | tuple[CommittedLedgerBlock, ...],
    ) -> dict[str, Any]:
        """Verify 3-of-4 certificates & provenance records and append committed blocks sequentially."""
        if not blocks:
            return self.get_tip()

        ordered = sorted(blocks, key=lambda b: b.block.height)
        for item in ordered:
            self._validate_committed_block(item)

        with self._connect(immediate=True) as conn:
            self._check_node_meta_conn(conn)
            for item in ordered:
                blk = item.block
                existing = conn.execute(
                    "SELECT block_hash FROM committed_blocks WHERE height = ?",
                    (blk.height,),
                ).fetchone()
                if existing is not None:
                    if str(existing["block_hash"]) == blk.block_hash:
                        continue
                    raise ChainConflictError(
                        f"Conflicting committed block at height {blk.height} on {self.validator_id}: "
                        f"existing={existing['block_hash']}, incoming={blk.block_hash}."
                    )

                tip_row = conn.execute(
                    "SELECT height, block_hash FROM committed_blocks ORDER BY height DESC LIMIT 1"
                ).fetchone()
                if tip_row is None:
                    raise ValidatorStorageError("Missing genesis block in committed_blocks.")
                tip_height = int(tip_row["height"])
                tip_hash = str(tip_row["block_hash"])
                if blk.height != tip_height + 1 or blk.previous_block_hash != tip_hash:
                    raise ProposalValidationError(
                        f"Cannot commit height {blk.height} (prev={blk.previous_block_hash}) on {self.validator_id} "
                        f"with tip=({tip_height}, {tip_hash})."
                    )

                vote_row = conn.execute(
                    "SELECT block_hash FROM height_votes WHERE height = ?",
                    (blk.height,),
                ).fetchone()
                if vote_row is not None and str(vote_row["block_hash"]) != blk.block_hash:
                    raise ChainConflictError(
                        f"Committed block {blk.block_hash} at height {blk.height} conflicts with local vote lock {vote_row['block_hash']}."
                    )

                self._check_events_and_pins_conn(
                    conn=conn,
                    signed_events=item.events,
                    signed_snapshot=item.signed_registry_snapshot,
                )

                now_ts = normalize_utc_timestamp()
                conn.execute(
                    """
                    INSERT INTO committed_blocks (
                        height, chain_id, block_hash, previous_block_hash, block_timestamp,
                        proposer_id, event_count, merkle_root, registry_snapshot_hash,
                        block_json, certificate_json, events_json, snapshot_json, committed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        blk.height,
                        blk.chain_id,
                        blk.block_hash,
                        blk.previous_block_hash,
                        blk.block_timestamp,
                        blk.proposer_id,
                        blk.event_count,
                        blk.merkle_root,
                        blk.registry_snapshot_hash,
                        json.dumps(blk.to_dict(), sort_keys=True),
                        json.dumps(item.certificate.to_dict(), sort_keys=True),
                        json.dumps([ev.to_dict() for ev in item.events], sort_keys=True),
                        json.dumps(item.signed_registry_snapshot.to_dict(), sort_keys=True),
                        now_ts,
                    ),
                )

                for ev_rec in item.events:
                    ev = ev_rec.event
                    conn.execute(
                        """
                        INSERT INTO anchored_events (
                            event_id, block_height, block_hash, event_hash,
                            document_id, recipient_id, watermark_id
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            ev.event_id,
                            blk.height,
                            blk.block_hash,
                            ev_rec.event_hash_hex(),
                            ev.document_id,
                            ev.recipient_id,
                            ev.watermark_id,
                        ),
                    )
                    rec_entry = item.signed_registry_snapshot.snapshot.get_recipient(ev.recipient_id)
                    if rec_entry is not None:
                        conn.execute(
                            """
                            INSERT OR IGNORE INTO trusted_recipients_pin (
                                recipient_id, dsa_key_fingerprint, dsa_public_key_b64, first_seen_height
                            ) VALUES (?, ?, ?, ?)
                            """,
                            (
                                rec_entry.recipient_id,
                                rec_entry.dsa_key_fingerprint,
                                rec_entry.dsa_public_key_b64,
                                blk.height,
                            ),
                        )

                conn.execute(
                    """
                    INSERT OR IGNORE INTO trusted_snapshots (
                        snapshot_hash, snapshot_sequence, snapshot_json, recorded_at
                    ) VALUES (?, ?, ?, ?)
                    """,
                    (
                        item.signed_registry_snapshot.snapshot_sha256,
                        item.signed_registry_snapshot.snapshot.snapshot_sequence,
                        json.dumps(item.signed_registry_snapshot.to_dict(), sort_keys=True),
                        now_ts,
                    ),
                )

        return self.get_tip()

    def verify_chain_from_genesis(self) -> dict[str, Any]:
        """Recompute hashes, certificates, Merkle roots, and anchored provenance from height 0."""
        if not self.db_path.is_file():
            raise ValidatorStorageError(f"Validator DB missing at {self.db_path}.")

        with self._connect() as conn:
            self._check_node_meta_conn(conn)
            rows = conn.execute(
                "SELECT * FROM committed_blocks ORDER BY height ASC"
            ).fetchall()
            if not rows:
                raise ChainTamperError("Ledger has zero rows; genesis block missing.")

            expected_genesis = self.genesis_config.build_genesis_block()
            seen_events: dict[str, tuple[int, str, str]] = {}
            prev_hash: str | None = None

            for expected_height, row in enumerate(rows):
                actual_height = int(row["height"])
                if actual_height != expected_height:
                    raise ChainTamperError(
                        f"Missing block height {expected_height} before {actual_height} on {self.validator_id}."
                    )
                try:
                    blk = LedgerBlock.from_dict(json.loads(row["block_json"]))
                except (TypeError, ValueError, LedgerValidationError) as exc:
                    raise ChainTamperError(
                        f"Corrupted block JSON at height {expected_height}: {exc}"
                    ) from exc

                if blk.height != expected_height:
                    raise ChainTamperError(
                        f"Block JSON height {blk.height} mismatches SQLite row height {expected_height}."
                    )
                if (
                    str(row["block_hash"]) != blk.block_hash
                    or str(row["previous_block_hash"]) != blk.previous_block_hash
                    or str(row["block_timestamp"]) != blk.block_timestamp
                    or str(row["proposer_id"]) != blk.proposer_id
                    or str(row["merkle_root"]) != blk.merkle_root
                    or str(row["registry_snapshot_hash"]) != blk.registry_snapshot_hash
                    or int(row["event_count"]) != blk.event_count
                    or str(row["chain_id"]) != blk.chain_id
                ):
                    raise ChainTamperError(
                        f"SQLite column metadata mismatch against canonical block at height {expected_height}."
                    )

                if expected_height == 0:
                    if blk.block_hash != expected_genesis.block_hash:
                        raise ChainTamperError(
                            f"Genesis block hash mismatch on {self.validator_id}."
                        )
                    prev_hash = blk.block_hash
                    continue

                assert prev_hash is not None
                if blk.previous_block_hash != prev_hash:
                    raise ChainTamperError(
                        f"Broken chain link at height {expected_height}: expected prev_hash={prev_hash}, got {blk.previous_block_hash}."
                    )

                if not row["certificate_json"] or not row["snapshot_json"]:
                    raise ChainTamperError(
                        f"Missing quorum certificate or snapshot at height {expected_height}."
                    )
                try:
                    committed = CommittedLedgerBlock(
                        block=blk,
                        certificate=QuorumCertificate.from_dict(json.loads(row["certificate_json"])),
                        events=tuple(
                            SignedProvenanceRecord.from_dict(item)
                            for item in json.loads(row["events_json"])
                        ),
                        signed_registry_snapshot=SignedRegistrySnapshot.from_dict(
                            json.loads(row["snapshot_json"])
                        ),
                    )
                except (TypeError, ValueError, LedgerValidationError) as exc:
                    raise ChainTamperError(
                        f"Corrupted committed bundle at height {expected_height}: {exc}"
                    ) from exc

                self._validate_committed_block(committed)
                for ev_rec in committed.events:
                    eid = ev_rec.event.event_id
                    if eid in seen_events:
                        raise ChainTamperError(
                            f"Duplicate event_id {eid} anchored twice (height {expected_height})."
                        )
                    seen_events[eid] = (
                        expected_height,
                        blk.block_hash,
                        ev_rec.event_hash_hex(),
                    )
                prev_hash = blk.block_hash

            # Verify anchored_events index table matches actual blocks cleanly
            anchor_rows = conn.execute(
                "SELECT event_id, block_height, block_hash, event_hash FROM anchored_events"
            ).fetchall()
            db_anchors = {
                str(r["event_id"]): (
                    int(r["block_height"]),
                    str(r["block_hash"]),
                    str(r["event_hash"]),
                )
                for r in anchor_rows
            }
            if db_anchors != seen_events:
                raise ChainTamperError(
                    f"anchored_events index table disagrees with verified committed blocks on {self.validator_id}."
                )

            # Verify no height_votes row conflicts with committed blocks
            committed_map = {int(r["height"]): str(r["block_hash"]) for r in rows if int(r["height"]) >= 1}
            vote_rows = conn.execute("SELECT height, block_hash FROM height_votes").fetchall()
            for vr in vote_rows:
                vh = int(vr["height"])
                if vh in committed_map and committed_map[vh] != str(vr["block_hash"]):
                    raise ChainTamperError(
                        f"Vote lock at height {vh} conflicts with committed block hash."
                    )

            return {
                "valid": True,
                "validator_id": self.validator_id,
                "chain_id": self.genesis_config.chain_id,
                "verified_blocks": len(rows),
                "tip_height": len(rows) - 1,
                "tip_hash": prev_hash,
                "verified_events": len(seen_events),
            }

    def _check_node_meta_conn(self, conn: sqlite3.Connection) -> None:
        meta_rows = conn.execute("SELECT meta_key, meta_value FROM node_meta").fetchall()
        meta = {str(r["meta_key"]): str(r["meta_value"]) for r in meta_rows}
        expected = {
            "chain_id": self.genesis_config.chain_id,
            "validator_id": self.validator_id,
            "key_fingerprint": self.validator_entry.dsa_key_fingerprint,
            "genesis_block_hash": self.genesis_config.genesis_block_hash,
        }
        for key, exp_val in expected.items():
            if meta.get(key) != exp_val:
                raise ValidatorStorageError(
                    f"Validator node_meta corrupted or mismatched for {key!r}: expected {exp_val!r}, got {meta.get(key)!r}."
                )

    def _validate_proposal_contents(
        self,
        *,
        block: LedgerBlock,
        signed_events: tuple[SignedProvenanceRecord, ...],
        signed_snapshot: SignedRegistrySnapshot,
    ) -> None:
        if block.height < 1:
            raise ProposalValidationError("Proposal height must be >= 1.")
        if block.chain_id != self.genesis_config.chain_id:
            raise ProposalValidationError("Proposal chain_id mismatches genesis.")
        if not verify_signed_registry_snapshot(signed_snapshot, self.genesis_config):
            raise ProposalValidationError(
                "Registry snapshot ML-DSA-65 signature failed verification against pinned genesis authority."
            )
        if block.registry_snapshot_hash != signed_snapshot.snapshot_sha256:
            raise ProposalValidationError(
                "Proposal registry_snapshot_hash does not match signed registry snapshot."
            )
        ordered = tuple(sorted(signed_events, key=lambda rec: rec.event.event_id))
        if tuple(rec.event.event_id for rec in ordered) != block.event_ids:
            raise ProposalValidationError("Proposal event_ids do not match supplied provenance events.")
        if tuple(rec.event_hash_hex() for rec in ordered) != block.event_hashes:
            raise ProposalValidationError("Proposal event_hashes do not match canonical event hashes.")

        for rec in ordered:
            try:
                validate_provenance_event_against_registry(rec, signed_snapshot.snapshot)
            except LedgerValidationError as exc:
                raise ProposalValidationError(str(exc)) from exc

    def _validate_committed_block(self, committed: CommittedLedgerBlock) -> None:
        if not verify_quorum_certificate(
            committed.certificate,
            block=committed.block,
            genesis_config=self.genesis_config,
        ):
            raise ChainTamperError(
                f"Block height {committed.block.height} failed 3-of-4 validator quorum certificate verification."
            )
        try:
            self._validate_proposal_contents(
                block=committed.block,
                signed_events=committed.events,
                signed_snapshot=committed.signed_registry_snapshot,
            )
        except ProposalValidationError as exc:
            raise ChainTamperError(
                f"Committed block at height {committed.block.height} failed integrity validation: {exc}"
            ) from exc

    def _check_events_and_pins_conn(
        self,
        *,
        conn: sqlite3.Connection,
        signed_events: tuple[SignedProvenanceRecord, ...],
        signed_snapshot: SignedRegistrySnapshot,
    ) -> None:
        for rec in signed_events:
            ev = rec.event
            dup = conn.execute(
                "SELECT block_height FROM anchored_events WHERE event_id = ?",
                (ev.event_id,),
            ).fetchone()
            if dup is not None:
                raise ProposalValidationError(
                    f"Provenance event {ev.event_id} is already anchored at block height {dup['block_height']}."
                )
            pin_row = conn.execute(
                "SELECT dsa_key_fingerprint FROM trusted_recipients_pin WHERE recipient_id = ?",
                (ev.recipient_id,),
            ).fetchone()
            pinned_fp = str(pin_row["dsa_key_fingerprint"]) if pin_row is not None else None
            try:
                validate_provenance_event_against_registry(
                    rec,
                    signed_snapshot.snapshot,
                    pinned_recipient_fingerprint=pinned_fp,
                )
            except LedgerValidationError as exc:
                raise ProposalValidationError(str(exc)) from exc
