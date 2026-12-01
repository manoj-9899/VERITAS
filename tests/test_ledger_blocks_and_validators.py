"""Tests for validator identities, genesis, canonical blocks, provenance validation, and voting locks."""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import os
import stat
import uuid
from pathlib import Path

import httpx
import pytest

from crypto_engine.hashing import public_key_fingerprint
from crypto_engine.signatures import generate_signing_keypair
from ledger.bootstrap import initialize_validator_cluster
from ledger.exceptions import (
    ProposalValidationError,
    ValidatorIdentityError,
    ValidatorStorageError,
    VoteLockConflictError,
)
from ledger.keystore import (
    load_genesis_config,
    load_registry_authority_identity,
    load_validator_identity,
)
from ledger.storage import ValidatorLedgerStore
from ledger.validator_app import create_validator_app
from shared.ledger import (
    LEDGER_CHAIN_ID,
    QUORUM_THRESHOLD,
    REGISTRY_SNAPSHOT_VERSION,
    CommittedLedgerBlock,
    LedgerBlock,
    LedgerValidationError,
    QuorumCertificate,
    TrustedDistributionEntry,
    TrustedDocumentEntry,
    TrustedRecipientEntry,
    TrustedRegistrySnapshot,
    ValidatorVote,
    build_block_header_dict,
    build_proposal_block,
    compute_block_hash,
    compute_merkle_root,
    sign_registry_snapshot,
    sign_validator_vote,
    verify_quorum_certificate,
)
from shared.provenance import build_provenance_event, sign_provenance_event


def _build_signed_event_and_snapshot(
    *,
    genesis_path: Path,
    authority_dir: Path,
    recipient_status: str = "active",
    distribution_missing: bool = False,
    tamper_event: bool = False,
    tamper_snapshot: bool = False,
):
    genesis = load_genesis_config(genesis_path)
    authority = load_registry_authority_identity(authority_dir, genesis)

    rec_id = str(uuid.uuid4())
    doc_id = str(uuid.uuid4())
    kp_rec = generate_signing_keypair()
    fp_rec = public_key_fingerprint(kp_rec.public_key)

    event = build_provenance_event(
        event_id=str(uuid.uuid4()),
        document_id=doc_id,
        recipient_id=rec_id,
        session_id=str(uuid.uuid4()),
        watermark_id="a1" * 16,
        original_sha256="b2" * 32,
        watermarked_sha256="c3" * 32,
        key_fingerprint=fp_rec,
    )
    signed_rec = sign_provenance_event(
        event,
        dsa_secret_key=kp_rec.secret_key,
        dsa_public_key=kp_rec.public_key,
    )
    if tamper_event:
        tampered = signed_rec.to_dict()
        tampered["event"]["watermarked_sha256"] = "ff" * 32
        from shared.provenance import SignedProvenanceRecord

        signed_rec = SignedProvenanceRecord.from_dict(tampered)

    rec_entry = TrustedRecipientEntry(
        recipient_id=rec_id,
        dsa_algorithm="ML-DSA-65",
        dsa_public_key_b64=base64.b64encode(kp_rec.public_key).decode("ascii"),
        dsa_key_fingerprint=fp_rec,
        status=recipient_status,
    )
    doc_entry = TrustedDocumentEntry(
        document_id=doc_id,
        original_sha256="b2" * 32,
        encryption_algorithm="AES-256-GCM",
    )
    dists = (
        ()
        if distribution_missing
        else (
            TrustedDistributionEntry(
                document_id=doc_id,
                recipient_id=rec_id,
                kem_algorithm="ML-KEM-768",
                hkdf_algorithm="HKDF-SHA256",
                status="pending",
            ),
        )
    )
    snapshot = TrustedRegistrySnapshot(
        snapshot_version=REGISTRY_SNAPSHOT_VERSION,
        chain_id=LEDGER_CHAIN_ID,
        snapshot_sequence=1,
        generated_at="2026-12-01T18:00:00Z",
        recipients=(rec_entry,),
        documents=(doc_entry,),
        distributions=dists,
    )
    signed_snapshot = sign_registry_snapshot(
        snapshot,
        authority_id=authority.authority_id,
        dsa_secret_key=authority.keypair.secret_key,
        dsa_public_key=authority.keypair.public_key,
    )
    if tamper_snapshot:
        bad = signed_snapshot.to_dict()
        sig = bytearray(base64.b64decode(bad["signature_b64"]))
        sig[4] ^= 0xFF
        bad["signature_b64"] = base64.b64encode(bytes(sig)).decode("ascii")
        from shared.ledger import SignedRegistrySnapshot

        signed_snapshot = SignedRegistrySnapshot.from_dict(bad)

    return genesis, signed_rec, signed_snapshot, kp_rec, rec_id, doc_id


def test_validator_identities_permissions_and_api_secret_isolation(tmp_path: Path) -> None:
    validators_dir = tmp_path / "validators"
    authority_dir = tmp_path / "authority"
    genesis = initialize_validator_cluster(
        validators_dir=validators_dir,
        registry_authority_dir=authority_dir,
    )

    fingerprints = [v.dsa_key_fingerprint for v in genesis.validators]
    assert len(set(fingerprints)) == 4
    assert genesis.registry_authority.dsa_key_fingerprint not in fingerprints

    # Refuses silent overwrite if re-invoked without overwrite=True
    with pytest.raises(ValidatorIdentityError):
        initialize_validator_cluster(
            validators_dir=validators_dir,
            registry_authority_dir=authority_dir,
            overwrite=False,
        )

    genesis_path = validators_dir / "genesis_config.json"
    for entry in genesis.validators:
        vdir = validators_dir / entry.validator_id
        assert stat.S_IMODE(os.stat(vdir / "keys").st_mode) == 0o700
        assert stat.S_IMODE(os.stat(vdir / "keys" / "validator_private.json").st_mode) == 0o600
        assert stat.S_IMODE(os.stat(vdir / "ledger" / "validator.db").st_mode) == 0o600

        identity = load_validator_identity(
            vdir / "keys", genesis, expected_validator_id=entry.validator_id
        )
        assert identity.key_fingerprint == entry.dsa_key_fingerprint

        app = create_validator_app(
            validator_id=entry.validator_id,
            validator_dir=vdir,
            genesis_config_path=genesis_path,
        )
        # Verify HTTP endpoints never leak private key material
        import asyncio

        async def _check():
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                for ep in ("/health", "/identity", "/config", "/chain/tip", "/chain/blocks"):
                    resp = await client.get(ep)
                    assert resp.status_code == 200
                    assert "secret_key" not in resp.text
                    assert "dsa_secret_key_b64" not in resp.text

        asyncio.run(_check())

    # Deleting private key fails loudly instead of regenerating
    (validators_dir / "validator-1" / "keys" / "validator_private.json").unlink()
    with pytest.raises(ValidatorIdentityError):
        load_validator_identity(
            validators_dir / "validator-1" / "keys",
            genesis,
            expected_validator_id="validator-1",
        )


def test_genesis_deterministic_and_block_validation_rejections(tmp_path: Path) -> None:
    validators_dir = tmp_path / "validators"
    authority_dir = tmp_path / "authority"
    genesis = initialize_validator_cluster(
        validators_dir=validators_dir,
        registry_authority_dir=authority_dir,
    )
    g1 = genesis.build_genesis_block()
    g2 = genesis.build_genesis_block()
    assert g1.block_hash == g2.block_hash == genesis.genesis_block_hash
    assert g1.height == 0

    _, signed_rec, signed_snapshot, _, _, _ = _build_signed_event_and_snapshot(
        genesis_path=validators_dir / "genesis_config.json",
        authority_dir=authority_dir,
    )

    block, _ = build_proposal_block(
        height=1,
        previous_block_hash=genesis.genesis_block_hash,
        proposer_id="coordinator",
        signed_records=[signed_rec],
        registry_snapshot_hash=signed_snapshot.snapshot_sha256,
    )
    # Block excludes private keys / plaintext PDFs
    block_text = str(block.to_dict())
    assert "%PDF-" not in block_text
    assert "secret" not in block_text.lower()

    # Duplicate event_id in block rejected
    with pytest.raises(LedgerValidationError):
        build_proposal_block(
            height=1,
            previous_block_hash=genesis.genesis_block_hash,
            proposer_id="coordinator",
            signed_records=[signed_rec, signed_rec],
            registry_snapshot_hash=signed_snapshot.snapshot_sha256,
        )

    # Wrong block_version rejected
    bad_ver = block.to_dict()
    bad_ver["block_version"] = "veritas-block-v99"
    with pytest.raises(LedgerValidationError):
        LedgerBlock.from_dict(bad_ver)

    # Wrong chain_id rejected
    bad_chain = block.to_dict()
    bad_chain["chain_id"] = "other-chain"
    with pytest.raises(LedgerValidationError):
        LedgerBlock.from_dict(bad_chain)

    # Invalid merkle_root rejected
    bad_merkle = block.to_dict()
    bad_merkle["merkle_root"] = compute_merkle_root(["11" * 32])
    bad_merkle["block_hash"] = compute_block_hash(
        build_block_header_dict(
            block_version=bad_merkle["block_version"],
            chain_id=bad_merkle["chain_id"],
            height=bad_merkle["height"],
            previous_block_hash=bad_merkle["previous_block_hash"],
            block_timestamp=bad_merkle["block_timestamp"],
            proposer_id=bad_merkle["proposer_id"],
            event_count=bad_merkle["event_count"],
            event_ids=bad_merkle["event_ids"],
            event_hashes=bad_merkle["event_hashes"],
            merkle_root=bad_merkle["merkle_root"],
            registry_snapshot_hash=bad_merkle["registry_snapshot_hash"],
        )
    )
    with pytest.raises(LedgerValidationError, match="merkle_root"):
        LedgerBlock.from_dict(bad_merkle)


def test_validator_provenance_validation_and_historical_revocation(tmp_path: Path) -> None:
    validators_dir = tmp_path / "validators"
    authority_dir = tmp_path / "authority"
    genesis = initialize_validator_cluster(
        validators_dir=validators_dir,
        registry_authority_dir=authority_dir,
    )
    genesis_path = validators_dir / "genesis_config.json"
    v1_dir = validators_dir / "validator-1"
    id1 = load_validator_identity(v1_dir / "keys", genesis, expected_validator_id="validator-1")
    store1 = ValidatorLedgerStore(
        v1_dir / "ledger" / "validator.db",
        genesis_config=genesis,
        validator_id="validator-1",
    )

    # 1. Tampered provenance event rejected
    _, bad_ev, snap1, _, _, _ = _build_signed_event_and_snapshot(
        genesis_path=genesis_path, authority_dir=authority_dir, tamper_event=True
    )
    blk_bad, ordered_bad = build_proposal_block(
        height=1,
        previous_block_hash=genesis.genesis_block_hash,
        proposer_id="coordinator",
        signed_records=[bad_ev],
        registry_snapshot_hash=snap1.snapshot_sha256,
    )
    with pytest.raises(ProposalValidationError, match="signature invalid"):
        store1.vote_on_proposal(
            identity=id1,
            block=blk_bad,
            signed_events=ordered_bad,
            signed_snapshot=snap1,
        )

    # 2. Tampered registry snapshot signature rejected
    _, good_ev, bad_snap, _, _, _ = _build_signed_event_and_snapshot(
        genesis_path=genesis_path, authority_dir=authority_dir, tamper_snapshot=True
    )
    blk_snap, ordered_snap = build_proposal_block(
        height=1,
        previous_block_hash=genesis.genesis_block_hash,
        proposer_id="coordinator",
        signed_records=[good_ev],
        registry_snapshot_hash=bad_snap.snapshot_sha256,
    )
    with pytest.raises(ProposalValidationError, match="Registry snapshot"):
        store1.vote_on_proposal(
            identity=id1,
            block=blk_snap,
            signed_events=ordered_snap,
            signed_snapshot=bad_snap,
        )

    # 3. Missing distribution rejected
    _, nodist_ev, nodist_snap, _, _, _ = _build_signed_event_and_snapshot(
        genesis_path=genesis_path, authority_dir=authority_dir, distribution_missing=True
    )
    blk_nd, ordered_nd = build_proposal_block(
        height=1,
        previous_block_hash=genesis.genesis_block_hash,
        proposer_id="coordinator",
        signed_records=[nodist_ev],
        registry_snapshot_hash=nodist_snap.snapshot_sha256,
    )
    with pytest.raises(ProposalValidationError, match="distribution"):
        store1.vote_on_proposal(
            identity=id1,
            block=blk_nd,
            signed_events=ordered_nd,
            signed_snapshot=nodist_snap,
        )

    # 4. Wrong height / prev_hash rejected
    _, rev_ev, rev_snap, _, _, _ = _build_signed_event_and_snapshot(
        genesis_path=genesis_path, authority_dir=authority_dir, recipient_status="revoked"
    )
    blk_wrong_h, ordered_rev = build_proposal_block(
        height=2,
        previous_block_hash=genesis.genesis_block_hash,
        proposer_id="coordinator",
        signed_records=[rev_ev],
        registry_snapshot_hash=rev_snap.snapshot_sha256,
    )
    with pytest.raises(ProposalValidationError, match="expected height 1"):
        store1.vote_on_proposal(
            identity=id1,
            block=blk_wrong_h,
            signed_events=ordered_rev,
            signed_snapshot=rev_snap,
        )

    # 5. Historical valid event for a subsequently revoked recipient is STILL accepted for voting!
    blk_rev, ordered_rev_ok = build_proposal_block(
        height=1,
        previous_block_hash=genesis.genesis_block_hash,
        proposer_id="coordinator",
        signed_records=[rev_ev],
        registry_snapshot_hash=rev_snap.snapshot_sha256,
    )
    vote = store1.vote_on_proposal(
        identity=id1,
        block=blk_rev,
        signed_events=ordered_rev_ok,
        signed_snapshot=rev_snap,
    )
    assert vote.validator_id == "validator-1"
    assert vote.block_hash == blk_rev.block_hash


def test_quorum_certificate_and_durable_concurrent_vote_locks(tmp_path: Path) -> None:
    validators_dir = tmp_path / "validators"
    authority_dir = tmp_path / "authority"
    genesis = initialize_validator_cluster(
        validators_dir=validators_dir,
        registry_authority_dir=authority_dir,
    )
    genesis_path = validators_dir / "genesis_config.json"
    identities = [
        load_validator_identity(
            validators_dir / f"validator-{i}" / "keys",
            genesis,
            expected_validator_id=f"validator-{i}",
        )
        for i in range(1, 5)
    ]

    _, ev_a, snap_a, _, _, _ = _build_signed_event_and_snapshot(
        genesis_path=genesis_path, authority_dir=authority_dir
    )
    _, ev_b, snap_b, _, _, _ = _build_signed_event_and_snapshot(
        genesis_path=genesis_path, authority_dir=authority_dir
    )
    blk_a, ord_a = build_proposal_block(
        height=1,
        previous_block_hash=genesis.genesis_block_hash,
        proposer_id="coord",
        signed_records=[ev_a],
        registry_snapshot_hash=snap_a.snapshot_sha256,
    )
    blk_b, ord_b = build_proposal_block(
        height=1,
        previous_block_hash=genesis.genesis_block_hash,
        proposer_id="coord",
        signed_records=[ev_b],
        registry_snapshot_hash=snap_b.snapshot_sha256,
    )
    assert blk_a.block_hash != blk_b.block_hash

    # Sign votes from validator 1, 2, 3
    votes_a = [
        ValidatorLedgerStore(
            validators_dir / f"validator-{i}" / "ledger" / "validator.db",
            genesis_config=genesis,
            validator_id=f"validator-{i}",
        ).vote_on_proposal(
            identity=identities[i - 1],
            block=blk_a,
            signed_events=ord_a,
            signed_snapshot=snap_a,
        )
        for i in range(1, 4)
    ]

    # 3 distinct valid votes approve block A
    cert_3 = QuorumCertificate(
        chain_id=LEDGER_CHAIN_ID,
        height=1,
        block_hash=blk_a.block_hash,
        threshold=QUORUM_THRESHOLD,
        signatures=tuple(votes_a),
    )
    assert verify_quorum_certificate(cert_3, block=blk_a, genesis_config=genesis)

    # 2 votes cannot build certificate
    with pytest.raises(LedgerValidationError):
        QuorumCertificate(
            chain_id=LEDGER_CHAIN_ID,
            height=1,
            block_hash=blk_a.block_hash,
            threshold=QUORUM_THRESHOLD,
            signatures=tuple(votes_a[:2]),
        )

    # Duplicate validator signature cannot count twice
    with pytest.raises(LedgerValidationError, match="Duplicate validator signature"):
        QuorumCertificate(
            chain_id=LEDGER_CHAIN_ID,
            height=1,
            block_hash=blk_a.block_hash,
            threshold=QUORUM_THRESHOLD,
            signatures=(votes_a[0], votes_a[0], votes_a[1]),
        )

    # Unknown validator signature rejected
    rogue_kp = generate_signing_keypair()
    rogue_vote = sign_validator_vote(
        validator_id="rogue-validator",
        chain_id=LEDGER_CHAIN_ID,
        height=1,
        block_hash=blk_a.block_hash,
        dsa_secret_key=rogue_kp.secret_key,
        dsa_public_key=rogue_kp.public_key,
    )
    cert_rogue = QuorumCertificate(
        chain_id=LEDGER_CHAIN_ID,
        height=1,
        block_hash=blk_a.block_hash,
        threshold=QUORUM_THRESHOLD,
        signatures=(votes_a[0], votes_a[1], rogue_vote),
    )
    assert not verify_quorum_certificate(cert_rogue, block=blk_a, genesis_config=genesis)

    # Restarted validator-1 remembers vote at height 1 and rejects conflicting proposal blk_b
    restarted_store1 = ValidatorLedgerStore(
        validators_dir / "validator-1" / "ledger" / "validator.db",
        genesis_config=genesis,
        validator_id="validator-1",
    )
    restarted_store1.verify_ready()
    # Same hash returns idempotently
    idempotent_v1 = restarted_store1.vote_on_proposal(
        identity=identities[0], block=blk_a, signed_events=ord_a, signed_snapshot=snap_a
    )
    assert idempotent_v1.signature_b64 == votes_a[0].signature_b64
    # Conflicting hash at height 1 fails loudly
    with pytest.raises(VoteLockConflictError):
        restarted_store1.vote_on_proposal(
            identity=identities[0], block=blk_b, signed_events=ord_b, signed_snapshot=snap_b
        )

    # Quorum intersection property under at-most-1 Byzantine validator:
    # Suppose validator-2 is Byzantine and illegally signs BOTH blk_a and blk_b,
    # while honest validators {1, 3, 4} enforce height locks cleanly.
    # Validators 1 and 3 locked onto blk_a; only validator-4 hasn't voted at height 1.
    # Even with Byzantine validator-2 + unvoted validator-4 = 2 votes for blk_b,
    # a 3-of-4 quorum for blk_b is impossible because {1, 3} are honest in the intersection!
    store4 = ValidatorLedgerStore(
        validators_dir / "validator-4" / "ledger" / "validator.db",
        genesis_config=genesis,
        validator_id="validator-4",
    )
    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(
            lambda: store4.vote_on_proposal(
                identity=identities[3], block=blk_a, signed_events=ord_a, signed_snapshot=snap_a
            )
        )
        f2 = pool.submit(
            lambda: store4.vote_on_proposal(
                identity=identities[3], block=blk_b, signed_events=ord_b, signed_snapshot=snap_b
            )
        )
        outcomes = []
        errors = []
        for fut in (f1, f2):
            try:
                outcomes.append(fut.result())
            except VoteLockConflictError as exc:
                errors.append(exc)
        # Exactly one succeeded and one hit VoteLockConflictError (atomic lock prevented double-vote!)
        assert len(outcomes) == 1
        assert len(errors) == 1
        assert len({o.block_hash for o in outcomes}) == 1
        assert len(store4.list_votes()) == 1
