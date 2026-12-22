"""Coordinator orchestrating 3-of-4 threshold proposals, replication, and recovery over HTTP."""

from __future__ import annotations

from contextlib import contextmanager
import ssl
from typing import Any, Callable, Iterator

import httpx

from ledger.exceptions import (
    ChainConflictError,
    LedgerError,
    ProposalValidationError,
    QuorumError,
    ValidatorTLSError,
    VoteLockConflictError,
)
from ledger.tls import ValidatorMTLSConfig
from shared.ledger import (
    QUORUM_THRESHOLD,
    CommittedLedgerBlock,
    GenesisConfig,
    LedgerValidationError,
    QuorumCertificate,
    SignedRegistrySnapshot,
    ValidatorVote,
    build_proposal_block,
    verify_quorum_certificate,
    verify_validator_vote,
)
from shared.provenance import SignedProvenanceRecord

ClientFactory = Callable[[str, float], httpx.Client]


def _is_tls_failure(exc: BaseException) -> bool:
    """Walk an exception chain to detect TLS/mTLS handshake or certificate verification failures."""
    cur: BaseException | None = exc
    seen: set[int] = set()
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if isinstance(cur, (ValidatorTLSError, ssl.SSLError)):
            return True
        msg = str(cur).lower()
        if any(
            token in msg
            for token in (
                "certificate verify failed",
                "ssl",
                "tls",
                "tlsv1",
                "handshake failure",
                "refusing plain http",
            )
        ):
            return True
        cur = cur.__cause__ or cur.__context__
    return False


def _default_client_factory(endpoint_url: str, timeout_seconds: float) -> httpx.Client:
    return httpx.Client(base_url=endpoint_url, timeout=timeout_seconds)


class LedgerCoordinator:
    """Stateless HTTP/mTLS coordinator across the 4 independent validator nodes.

    Never possesses any validator private key and never signs validator votes.
    """

    def __init__(
        self,
        genesis_config: GenesisConfig,
        *,
        timeout_seconds: float = 5.0,
        client_factory: ClientFactory | None = None,
        mtls_config: ValidatorMTLSConfig | None = None,
    ) -> None:
        self.genesis_config = genesis_config
        self.timeout_seconds = timeout_seconds
        self.mtls_config = mtls_config
        self._custom_client_factory = client_factory
        self._ssl_context: ssl.SSLContext | None = None
        if self.mtls_config is not None and self.mtls_config.enabled:
            self.mtls_config.validate()
            self._ssl_context = self.mtls_config.build_client_ssl_context()

    @contextmanager
    def _client(self, endpoint_url: str) -> Iterator[httpx.Client]:
        if self._custom_client_factory is not None:
            client = self._custom_client_factory(endpoint_url, self.timeout_seconds)
        elif self._ssl_context is not None:
            if not endpoint_url.lower().startswith("https://"):
                raise ValidatorTLSError(
                    f"Refusing plain HTTP validator endpoint {endpoint_url!r} when mTLS is enforced."
                )
            client = httpx.Client(
                base_url=endpoint_url,
                timeout=self.timeout_seconds,
                verify=self._ssl_context,
            )
        else:
            client = _default_client_factory(endpoint_url, self.timeout_seconds)
        try:
            yield client
        finally:
            client.close()

    def get_validator_statuses(self) -> list[dict[str, Any]]:
        """Poll `/health` on every configured validator safely (unreachable nodes report offline)."""
        results: list[dict[str, Any]] = []
        for entry in self.genesis_config.validators:
            try:
                with self._client(entry.endpoint_url) as client:
                    resp = client.get("/health")
                if resp.status_code != 200:
                    results.append(
                        {
                            "validator_id": entry.validator_id,
                            "endpoint_url": entry.endpoint_url,
                            "expected_fingerprint": entry.dsa_key_fingerprint,
                            "reachable": False,
                            "status": f"http_{resp.status_code}",
                            "height": None,
                            "tip_hash": None,
                        }
                    )
                    continue
                data = resp.json()
                fp_matches = data.get("key_fingerprint") == entry.dsa_key_fingerprint
                results.append(
                    {
                        "validator_id": entry.validator_id,
                        "endpoint_url": entry.endpoint_url,
                        "expected_fingerprint": entry.dsa_key_fingerprint,
                        "reported_fingerprint": data.get("key_fingerprint"),
                        "fingerprint_verified": fp_matches,
                        "reachable": True,
                        "status": "online" if fp_matches else "fingerprint_mismatch",
                        "height": data.get("height"),
                        "tip_hash": data.get("tip_hash"),
                        "anchored_events_count": data.get("anchored_events_count"),
                    }
                )
            except Exception as exc:
                tls_failed = _is_tls_failure(exc)
                results.append(
                    {
                        "validator_id": entry.validator_id,
                        "endpoint_url": entry.endpoint_url,
                        "expected_fingerprint": entry.dsa_key_fingerprint,
                        "reachable": False,
                        "tls_verification_failed": tls_failed,
                        "status": "tls_verification_failed" if tls_failed else "unreachable",
                        "error": str(exc),
                        "height": None,
                        "tip_hash": None,
                    }
                )
        return results

    def reconcile_and_check_tips(self) -> tuple[int, str, list[str], list[dict[str, Any]]]:
        """Inspect tips on all 4 nodes, detect fork conflicts, and catch up lagging nodes."""
        tips: dict[str, dict[str, Any]] = {}
        offline: list[str] = []
        tls_failures: dict[str, str] = {}

        for entry in self.genesis_config.validators:
            try:
                with self._client(entry.endpoint_url) as client:
                    resp = client.get("/chain/tip")
                if resp.status_code == 200:
                    tip = resp.json()
                    if (
                        tip.get("validator_id") != entry.validator_id
                        or tip.get("chain_id") != self.genesis_config.chain_id
                    ):
                        raise ChainConflictError(
                            f"Validator identity/chain mismatch reported by {entry.endpoint_url}."
                        )
                    tips[entry.validator_id] = tip
                else:
                    offline.append(entry.validator_id)
            except ChainConflictError:
                raise
            except Exception as exc:
                if _is_tls_failure(exc):
                    tls_failures[entry.validator_id] = str(exc)
                offline.append(entry.validator_id)

        if len(tips) < self.genesis_config.quorum_threshold:
            if tls_failures and len(tips) + len(tls_failures) >= self.genesis_config.quorum_threshold:
                raise ValidatorTLSError(
                    f"mTLS/TLS peer verification failed against validator(s) {sorted(tls_failures)}: "
                    f"{tls_failures}"
                )
            raise QuorumError(
                f"Only {len(tips)} of {self.genesis_config.validator_count} validators are reachable; "
                f"at least {self.genesis_config.quorum_threshold} required for quorum."
            )

        max_height = max(int(t["height"]) for t in tips.values())
        highest_nodes = [vid for vid, t in tips.items() if int(t["height"]) == max_height]
        highest_hashes = {str(tips[vid]["tip_hash"]) for vid in highest_nodes}
        if len(highest_hashes) != 1:
            raise ChainConflictError(
                f"Conflicting chain tips detected at height {max_height}: {highest_hashes}."
            )
        canonical_tip_hash = next(iter(highest_hashes))
        reference_vid = highest_nodes[0]
        reference_entry = self.genesis_config.get_validator(reference_vid)
        assert reference_entry is not None

        # Verify all lagging reachable nodes agree on overlapping heights, then replicate missing blocks.
        lagging_nodes = [vid for vid, t in tips.items() if int(t["height"]) < max_height]
        catchup_reports: list[dict[str, Any]] = []
        if lagging_nodes and max_height >= 1:
            reference_blocks = self._fetch_committed_range(
                reference_entry.endpoint_url,
                from_height=1,
                to_height=max_height,
            )
            block_by_height = {b.block.height: b for b in reference_blocks}

            for vid in lagging_nodes:
                lag_height = int(tips[vid]["height"])
                lag_tip_hash = str(tips[vid]["tip_hash"])
                expected_at_lag = (
                    self.genesis_config.genesis_block_hash
                    if lag_height == 0
                    else block_by_height[lag_height].block.block_hash
                )
                if lag_tip_hash != expected_at_lag:
                    raise ChainConflictError(
                        f"Lagging validator {vid} has conflicting hash {lag_tip_hash} at height {lag_height} "
                        f"(expected {expected_at_lag})."
                    )

                missing = [
                    block_by_height[h] for h in range(lag_height + 1, max_height + 1)
                ]
                entry = self.genesis_config.get_validator(vid)
                assert entry is not None
                if missing:
                    target_blk = missing[-1]
                    earlier = missing[:-1]
                    with self._client(entry.endpoint_url) as client:
                        resp = client.post(
                            "/blocks/commit",
                            json={
                                "committed_block": target_blk.to_dict(),
                                "catchup_blocks": [item.to_dict() for item in earlier],
                            },
                        )
                    if resp.status_code != 200:
                        raise ChainConflictError(
                            f"Catch-up failed for {vid} (HTTP {resp.status_code}): {resp.text}"
                        )
                    new_tip = resp.json()
                    catchup_reports.append(
                        {
                            "validator_id": vid,
                            "from_height": lag_height,
                            "to_height": int(new_tip["height"]),
                        }
                    )

        return max_height, canonical_tip_hash, offline, catchup_reports

    def _fetch_committed_range(
        self,
        endpoint_url: str,
        *,
        from_height: int,
        to_height: int,
    ) -> list[CommittedLedgerBlock]:
        """Fetch and locally verify sequential committed blocks from a validator."""
        if to_height < from_height:
            return []
        with self._client(endpoint_url) as client:
            resp = client.get(
                "/chain/blocks",
                params={"from_height": from_height, "limit": max(1, to_height - from_height + 1)},
            )
        if resp.status_code != 200:
            raise LedgerError(f"Failed fetching catch-up blocks from {endpoint_url}: {resp.text}")
        items = resp.json().get("items", [])
        committed_list: list[CommittedLedgerBlock] = []
        for raw in items:
            blk_height = int(raw["block"]["height"])
            if blk_height < from_height or blk_height > to_height:
                continue
            committed = CommittedLedgerBlock.from_dict(
                {
                    "block": raw["block"],
                    "certificate": raw["certificate"],
                    "events": raw["events"],
                    "signed_registry_snapshot": raw["signed_registry_snapshot"],
                }
            )
            if not verify_quorum_certificate(
                committed.certificate,
                block=committed.block,
                genesis_config=self.genesis_config,
            ):
                raise ChainConflictError(
                    f"Catch-up block height {blk_height} from {endpoint_url} failed 3-of-4 certificate verification."
                )
            committed_list.append(committed)
        committed_list.sort(key=lambda b: b.block.height)
        return committed_list

    def anchor_events(
        self,
        signed_records: list[SignedProvenanceRecord],
        signed_snapshot: SignedRegistrySnapshot,
        *,
        proposer_id: str = "veritas-backend-coordinator",
    ) -> dict[str, Any]:
        """Execute proposal, 3-of-4 ML-DSA-65 voting, certificate verification, and commit replication."""
        tip_height, tip_hash, _, catchup_reports = self.reconcile_and_check_tips()
        proposal_height = tip_height + 1

        proposal_block, ordered_events = build_proposal_block(
            height=proposal_height,
            previous_block_hash=tip_hash,
            proposer_id=proposer_id,
            signed_records=signed_records,
            registry_snapshot_hash=signed_snapshot.snapshot_sha256,
            chain_id=self.genesis_config.chain_id,
        )

        vote_payload = {
            "block": proposal_block.to_dict(),
            "signed_events": [rec.to_dict() for rec in ordered_events],
            "signed_registry_snapshot": signed_snapshot.to_dict(),
        }

        collected_votes: dict[str, ValidatorVote] = {}
        vote_errors: dict[str, str] = {}
        tls_vote_errors: dict[str, str] = {}

        for entry in self.genesis_config.validators:
            try:
                with self._client(entry.endpoint_url) as client:
                    resp = client.post("/proposals/vote", json=vote_payload)
                if resp.status_code != 200:
                    vote_errors[entry.validator_id] = f"HTTP {resp.status_code}: {resp.text}"
                    continue
                vote = ValidatorVote.from_dict(resp.json())
                if vote.validator_id != entry.validator_id:
                    vote_errors[entry.validator_id] = "Returned vote validator_id mismatch."
                    continue
                if vote.block_hash != proposal_block.block_hash or vote.height != proposal_height:
                    vote_errors[entry.validator_id] = "Returned vote height/hash mismatch."
                    continue
                if not verify_validator_vote(vote, self.genesis_config):
                    vote_errors[entry.validator_id] = "Validator ML-DSA-65 vote signature invalid."
                    continue
                collected_votes[entry.validator_id] = vote
            except (LedgerValidationError, Exception) as exc:
                vote_errors[entry.validator_id] = str(exc)
                if _is_tls_failure(exc):
                    tls_vote_errors[entry.validator_id] = str(exc)

        if len(collected_votes) < QUORUM_THRESHOLD:
            if tls_vote_errors:
                raise ValidatorTLSError(
                    f"mTLS/TLS peer verification prevented quorum at height {proposal_height}: "
                    f"{tls_vote_errors}"
                )
            raise QuorumError(
                f"Failed to reach {QUORUM_THRESHOLD}-of-{self.genesis_config.validator_count} quorum "
                f"at height {proposal_height}: collected {len(collected_votes)} valid votes; errors={vote_errors}"
            )

        certificate = QuorumCertificate(
            chain_id=self.genesis_config.chain_id,
            height=proposal_height,
            block_hash=proposal_block.block_hash,
            threshold=QUORUM_THRESHOLD,
            signatures=tuple(collected_votes.values()),
        )
        if not verify_quorum_certificate(
            certificate,
            block=proposal_block,
            genesis_config=self.genesis_config,
        ):
            raise QuorumError("Constructed quorum certificate failed independent verification.")

        committed_bundle = CommittedLedgerBlock(
            block=proposal_block,
            certificate=certificate,
            events=ordered_events,
            signed_registry_snapshot=signed_snapshot,
        )

        replicated_nodes: list[str] = []
        replication_errors: dict[str, str] = {}
        commit_payload = {"committed_block": committed_bundle.to_dict(), "catchup_blocks": []}

        for entry in self.genesis_config.validators:
            try:
                with self._client(entry.endpoint_url) as client:
                    resp = client.post("/blocks/commit", json=commit_payload)
                if resp.status_code == 200:
                    tip_after = resp.json()
                    if (
                        int(tip_after.get("height", -1)) == proposal_height
                        and tip_after.get("tip_hash") == proposal_block.block_hash
                    ):
                        replicated_nodes.append(entry.validator_id)
                    else:
                        replication_errors[entry.validator_id] = f"Unexpected tip after commit: {tip_after}"
                else:
                    replication_errors[entry.validator_id] = f"HTTP {resp.status_code}: {resp.text}"
            except Exception as exc:
                replication_errors[entry.validator_id] = str(exc)

        if len(replicated_nodes) < QUORUM_THRESHOLD:
            raise QuorumError(
                f"Block height {proposal_height} obtained signatures but replicated to only "
                f"{len(replicated_nodes)} nodes (need >= {QUORUM_THRESHOLD}): {replication_errors}"
            )

        return {
            "committed_block": committed_bundle,
            "replicated_validators": replicated_nodes,
            "replication_warnings": replication_errors,
            "vote_warnings": vote_errors,
            "catchup_applied": catchup_reports,
        }

    def fetch_all_blocks(self) -> list[dict[str, Any]]:
        """Fetch committed block records from the highest reachable healthy validator."""
        max_height, canonical_tip, _, _ = self.reconcile_and_check_tips()
        statuses = self.get_validator_statuses()
        for st in statuses:
            if st["reachable"] and st["height"] == max_height and st["tip_hash"] == canonical_tip:
                with self._client(st["endpoint_url"]) as client:
                    resp = client.get("/chain/blocks", params={"from_height": 0, "limit": 500})
                if resp.status_code == 200:
                    return resp.json().get("items", [])
        raise QuorumError("Unable to retrieve committed block list from any validator.")

    def verify_cluster_chains(self) -> dict[str, Any]:
        """Run `/chain/verify` on all 4 validators and verify cluster consistency."""
        per_node: list[dict[str, Any]] = []
        tampered_or_invalid: list[str] = []
        tls_failed_validators: list[str] = []
        reachable_tips: dict[tuple[int, str], list[str]] = {}
        offline: list[str] = []

        for entry in self.genesis_config.validators:
            try:
                with self._client(entry.endpoint_url) as client:
                    resp = client.get("/chain/verify")
                if resp.status_code == 200:
                    result = resp.json()
                    per_node.append(result)
                    tip_key = (int(result["tip_height"]), str(result["tip_hash"]))
                    reachable_tips.setdefault(tip_key, []).append(entry.validator_id)
                else:
                    tampered_or_invalid.append(entry.validator_id)
                    per_node.append(
                        {
                            "valid": False,
                            "validator_id": entry.validator_id,
                            "status": f"http_{resp.status_code}",
                            "detail": resp.text,
                        }
                    )
            except Exception as exc:
                tls_failed = _is_tls_failure(exc)
                if tls_failed:
                    tls_failed_validators.append(entry.validator_id)
                else:
                    offline.append(entry.validator_id)
                per_node.append(
                    {
                        "valid": False,
                        "validator_id": entry.validator_id,
                        "status": "tls_verification_failed" if tls_failed else "unreachable",
                        "tls_verification_failed": tls_failed,
                        "detail": str(exc),
                    }
                )

        # Check if multiple conflicting hashes exist at same height across reachable validators
        max_h_per_node = {
            item["validator_id"]: (item["tip_height"], item["tip_hash"])
            for item in per_node
            if item.get("valid")
        }
        conflict_detected = False
        if max_h_per_node:
            highest_h = max(h for h, _ in max_h_per_node.values())
            hashes_at_max = {hash_v for h, hash_v in max_h_per_node.values() if h == highest_h}
            if len(hashes_at_max) > 1:
                conflict_detected = True

        cluster_valid = (
            len(tampered_or_invalid) == 0
            and not conflict_detected
            and len(max_h_per_node) >= self.genesis_config.quorum_threshold
        )
        return {
            "valid": cluster_valid,
            "conflict_detected": conflict_detected,
            "tampered_validators": tampered_or_invalid,
            "tls_failed_validators": tls_failed_validators,
            "unreachable_validators": offline,
            "reachable_verified_count": len(max_h_per_node),
            "quorum_threshold": self.genesis_config.quorum_threshold,
            "validators": per_node,
        }
