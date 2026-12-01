# VERITAS Four-Validator Replicated Provenance Ledger

This document describes the **3-of-4 threshold-signed replicated append-only ledger prototype** implemented in `ledger/`, `shared/ledger.py`, and `backend/app/services/ledger_service.py`.

---

## 1. Purpose & Architecture Overview

The VERITAS ledger anchors verified `DECRYPTION_PROVENANCE` events across **four independent validator processes** (`validator-1` through `validator-4`) bound strictly to localhost:

* **Validator 1:** `127.0.0.1:8101` (`storage/validators/validator-1/`)
* **Validator 2:** `127.0.0.1:8102` (`storage/validators/validator-2/`)
* **Validator 3:** `127.0.0.1:8103` (`storage/validators/validator-3/`)
* **Validator 4:** `127.0.0.1:8104` (`storage/validators/validator-4/`)

Each validator runs as a separate OS process with its own FastAPI application (`ledger/node_server.py`), its own **ML-DSA-65** keypair, and its own isolated SQLite ledger database (`validator.db`). The FastAPI backend (`backend/`) acts strictly as a stateless proposal coordinator and archive reader — it **never possesses validator private keys** and **never signs validator votes**.

```mermaid
sequenceDiagram
    participant Coord as Backend Coordinator
    participant V1 as Validator 1 (8101)
    participant V2 as Validator 2 (8102)
    participant V3 as Validator 3 (8103)
    participant V4 as Validator 4 (8104)
    participant Cert as 3-of-4 Signature Certificate
    participant DB as Provenance DB (SQLite)

    Coord->>DB: Read pending_ledger events & build signed registry snapshot
    Coord->>V1: GET /chain/tip (reconcile / catch up if lagging)
    Coord->>V2: GET /chain/tip
    Coord->>V3: GET /chain/tip
    Coord->>V4: GET /chain/tip
    Coord->>V1: POST /proposals/vote (header + provenance + signed snapshot)
    Coord->>V2: POST /proposals/vote
    Coord->>V3: POST /proposals/vote
    Coord->>V4: POST /proposals/vote
    V1-->>Coord: Persistent height lock + ML-DSA-65 Vote 1
    V2-->>Coord: Persistent height lock + ML-DSA-65 Vote 2
    V3-->>Coord: Persistent height lock + ML-DSA-65 Vote 3
    V4-->>Coord: Persistent height lock + ML-DSA-65 Vote 4 (optional if 3 already collected)
    Coord->>Cert: Verify >= 3 distinct validator ML-DSA-65 signatures
    Coord->>V1: POST /blocks/commit (block + 3-of-4 certificate)
    Coord->>V2: POST /blocks/commit
    Coord->>V3: POST /blocks/commit
    Coord->>V4: POST /blocks/commit
    V1-->>Coord: Committed at height H
    Coord->>DB: Mark provenance status = "anchored" with height & block hash
```

---

## 2. Consensus Boundary & Quorum Intersection

This design is a **leader/coordinator-based, 3-of-4 threshold-signed append-only ledger prototype**. It does **not** claim to provide general asynchronous Byzantine Fault Tolerance (BFT).

### Core Safety & Liveness Assumptions
1. **At most one validator is Byzantine/compromised (`f <= 1`)** for the quorum intersection safety argument.
2. **At least 3 of 4 validators are reachable** for commit progress (`3-of-4` quorum).
3. **Validators independently verify every proposal** (chain continuity, hashes, Merkle root, signed registry snapshot, and recipient ML-DSA-65 provenance signatures) before voting.
4. **Durable single-vote lock per height:** Honest validators atomically record their vote on `block_hash` at `height` in SQLite (`BEGIN IMMEDIATE`) **before** returning a signature, and refuse any different hash at that height.
5. **Independent signing keys:** Validator private keys are never shared across nodes or stored in the backend database.

### Quorum Intersection Argument
Any two sets of size $3$ chosen from $4$ validators intersect in at least:
$$|Q_1 \cap Q_2| \ge 3 + 3 - 4 = 2\text{ validators.}$$
Under the stated assumption that **at most 1 validator is Byzantine**, at least **1 validator in the intersection $Q_1 \cap Q_2$ is honest**. Because every honest validator persists a height lock before signing and never signs two different block hashes at the same height, no malicious coordinator can assemble two valid 3-of-4 certificates for conflicting block hashes at height $h$.

---

## 3. Validator Key Management & Genesis Trust Configuration

* **Key Generation (`ledger/bootstrap.py`):** Generates four distinct **ML-DSA-65** keypairs (`1952`-byte public keys, `4032`-byte secret keys) plus one separate **Registry Authority** ML-DSA-65 keypair (`storage/registry_authority/`).
* **Permissions:** Private key directories are `0700`; private key files (`validator_private.json`, `registry_authority_private.json`) and SQLite databases (`validator.db`) are `0600` via atomic `os.open(O_EXCL) + fsync + os.replace`.
* **No Silent Key Regeneration:** If a key file or SQLite DB is missing, corrupted, or fails genesis fingerprint matching, the validator process refuses to start cleanly rather than regenerating keys or clearing vote locks.
* **Trusted Genesis (`genesis_config.json`):** Contains `chain_id = "veritas-provenance-ledger-v1"`, `quorum_threshold = 3`, `validator_count = 4`, the four validator IDs, endpoints, ML-DSA-65 public keys/fingerprints, `registry_authority` public key/fingerprint, and the deterministic `genesis_block_hash`. Altering genesis requires an explicit administrative reset (`--force-reset`).

---

## 4. Trusted Registry Verification Model

Validators do **not** open or query the backend SQLite database (`storage/database/veritas.db`). Instead:
1. When proposing a block, the backend exports the registered recipients, document SHA-256 metadata, and distribution records into a `TrustedRegistrySnapshot` (`veritas-registry-snapshot-v1`), signed with the **Registry Authority** ML-DSA-65 private key (`VERITAS-REGISTRY-SNAPSHOT-v1`).
2. Each validator verifies the snapshot's ML-DSA-65 signature against the `registry_authority` public key **pinned in its local `genesis_config.json`**.
3. Each validator maintains a local `trusted_recipients_pin` table pinning the first verified `dsa_key_fingerprint` observed for any `recipient_id`, preventing silent public-key replacement in future snapshots.
4. For every provenance record in a block, the validator calls `validate_provenance_event_against_registry` (`shared/ledger.py`), which re-verifies:
   * Canonical `SignedProvenanceRecord` structure and `veritas-provenance-v1` schema.
   * Recipient **ML-DSA-65** signature over canonical event bytes using the trusted recipient public key.
   * Key fingerprint consistency and `document_id -> original_sha256` + `(document_id, recipient_id)` distribution authorization.
   * **Historical Revocation Preservation:** Revoked recipients remain valid for previously distributed documents so revocation cannot erase attribution of historical decryptions.

*Honest boundary:* Validators rely on `registry_authority` for initial recipient registration and distribution records; a compromised registry authority key could still introduce fraudulent *new* recipients, though existing pinned recipients and already-committed blocks remain verifiable.

---

## 5. Canonical Block Schema & Hash Calculation (`shared/ledger.py`)

Block header fields (`block_version = "veritas-block-v1"`):

| Field | Description |
| --- | --- |
| `block_version` | `"veritas-block-v1"` |
| `chain_id` | `"veritas-provenance-ledger-v1"` |
| `height` | Sequential non-negative integer (`0` = genesis, `1..N` = provenance blocks) |
| `previous_block_hash` | SHA-256 hex of block `height - 1` (`"0"*64` for genesis) |
| `block_timestamp` | Normalized UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`) |
| `proposer_id` | Coordinator identifier string |
| `event_count` | Number of included provenance events (`0` for genesis, `>= 1` otherwise) |
| `event_ids` | Strictly sorted list of distinct event UUIDs |
| `event_hashes` | Corresponding canonical SHA-256 hashes (`event.hash_hex()`) |
| `merkle_root` | Domain-separated SHA-256 Merkle root (`0x00 || leaf`, `0x01 || left || right`) over `event_hashes` |
| `registry_snapshot_hash` | Canonical SHA-256 hash of the signed registry snapshot used to verify events |
| `block_hash` | `SHA-256(canonical_serialize(header_without_signatures))` |

* Validator signatures live strictly outside `block_hash` inside `QuorumCertificate` so all four nodes sign and verify the exact same `block_hash`.
* Neither blocks nor SQLite ledger tables store document plaintext, DEKs, unwrapped keys, or PDF files.

---

## 6. Durable Per-Height Voting Locks, Replication & Recovery

* **Atomic Vote Lock (`ledger/storage.py`):** `vote_on_proposal` runs inside `BEGIN IMMEDIATE` in each node's SQLite DB:
  * Re-submitting the exact same `(height, block_hash)` returns the persisted vote idempotently.
  * Submitting a different `block_hash` at an already-voted `height` raises `VoteLockConflictError` (`HTTP 409 Conflict`).
  * The vote row is committed to disk **before** returning the ML-DSA-65 signature.
* **Replication & Lag Catch-Up (`ledger/coordinator.py`):**
  * Commit requires `>= 3` verified distinct validator signatures AND successful replication of `CommittedLedgerBlock` (`block + certificate + events + signed_snapshot`) to `>= 3` reachable nodes.
  * If a validator goes offline during block `h` and later restarts, the coordinator reconciles tips, verifies consecutive committed blocks + 3-of-4 certificates `tip_lag + 1 .. tip_max`, and pushes sequential catch-up commits (`POST /blocks/commit`).
  * Shorter chains never overwrite longer chains, and conflicting block hashes at the same height raise `ChainConflictError` cleanly for manual investigation rather than silently resolving forks.
* **Tamper Detection:** `GET /chain/verify` (and backend `GET /api/ledger/verify`) traverses from height `0` to `max_height`, checking contiguous heights (missing block detection), canonical header & Merkle recalculation, `previous_block_hash` links, 3-of-4 validator ML-DSA-65 certificates, provenance signatures, `anchored_events` table parity, and `node_meta` genesis identity.

---

## 7. Local Startup, Shutdown & Operational Scripts

```bash
# 1. Initialize 4 validator keypairs, registry authority key, genesis_config.json & DBs (one-time)
./scripts/init_validators.sh

# 2. Launch all 4 independent localhost validator processes (ports 8101..8104)
./scripts/start_validators.sh

# 3. Inspect live health, fingerprints, heights & logs
./scripts/status_validators.sh
tail -n 50 storage/validators/validator-1/logs/validator.log

# 4. Stop all 4 validators (or pass specific validator names to simulate 1-node outage)
./scripts/stop_validators.sh validator-4
./scripts/stop_validators.sh
```

---

## 8. API Reference

### Individual Validator HTTP Endpoints (`127.0.0.1:8101..8104`)
* `GET /health` — Reachability, validator ID, public-key fingerprint, tip height & hash.
* `GET /identity` — Public validator ML-DSA-65 metadata (zero secrets).
* `GET /config` — Trusted genesis configuration JSON.
* `GET /chain/tip` — Committed tip height, hash, timestamp, and event count.
* `GET /chain/blocks` / `GET /chain/blocks/{height}` — Retrieve stored block bundles & certificates.
* `GET /chain/verify` — Full chain integrity verification from genesis.
* `POST /proposals/vote` — Full proposal verification, durable vote lock, and ML-DSA-65 vote signature.
* `POST /blocks/commit` — Verify 3-of-4 certificate (plus sequential catch-up blocks) and commit atomically.

### Backend Coordinator Endpoints (`http://127.0.0.1:8000/api/ledger`)
* `GET /api/ledger/status` — Cluster tip height/hash, quorum readiness, and provenance queue counts.
* `GET /api/ledger/validators` — Health, expected vs. reported fingerprints, and heights per validator.
* `GET /api/ledger/blocks` & `GET /api/ledger/blocks/{height}` — Committed blocks and 3-of-4 certificate summaries.
* `GET /api/ledger/events/{event_id}` — Anchoring status (`pending_ledger`, `proposed`, `anchored`, `ledger_error`) & block receipt.
* `POST /api/ledger/anchor` — Anchor pending events across validators idempotently (rejects explicit re-anchoring of already-anchored events with `409 EVENT_ALREADY_ANCHORED`).
* `GET /api/ledger/verify` — Full cross-validator chain & backend consistency audit (`valid: true/false`, `tampered_validators`, `conflict_detected`).

---

## 9. Explicit Limitations & Security Boundaries

* **Not a Public Blockchain or Full Asynchronous BFT:** Assumes a single trusted localhost coordinator, synchronous request-response over HTTP, trusted initial genesis distribution, and at most one Byzantine validator.
* **Three-Validator Collusion Risk:** Three colluding or compromised validators hold a 3-of-4 threshold and can sign conflicting or arbitrary blocks if their private keys are stolen together.
* **Tamper-Evident, Not Physically Immutable:** Rewriting SQLite storage triggers detectable hash/certificate failures during verification; however, an attacker controlling >= 3 validator private keys *and* validator storage can produce forged alternate histories.
* **Timestamps Not Externally Trusted:** Block and event timestamps reflect local machine UTC clocks (`block_timestamp` / `event_timestamp`) rather than an external trusted timestamping authority.
* **Human Intent Limitation:** A 3-of-4 threshold-signed block proves validator approval of a cryptographically signed provenance record under this trust model; it does not prove whether the underlying recipient or leaked document disclosure was malicious or accidental.
* **Unauthenticated Localhost Binding:** Services bind to `127.0.0.1` for local prototype testing and must not be exposed directly to untrusted networks without authentication and TLS.

### Recovery Procedure After Tampering or Fork Conflict
1. Stop the affected validator (`./scripts/stop_validators.sh validator-N`) and preserve its corrupted DB and logs (`storage/validators/validator-N/`) for forensic inspection.
2. Verify the remaining 3 healthy nodes via `GET /api/ledger/verify`.
3. Provision a clean DB for the recovered node against the immutable `genesis_config.json` and replicate committed blocks `1..H` from the verified healthy quorum before bringing it back online.
