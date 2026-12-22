# VERITAS — 22-Slide Presentation Deck Blueprint & Speaker Notes

**Project:** **VERITAS** — *Verified Encrypted Records, Immutable Tracking & Attribution System*  
**Format:** 6 Acts · 22 Slides (clean slide text + presenter notes separated for your slide deck partner)

---

## Deck Map at a Glance

| Act | Slides | Story Focus |
| --- | --- | --- |
| **Act 1** | Slides 1–4 | **The Problem & Big Idea** — Why standard PDF security isn't enough |
| **Act 2** | Slides 5–8 | **Architecture & Trust Boundaries** — Local setup, three roles & guardrails |
| **Act 3** | Slides 9–12 | **Cryptography & Watermarking** — Hybrid locks, offline vaults & invisible marks |
| **Act 4** | Slides 13–15 | **The Witness Council** — 4-validator consensus, quorum & fault tolerance |
| **Act 5** | Slides 16–19 | **Forensic Trail & Verification** — Leak attribution, revocation & automated tests |
| **Act 6** | Slides 20–22 | **Honest Scope & Next Steps** — Forensic boundaries, takeaways & Q&A |

> **Pacing Tip:** For a **15–20 min slot**, present all 22 slides at ~35 seconds each (staying visual) + a 4-minute live demo. For a **10–12 min slot**, pair **Slides 2+3**, **10+11**, and **14+15** smoothly while keeping the same story flow.

---

## Act 1 — The Problem & Big Idea

### Slide 1: Title & Opening
- **Title:** **VERITAS** — Post-Quantum Document Custody & Forensic Leak Attribution
- **Subtitle:** Offline-first secure document sharing, invisible watermarking, and tamper-evident proof
- **Slide Bullets:**
  - Runs **100% locally on `127.0.0.1`** with zero external cloud or internet dependency
  - Built across four cohesive components: Web Console, FastAPI Engine, Offline Desktop App & 4-Node Ledger
  - Designed for transparent, end-to-end verification from encryption through leak investigation
- **Visual Note:** Clean Light Editorial title banner showing the four local building blocks (`Web UI :5173`, `API :8000`, `4 Validators :8101–8104`, `Offline Desktop App`).
- **Speaker Notes:** *"Today we are presenting VERITAS—an offline-first system that not only encrypts sensitive PDFs for authorized recipients, but also lets investigators cryptographically prove which decryption session produced a leaked copy later."*

---

### Slide 2: The Real-World Problem
- **Title:** Sharing Confidential PDFs Creates an Accountability Blind Spot
- **Slide Bullets:**
  - Teams regularly share sensitive PDFs (board briefings, financial audits) with multiple recipients
  - Once an authorized user opens a standard PDF, every recipient holds an identical unmarked file
  - If a copy leaks online later, teams have no reliable, non-repudiable proof of which copy leaked
  - Today's encrypted traffic also faces future *"harvest now, decrypt later"* quantum risks
- **Visual Note:** Split graphic: `1 Confidential PDF` sent to `Alice` and `Bob` → `Mystery Leaked Copy` → question marks over both recipients + quantum risk icon.
- **Speaker Notes:** *"Imagine sending one confidential board briefing to Alice and Bob. Standard encryption only protects the file while it travels—the moment it's decrypted, accountability disappears."*

---

### Slide 3: Why Traditional Tools Fall Short
- **Title:** Why Passwords, Cloud DRM & Single-Server Logs Aren't Enough
- **Slide Bullets:**
  - **Encryption stops at unlock:** Passwords protect files at rest, not after an authorized user saves a copy
  - **Single servers can be altered:** One central log database is a single point of failure and trust
  - **Raw watermarks alone can be spoofed:** An unauthenticated tag shouldn't be enough to accuse someone
- **Visual Note:** Before/After comparison bar: Traditional tools (*stops at decryption / single log*) vs. VERITAS (*continuous custody from lock to ledger*).
- **Speaker Notes:** *"Even adding a naive watermark or keeping a normal server log isn't strong forensic proof—a single server admin could alter logs, and an unsigned watermark can't prove which key opened the file."*

---

### Slide 4: The Big Idea — Three Pillars
- **Title:** How VERITAS Solves This in Three Layers
- **Slide Bullets:**
  - **1. Quantum-Safe Locks & Isolation:** Encrypt once (`AES-256-GCM`) and wrap individual post-quantum key envelopes per recipient
  - **2. Mandatory Invisible Watermarks + Signed Receipts:** Stamp each opened PDF before saving and sign a cryptographic receipt offline
  - **3. 3-of-4 Replicated Ledger:** Record signed receipts across 4 independent validators so history cannot be quietly rewritten
- **Visual Note:** Three clean numbered cards: `1. Protect & Isolate` → `2. Watermark & Sign` → `3. Anchor & Verify`.
- **Speaker Notes:** *"VERITAS connects three layers: quantum-safe packaging, mandatory session watermarking with offline digital signatures, and multi-validator quorum proof."*

---

## Act 2 — Architecture & Trust Boundaries

### Slide 5: Complete Local Architecture
- **Title:** 100% Local Architecture (`127.0.0.1`)
- **Slide Bullets:**
  - **Web Console (`127.0.0.1:5173`):** React + Vite UI with separate Administrator and Investigator modes
  - **Backend & Forensic Engine (`127.0.0.1:8000`):** FastAPI service managing recipients, encryption, packages & attribution
  - **4 Validator Nodes (`8101–8104`):** Independent processes (`validator-1`..`validator-4`) voting and committing blocks
  - **Recipient Desktop App (PySide6):** Offline workstation for private keys, decryption, watermarking & signing
- **Visual Note:** Clean 4-box Mermaid/system diagram connecting Desktop App ↔ Admin UI → FastAPI Backend ↔ 4 Validators ↔ Investigator UI.
- **Speaker Notes:** *"Notice the separation: the recipient's Desktop App operates completely offline with no network connection to the backend—only public keys and signed receipts cross between them."*

---

### Slide 6: Clear Separation of Roles
- **Title:** Three Roles With Strict Boundaries
- **Slide Bullets:**
  - **Administrator:** Registers public keys, encrypts PDFs, distributes `.zip` bundles, anchors ledger blocks & revokes access
  - **Recipient (Offline):** Generates and holds private keys locally, unlocks `.zip` packages, saves watermarked PDFs & exports signed receipts
  - **Investigator:** Uploads suspected leaked PDFs, inspects the evidence chain & negative results, and exports attribution reports
- **Visual Note:** Three-column role layout with crisp icon + primary actions per role (including screenshot crop of the Web Console role switcher).
- **Speaker Notes:** *"Each role sees only what it needs. The Administrator never touches private keys, the Recipient never sees others' packages, and the Investigator never guesses when evidence is missing."*

---

### Slide 7: Storage Privacy & Zero-Plaintext Rule
- **Title:** Zero Plaintext PDFs & Zero Private Keys on the Server
- **Slide Bullets:**
  - Uploaded PDFs are encrypted in memory once, stored as owner-only `.enc` ciphertext blobs (`0600`), and discarded
  - Suspected leaked PDFs uploaded for investigation are analyzed strictly in memory—never saved to disk
  - Private keys live solely inside the recipient's offline encrypted vault, never in backend SQLite
- **Visual Note:** Diagram of local `storage/` folders (`database/`, `encrypted_documents/*.enc`, `validators/`, `registry_authority/`) next to a terminal output highlight: `find storage/ -name "*.pdf" → 0 files`.
- **Speaker Notes:** *"During our live check, searching the entire server `storage/` directory for `.pdf` files returns zero results—neither confidential uploads nor suspected leaks ever sit on disk."*

---

### Slide 8: Built-In Security Guardrails
- **Title:** Guardrails Against Real-World Attacks & Mistakes
- **Slide Bullets:**
  - **Strict upload validation:** Accepts only `.pdf` files (`≤ 25 MiB`) and rejects arbitrary formats early
  - **Private-key refusal:** Web registration inspects uploaded JSON and rejects private vault files (`identity_vault.json`)
  - **Hardened `.zip` importer:** Rejects path traversal (`..`), symlinks, duplicate entries, and zip bombs
  - **Strong validation & CORS isolation:** Unprocessable inputs return structured HTTP `422` errors with explicit localhost CORS rules
- **Visual Note:** Four clean shield callouts showing exact guards (File Check, Vault Refusal, ZIP Check, `0600` Storage).
- **Speaker Notes:** *"Security wasn't bolted on at the end. Even importing a recipient's private vault file by mistake is immediately blocked in the UI and rejected by strict schema rules on the server."*

---

## Act 3 — Cryptography & Invisible Watermarking

### Slide 9: Hybrid Post-Quantum Encryption
- **Title:** Single-Ciphertext `AES-256-GCM` + Per-Recipient `ML-KEM-768`
- **Slide Bullets:**
  - **Encrypted once:** Each PDF gets a random 256-bit key (`CEK`) sealed with `AES-256-GCM` and canonical document AAD
  - **Individual key envelopes:** A unique `ML-KEM-768` encapsulation + `HKDF-SHA256` wraps the key separately for every recipient
  - **Digest tracking & clean packages:** Computes `original_sha256` / `encrypted_sha256` and names downloads clearly (`<doc-slug>-<code>-<id>.zip`)
- **Visual Note:** Flow diagram: `PDF` → `1 Shared encrypted_document.bin` + `manifest.json` + distinct `recipient_envelope.json` inside Alice's and Bob's `.zip` files.
- **Speaker Notes:** *"Why single-ciphertext? If a 20 MB briefing goes to 50 people, we encrypt the large file only once, and only wrap tiny per-recipient post-quantum key envelopes inside each `.zip`."*

---

### Slide 10: Offline Key Vaults & UUID Binding
- **Title:** Offline Key Generation & Cryptographic Account Binding
- **Slide Bullets:**
  - Recipients generate `ML-KEM-768` (encryption) and `ML-DSA-65` (signing) keypairs inside a local vault
  - Vault secrets are locked with **`Argon2id` + `AES-256-GCM`** (`0600` permissions) under user passphrase
  - Only a non-secret public identity file is exported and registered; locking the vault clears in-memory keys
  - Binding the assigned `Recipient UUID` locally with an `ML-DSA-65` signature links the device to the account
- **Visual Note:** Two isolated Desktop vaults (Alice & Bob) exporting public identity JSONs to the Administrator Directory, then receiving signed UUID bindings back.
- **Speaker Notes (Live Demo Cue):** *"In our demo, Alice and Bob run in completely separate local vault directories (`~/.local/share/veritas-desktop` and `XDG_DATA_HOME=.../bob_vault`) with their own passphrases (`AlicePass123`, `BobPass123`), exporting only public JSONs."*

---

### Slide 11: Cryptographic Recipient Isolation
- **Title:** Alice Can Open Her Package — Never Bob's
- **Slide Bullets:**
  - Every `.zip` bundle targets one specific `Recipient UUID` and `ML-KEM-768` public key
  - Opening Bob's package inside Alice's unlocked vault fails binding and decapsulation cleanly
  - No watermarked PDF, plaintext, or provenance receipt is produced on mismatch
- **Visual Note:** Side-by-side status comparison: `Alice Vault + Alice .zip → Unlocked & Verified` vs. `Alice Vault + Bob .zip → Decryption Failed`.
- **Speaker Notes:** *"Even if Alice intercepts Bob's `.zip` package—which contains the exact same shared `encrypted_document.bin`—her private key mathematically cannot unwrap Bob's `ML-KEM-768` envelope."*

---

### Slide 12: Mandatory Invisible Watermarking & Signed Receipts
- **Title:** Hidden Frequency Watermarking + `ML-DSA-65` Provenance
- **Slide Bullets:**
  - **Fresh per-session ID:** Generates a unique 128-bit `watermark_id` with `CRC-32` + interleaved `Hamming(7,4)` ECC
  - **Visual invisibility:** Embeds bits across PDF pages via **`8×8` 2D DCT** mid-band coefficients (OpenCV + PyMuPDF)
  - **Mandatory gate before save:** Must pass round-trip extraction (`EXTRACTED`) before **Save Watermarked PDF** unlocks
  - **Signed proof:** Signs a canonical `DECRYPTION_PROVENANCE` JSON receipt with `ML-DSA-65` tying the key to the watermark
- **Visual Note:** Desktop 4-step strip: `Select ZIP` → `Unlock & Bind` → `Decrypt & Watermark (EXTRACTED)` → `Save PDF + Export Signed Receipt`.
- **Speaker Notes:** *"A normal viewer sees a completely crisp, unchanged PDF. Under the hood, every page carries an error-corrected session ID, and Alice's signing key creates an unforgeable receipt in her local outbox."*

---

## Act 4 — The Witness Council (4-Validator Ledger)

### Slide 13: Why Four Independent Validators?
- **Title:** Distributed Verification Instead of a Single Central Log
- **Slide Bullets:**
  - Four separate HTTP processes (`validator-1`..`validator-4` on `127.0.0.1:8101–8104`), each with its own `ML-DSA-65` key and SQLite ledger
  - All nodes start deterministically from a shared genesis block (`height #0`) and verify signed Registry Authority snapshots
  - Each node enforces persistent **per-height voting locks** to prevent double-voting or silent history rewrites
- **Visual Note:** Screenshot/diagram of the four validator status cards on the **Audit Ledger** page (`height #0`, distinct fingerprints).
- **Speaker Notes:** *"Instead of trusting one backend SQLite table, VERITAS runs four independent validator servers. Each verifies the recipient's signature and registry snapshot on its own."*

---

### Slide 14: Quorum Voting, Merkle Roots & Chain Audits
- **Title:** Sealing Provenance Into a 3-of-4 Hash-Chained Ledger
- **Slide Bullets:**
  - **1-click receipt intake:** Operators import exported provenance JSON receipts directly in **Audit Ledger** (`Import Provenance JSON`)
  - **Signature gate:** Backend verifies the `ML-DSA-65` receipt (and rejects even a 1-character tampered payload with HTTP `422`)
  - **Quorum commitment:** Clicking **Anchor Pending** collects signed votes (`≥ 3 of 4` required; `4/4` when healthy) to seal a Merkle-rooted block
  - **Independent chain verification:** **Verify Full Chain** audits block hashes, Merkle roots, and quorum certificates across nodes
- **Visual Note:** Pipeline graphic: `Signed JSON Receipt` → `Pending Queue` → `3-of-4 Validator Votes` → `Block #1 Certificate`.
- **Speaker Notes:** *"Notice how tampering with a single hex digit in the provenance JSON is immediately rejected—the `ML-DSA-65` signature protects both the document hash and the watermark ID."*

---

### Slide 15: Quorum Resilience & Safe Halt
- **Title:** Liveness at `3/4` Online — Safe Refusal Below Quorum (`2/4`)
- **Slide Bullets:**
  - **1 validator offline (`3/4` reachable):** Quorum threshold (`3`) holds; new blocks still commit cleanly and nodes catch up on restart
  - **2 validators offline (`2/4` reachable):** Commits are refused cleanly and Investigator attribution flags **`LEDGER_UNAVAILABLE`**
  - **Byzantine bound:** Tolerates at most 1 crashed or compromised node without sacrificing ledger integrity
- **Visual Note:** Two-state diagram: `3/4 Online → Block Committed (Resilient)` vs. `2/4 Online → LEDGER_UNAVAILABLE (Safe Fail-Closed)`.
- **Speaker Notes (Live Demo Cue):** *"In live testing, we stop `validator-4` via `./scripts/stop_validators.sh validator-4` to prove 3-of-4 still works, then restore it cleanly."*

---

## Act 5 — Following the Trail: Leak Investigation & Governance

### Slide 16: Tracing a Suspected Leaked PDF
- **Title:** End-to-End Forensic Investigation (`Investigator Mode`)
- **Slide Bullets:**
  - Investigator switches role to **Investigator** and opens **New Investigation**
  - Uploads the suspected leaked PDF (`≤ 25 MiB`; processed in memory with zero disk storage)
  - VERITAS extracts the watermark, matches provenance, verifies `ML-DSA-65`, and audits the 3-of-4 validator block
  - Returns **`ATTRIBUTION_VERIFIED`** with clear distinction between *observed* vs. *cryptographically verified* evidence
- **Visual Note:** Clean UI visual of the Investigator upload panel + **`ATTRIBUTION_VERIFIED`** verdict banner.
- **Speaker Notes (Live Demo Cue):** *"Now we put on the Investigator hat, upload `alice_leaked_briefing.pdf`, and within seconds trace it cleanly back to `ALICE-01` via Block `#1`."*

---

### Slide 17: Seven-Stage Evidence Chain & Exportable Reports
- **Title:** Auditable Evidence Chain & Tamper-Checked Reports
- **Slide Bullets:**
  - Displays all **7 verification stages** from PDF intake to 3-of-4 validator quorum certificate
  - Shows extracted `Watermark ID`, `ML-DSA-65` signer identity (`ALICE-01`), block height, and Merkle inclusion
  - Computes a canonical report `SHA-256` integrity hash (**Backend Hash Verified**) and exports both **JSON** and formatted **PDF** reports
- **Visual Note:** Visual callout connecting: `Watermark ID` → `ML-DSA-65 Signature` → `Ledger Block #1` → `Downloadable Forensic PDF Report`.
- **Speaker Notes:** *"Every claim in the report is linked to observable hashes and signatures, and the investigator can download a clean PDF report ready for audit review."*

---

### Slide 18: Honest Negative Testing ("Withheld" Principle)
- **Title:** No Valid Proof Means No False Accusation
- **Slide Bullets:**
  - Uploading an unwatermarked control PDF returns **`WATERMARK_NOT_FOUND`**
  - Recipient attribution explicitly stays **`Withheld`** rather than guessing or blaming Alice or Bob
  - Pending/unanchored or corrupted evidence yields explicit non-verified states (`EVENT_NOT_ANCHORED`, `WATERMARK_CORRUPTED`, `PROVENANCE_SIGNATURE_INVALID`)
- **Visual Note:** Side-by-side comparison: `Watermarked Leak → ATTRIBUTION_VERIFIED (ALICE-01)` vs. `Clean Control PDF → WATERMARK_NOT_FOUND (Withheld)`.
- **Speaker Notes (Live Demo Cue):** *"Just as important as catching Alice's leak is proving we never accuse anyone falsely. Uploading `unwatermarked_control.pdf` explicitly reports `WATERMARK_NOT_FOUND` and `Withheld`."*

---

### Slide 19: Recipient Revocation & Automated Test Coverage
- **Title:** Instant Revocation & Verified System Reliability
- **Slide Bullets:**
  - **Access revocation:** Revoking a recipient (`BOB-02`) disables package downloads (**`Package Disabled`**) and blocks future distributions immediately
  - **Historical continuity:** Pre-revocation decryption receipts remain cryptographically verifiable for past leak investigations
  - **Automated verification:** Backed by **`70` Python/PySide6 tests** and **`9` frontend tests** covering crypto, `.zip` security, watermarking, consensus & attribution
- **Visual Note:** UI badge highlight (`Package Disabled (revoked)`) alongside test summary block (`70 pytest passed · 9 frontend tests passed`).
- **Speaker Notes:** *"Revoking an offboarded employee blocks all future access right away while preserving past forensic audit history—and every core security check is covered by automated tests."*

---

## Act 6 — Honest Scope & Next Steps

### Slide 20: Honest Forensic & Prototype Boundaries
- **Title:** What VERITAS Proves — and What It Intentionally Discloses
- **Slide Bullets:**
  - **Key possession ≠ human intent:** Proves which unlocked key decrypted and watermarked a copy—not physical intent or endpoint malware
  - **Watermark physical bounds:** `8×8` DCT tolerates normal PDF viewing/re-saving, while heavy cropping, rotation, or print-scan noise can destroy the signal
  - **Clock & deployment scope:** Runs on a single localhost host (`127.0.0.1`) with local host UTC clocks (no external RFC 3161 TSA yet)
- **Visual Note:** Clean two-column table: *Cryptographically Proven* vs. *Disclosed Prototype Boundaries* (matching the report's yellow Limitations card).
- **Speaker Notes:** *"Stating exact forensic boundaries makes the system credible—we explicitly display all 7 prototype limitations inside every investigation report."*

---

### Slide 21: Key Engineering Takeaways
- **Title:** Core Lessons From Building VERITAS
- **Slide Bullets:**
  - **Usability + zero-trust security work together:** Calm UIs and plain-language status reduce operator mistakes without weakening crypto
  - **Single-pass hybrid cryptography scales cleanly:** One `AES-256-GCM` payload + compact `ML-KEM-768` envelopes avoids redundant encryption
  - **Accountability requires layered proof:** Combining watermarks, `ML-DSA-65` signatures, and multi-node consensus beats any single mechanism alone
- **Visual Note:** Four clean takeaway pillars connecting UX, Cryptography, Watermarking, and Distributed Consensus.
- **Speaker Notes:** *"Our biggest takeaway was that security fails when operators bypass complex interfaces—simplifying the UI while keeping strict cryptographic invariants turned a complex protocol into an approachable workflow."*

---

### Slide 22: Future Roadmap & Q&A
- **Title:** Next Steps & Live Q&A
- **Slide Bullets:**
  - **Deployment hardening:** Multi-host deployment across physically separated validator machines + hardware TPM/HSM key custody
  - **Authenticated & print-resilient marks:** Enable keyed `HMAC-SHA256` watermarking by default and improve geometric crop/print-scan recovery
  - **External trusted timestamps:** Integrate an RFC 3161 Timestamping Authority alongside validator block heights
  - **Live Q&A:** Happy to walk through the architecture, live demo, or any code module
- **Visual Note:** Clean closing slide with 3 roadmap icons + large **"Questions & Live Demo Walkthrough"** callout.
- **Speaker Notes:** *"Thank you! Our blank environment and automated test suite are ready—we're happy to answer any questions or walk through any screen live."*
