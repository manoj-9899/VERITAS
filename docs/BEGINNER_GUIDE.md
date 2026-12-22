# VERITAS — Complete Beginner's Guide

Welcome to **VERITAS** (*Verified Encrypted Records, Immutable Tracking & Attribution System*).  
This guide walks you step-by-step from zero background knowledge to running, testing, and demonstrating the entire platform locally on Ubuntu Linux (`mode="offline"`).

Nothing in this guide requires cloud accounts, external KMS servers, or public blockchains—every piece runs locally on `127.0.0.1`.

---

## 1. What VERITAS Does (In Plain Language)

### The Real-World Problem
Suppose an organization sends one sensitive PDF (for example, a board briefing or defense memo) to multiple people—say **Alice** and **Bob**. Weeks later, a copy of that PDF leaks online. Even if the file was encrypted in transit, ordinary encryption stops working the moment an authorized recipient unlocks and saves the PDF. Without per-session tracking, there is no way to prove *whose* decrypted copy leaked.

### How VERITAS Solves It
VERITAS attaches a permanent, tamper-evident trail to every decryption without exposing private keys or keeping plaintext documents on the server:

1. **Quantum-Safe Keys (`ML-KEM-768` & `ML-DSA-65`) + Fast File Encryption (`AES-256-GCM` + `HKDF-SHA256`):**
   - Each recipient creates two post-quantum keypairs offline inside their own Desktop app vault (`ML-KEM-768` for locking/unlocking shared keys, `ML-DSA-65` for signing receipts). Private keys never leave the user's machine.
   - When an administrator uploads a PDF, the backend encrypts the file **once** with `AES-256-GCM`, deletes the plaintext from memory, and wraps the decryption key separately for Alice and Bob using `ML-KEM-768`.
2. **Isolated Local Vaults (`XDG_DATA_HOME`):**
   - Private keys stay sealed inside `identity_vault.json` (`0600` file permissions) protected by an `Argon2id` + `AES-256-GCM` passphrase lock. Setting `XDG_DATA_HOME` lets you run separate offline vaults (such as Alice's and Bob's) side-by-side on one computer.
3. **Invisible Forensic Watermarking (`8×8` 2D DCT + `Hamming(7,4)` + `CRC-32`):**
   - When Alice decrypts her `.zip` package, the Desktop app embeds a unique 128-bit session ID invisibly across pages using `8×8` DCT frequency modulation and error correction (`Hamming(7,4)`), while **preserving selectable PDF text and vector shapes** (falling back to raster only if an unusual PDF blocks overlay insertion). Alice and Bob get visually indistinguishable PDFs with different hidden session fingerprints.
4. **Signed Receipts (`ML-DSA-65`) & 4-Validator Ledger (`127.0.0.1:8101–8104`):**
   - Before saving her watermarked PDF, Alice's app signs a `DECRYPTION_PROVENANCE` receipt with her `ML-DSA-65` private key (`provenance_outbox/`).
   - The administrator imports that signed receipt and anchors it across **4 independent validator nodes** (`validator-1`..`validator-4`). At least **3 of 4 validators** must verify and vote before committing a block, so no single administrator or compromised node can rewrite history.

---

## 2. How the Pieces Fit Together

| Role / Component | Software Interface | What It Owns & Does |
| --- | --- | --- |
| **Administrator** | React Web Console (`http://127.0.0.1:5173`) + FastAPI (`127.0.0.1:8000`) | Signs in with `administrator` role; registers recipients' public keys; uploads/encrypts PDFs once; downloads `.zip` packages; imports signed provenance receipts and anchors blocks. Never holds recipient private keys. |
| **Recipient** (e.g., Alice / Bob) | PySide6 Offline Desktop App (`./scripts/start_desktop.sh`) | Generates `ML-KEM-768` + `ML-DSA-65` keys offline inside an isolated `XDG_DATA_HOME` vault; unlocks with passphrase; decrypts authorized `.zip` packages; embeds session watermark; exports `ML-DSA-65` receipt + watermarked PDF. |
| **Investigator** | React Web Console (`investigator` sign-in) | Uploads a suspected leaked PDF (analyzed in memory—never saved on disk); extracts watermark ID (with crop/rotation/scale recovery); checks SQLite or falls back directly to validator blocks; verifies `ML-DSA-65` signature and 3-of-4 quorum proof; reviews report & `trust_posture`. |
| **4-Validator Quorum** | Independent Python/Uvicorn nodes (`127.0.0.1:8101–8104`) | Independently verify `SignedRegistrySnapshot` + `ML-DSA-65` provenance signatures, enforce per-height vote locks, sign `QuorumCertificate`s (`>= 3 of 4`), and persist separate SQLite chains (`storage/validators/validator-{1..4}/`). |

---

## 3. Prerequisites & First-Time Setup

### System Prerequisites (Ubuntu Linux)
- **Python 3.12+** (managed inside repository `.venv`)
- **Native `liboqs`** shared library installed (verified via `import oqs` in `.venv`)
- **Node.js & npm** (for the React Web Console in `frontend/`)
- **Graphical Display (`DISPLAY` or `WAYLAND_DISPLAY`)** when opening the PySide6 Desktop GUI (`QT_QPA_PLATFORM=offscreen` is used automatically in automated tests)
- *(Optional)* **Google Chrome / Chromium** if running the automated browser E2E test (`tests/test_e2e_browser.py`)

### Run Idempotent Setup
From the repository root (`/home/manoj/Projects/VERITAS`):

```bash
cd /home/manoj/Projects/VERITAS
./scripts/setup.sh
```

`setup.sh` sets up `.venv`, checks `requirements.txt` and `liboqs` (`ML-KEM-768` + `ML-DSA-65`), prepares `frontend/node_modules`, creates default `.env` files if missing, and initializes the 4-validator cluster (`./scripts/init_validators.sh`) if `storage/validators/genesis_config.json` does not exist yet.

### Verify Health Any Time
```bash
./scripts/status.sh
curl -s http://127.0.0.1:8000/api/system/health
```

Expected health JSON: `{"status":"online","application":"VERITAS",...,"mode":"offline","database":{"status":"connected","engine":"sqlite",...}}`.

---

## 4. Step-by-Step End-to-End Walkthrough

Follow Steps 0–5 in exact order. Use a temporary folder such as `~/veritas_walkthrough/` for exported JSONs, `.zip` bundles, and decrypted PDFs—never store test plaintext inside `storage/`.

```bash
mkdir -p ~/veritas_walkthrough/{exports,packages,downloads,bob_vault}
```

### Step 0 — Clean Start (or Reset to Height `#0`)

If starting a fresh walkthrough or live demonstration, stop running services cleanly first:

```bash
./scripts/stop_all.sh
```

*(Optional clean reset—only run this if you want to wipe prior test data and reset the ledger back to block height `#0`):*

```bash
rm -rf storage/database/veritas.db* \
       storage/encrypted_documents/* \
       storage/registry_authority/* \
       storage/validators/* \
       ~/.local/share/veritas-desktop \
       ~/veritas_walkthrough/bob_vault \
       ~/veritas_walkthrough/downloads/* \
       ~/veritas_walkthrough/exports/* \
       ~/veritas_walkthrough/packages/*
./scripts/init_validators.sh
```

Now launch all 6 local services (4 validators + FastAPI backend + Vite frontend):

```bash
./scripts/start_all.sh
./scripts/status.sh
```

Wait until **Backend**, **Frontend**, and **validator-1..validator-4** all report `healthy` (at `height=0`).

---

### Step 1 — Generate Offline Keys (Alice & Bob) & Register as Administrator

1. **Launch Alice's Desktop Client** (uses default vault `~/.local/share/veritas-desktop`):
   ```bash
   ./scripts/start_desktop.sh &
   ```
   - Open **My Cryptographic Keys** in the left sidebar.
   - Enter a passphrase (e.g., `AlicePass123`) and click **Generate PQC Keys & Create Encrypted Vault**.
   - Click **Export Public Identity JSON** and save as `~/veritas_walkthrough/exports/alice_public.json`.

2. **Launch Bob's Desktop Client in an Isolated Vault** (optional second recipient on the same machine):
   ```bash
   XDG_DATA_HOME=~/veritas_walkthrough/bob_vault ./scripts/start_desktop.sh &
   ```
   - Create Bob's vault (`BobPass123`) and export `~/veritas_walkthrough/exports/bob_public.json`.

3. **Sign In to the Web Console as Administrator:**
   - Open `http://127.0.0.1:5173` in your browser.
   - Sign in with the local default `administrator` credentials:
     - **Username:** `admin`
     - **Password:** `veritas-admin-local`
   - Notice server-side RBAC scopes the sidebar strictly to Administrator pages (`Security Overview`, `Recipients`, `Documents`, `Distribution`, `Audit Ledger`, `Settings`).

4. **Register Public Identities:**
   - Go to **Recipients** (`http://127.0.0.1:5173/recipients`).
   - Click **Register Recipient** → **Import Public Identity JSON** → choose `alice_public.json`.
   - Enter Recipient Code `ALICE-01` and Full Name `Alice Vance`, then click **Register Public Identity**.
   - Copy Alice's generated **Recipient UUID** (`xxxxxxxx-xxxx-...`), return to **Alice's Desktop App → My Cryptographic Keys**, paste it into **Paste Recipient UUID from Web Console**, and click **Bind Recipient UUID**.
   - *(Repeat for Bob as `BOB-02` with his UUID in Bob's Desktop window.)*

---

### Step 2 — Encrypt & Distribute a Document (Once)

1. Prepare any sample multi-page PDF with text (for example `~/veritas_walkthrough/board_brief.pdf`).
2. In the Administrator Web Console, open **Documents** (`http://127.0.0.1:5173/documents`).
3. Drop/select `board_brief.pdf`, set **Document Title** (e.g., `Board Strategy Briefing`), check authorized active recipients (`ALICE-01`, `BOB-02`), and click **Encrypt & Seal Packages**.
   - The backend encrypts `board_brief.pdf` once (`AES-256-GCM`), discards plaintext, and stores only the ciphertext `.enc` blob. You can confirm zero raw PDFs sit in backend storage:
     ```bash
     find storage/ -name "*.pdf"   # Should print nothing
     ```
4. Open **Distribution** (`http://127.0.0.1:5173/distribution`), select the document, and click **Download .zip** for Alice (and Bob if testing multi-recipient isolation), saving to `~/veritas_walkthrough/packages/`.

---

### Step 3 — Unlock Desktop Vault, Decrypt & Embed Session Watermark

1. Switch to **Alice's Desktop Client** → **Import Document Package**.
2. Click **Select Package ZIP** and open Alice's `.zip` bundle.
   - *(Try opening Bob's `.zip` inside Alice's vault if you want to verify `ML-KEM-768` key isolation—it rejects cleanly because Alice lacks Bob's private key.)*
3. If the vault is locked, enter `AlicePass123` and click **Unlock Vault**.
4. Click **Decrypt & Watermark Document**:
   - Decapsulates Alice's `CEK`, verifies `SHA-256`, embeds a fresh session watermark while keeping selectable text and vector strokes intact, re-extracts in memory (`EXTRACTED`), and signs a `DECRYPTION_PROVENANCE` JSON with Alice's `ML-DSA-65` private key into `provenance_outbox/` (`0600`).

---

### Step 4 — Commit Provenance Receipt & Anchor into the 4-Validator Ledger

1. **Export Receipt & Save Watermarked PDF (Desktop):**
   - Click **Export Signed Provenance JSON...** and save `~/veritas_walkthrough/exports/alice_provenance.json`.
   - Click **Save Watermarked PDF...** and save `~/veritas_walkthrough/downloads/alice_leaked_briefing.pdf`.
   - *(Custody Guard Tip: If you launch desktop with `VERITAS_REQUIRE_RECEIPT_COMMITMENT=true`, **Save Watermarked PDF...** stays locked until you export the signed provenance receipt first!)*
2. **Import & Anchor (Web Console):**
   - In Administrator Console → **Audit Ledger** (`http://127.0.0.1:5173/audit-ledger`), click **Import Provenance JSON** and select `alice_provenance.json`.
   - The pending badge updates to **Anchor Pending (1)**. Click **Anchor Pending (1)** to run 3-of-4 `ML-DSA-65` voting and commit **Block #1**.
   - Click **Verify Full Chain** to confirm hash continuity from genesis across validators (`QuorumCertificate` + `SignedRegistrySnapshot`).

---

### Step 5 — Simulate a Leak & Run Forensic Attribution (as Investigator)

1. In the Web Console top bar, click **Sign Out** (Administrator accounts cannot run `/api/investigations/*` due to server-side RBAC).
2. Sign in with the local `investigator` credentials:
   - **Username:** `investigator`
   - **Password:** `veritas-investigator-local`
   - Notice Administrator links disappear from the sidebar and **Investigator Overview** (`http://127.0.0.1:5173/investigations`) loads.
3. Click **New Investigation** (`http://127.0.0.1:5173/investigations/new`).
4. Upload `~/veritas_walkthrough/downloads/alice_leaked_briefing.pdf` and click **Start Investigation**:
   - The backend streams the PDF purely in memory (`0` leaked PDFs written to disk), extracts the session watermark (even if cropped, rotated 90°/180°/270° or skewed `±3.5°`, or scaled `0.90–1.10×`), verifies Alice's `ML-DSA-65` signature, and audits the 3-of-4 ledger block—even if `ProvenanceEventRecord` rows in SQLite were cleared (via ledger-first block scan fallback).
   - Output displays **`ATTRIBUTION_VERIFIED`**, identifying `recipient_id` (`ALICE-01`), `document_id`, `block_height` (`1`), SHA-256 `report_hash`, explicit `FORENSIC_LIMITATIONS`, and `trust_posture`.
5. **Negative Control Check:** Upload an unwatermarked PDF (`board_brief.pdf`). VERITAS refuses to guess and returns **`WATERMARK_NOT_FOUND`** with attribution **`Withheld`**.

---

## 5. Running Automated Tests & Hardening Options

Run these commands from the repository root (`stop_all.sh` is optional—tests use temporary directories and free ports without touching live `storage/`):

```bash
# 1. Complete Python test suite (79 tests: crypto, desktop, watermarking, RBAC, ledger recovery, mTLS, Chrome E2E)
QT_QPA_PLATFORM=offscreen .venv/bin/pytest -q

# 2. Frontend React unit & RBAC console tests (9 tests)
npm --prefix frontend test

# 3. Frontend production bundle check
npm --prefix frontend run build
```

For production/air-gapped hardening—including **validator mTLS (`--enable-mtls`, `--mtls-enabled`, `VERITAS_VALIDATOR_MTLS_*`)**, **Registry Authority key isolation (`VERITAS_REGISTRY_AUTHORITY_DIR`)**, **external offline signing hooks (`VERITAS_REGISTRY_AUTHORITY_SIGNING_HOOK`)**, and explicit clock/report boundaries (`VERITAS_DEPLOYMENT_PROFILE`, `VERITAS_CLOCK_TRUST_NOTE`)—follow **[docs/AIR_GAPPED_HARDENING.md](AIR_GAPPED_HARDENING.md)**.

---

## 6. Common Beginner Pitfalls & Troubleshooting

- **`401 Unauthorized` or `403 Forbidden` when visiting routes:** Admin routes (`/recipients`, `/documents`, `/distribution`, `/audit-ledger`) require `admin`, while `/investigations/*` requires `investigator`. Click **Sign Out** in the top header and sign in with the matching account.
- **Wrong keys or "Decryption failed" in Desktop App:** Make sure you bound the **Recipient UUID** in the *same* vault (`XDG_DATA_HOME`) whose `public.json` you registered, and that you downloaded *that* recipient's matching `.zip` bundle (Alice cannot open Bob's `.zip`).
- **`EVENT_NOT_ANCHORED` when investigating a leaked PDF:** You decrypted and watermarked the PDF, or uploaded the provenance JSON, without clicking **Anchor Pending** on `/audit-ledger`. Anchor the pending event first, then re-run the investigation.
- **UI/Desktop changes or `.env` flags do not take effect:** Remember to restart background processes (`./scripts/stop_all.sh && ./scripts/start_all.sh`, or relaunch `./scripts/start_desktop.sh`) after editing configuration or environment variables such as `VERITAS_REQUIRE_RECEIPT_COMMITMENT=true`.
- **Desktop GUI fails to open over SSH:** PySide6 requires an active X11/Wayland session (`DISPLAY` or `WAYLAND_DISPLAY`). Use `QT_QPA_PLATFORM=offscreen` only for headless `pytest` runs, not interactive GUI windows.
- **`./scripts/init_validators.sh` refuses to overwrite:** Existing validator keys/blocks are protected by design (`ValidatorIdentityError`). Clear `storage/validators/*` intentionally (see Step 0) only when resetting test state.
