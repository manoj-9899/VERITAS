# VERITAS — Complete Step-by-Step Setup, Usage, and Testing Guide

This guide walks you through everything needed to set up, run, use, and test **VERITAS** (*Verified Encrypted Records, Immutable Tracking & Attribution System*) from start to finish on one Ubuntu Linux computer.

No prior background in post-quantum cryptography, FastAPI, React, or distributed ledgers is required. Every step explains **what to do**, **what it means**, **why it is necessary**, and the **expected result**.

---

## What VERITAS Does (In Plain English)

Imagine an organization needs to share sensitive PDF documents with trusted recipients (for example, Alice and Bob) on an offline local network, and later a copy of a PDF leaks. How can investigators prove **whose decrypted copy** leaked without guessing?

VERITAS solves this in four connected parts running safely on your own computer (`127.0.0.1`, meaning offline / loopback-only):

1. **Recipient Desktop App (PySide6):** A private desktop program for Alice or Bob. It creates their personal encryption and signing keys inside a password-locked local vault. **Private keys never leave this desktop app.**
2. **Backend Server (FastAPI + SQLite):** Stores registered recipient *public* keys, encrypts uploaded PDFs once using `AES-256-GCM`, locks the decryption key inside separate `ML-KEM-768` "digital envelopes" for each chosen recipient, and runs forensic attribution checks when asked.
3. **4-Validator Replicated Ledger:** Four independent local mini-servers (`validator-1` to `validator-4`). When someone decrypts a document, their desktop app creates a signed receipt (`ML-DSA-65`), and at least **3 out of 4 validators** must verify and sign off on a block before it is permanently recorded.
4. **Web Console (React + Vite):** Browser dashboard divided into two roles:
   - **Administrator Plane:** Manage recipients, upload/encrypt PDFs, download recipient packages, and monitor the 4-validator ledger.
   - **Investigator Console:** Upload a suspected leaked PDF to extract its hidden watermark, check the signed decryption receipt, verify the 3-of-4 blockchain proof, and export official reports.

---

## Part 1: Prerequisites & Opening the Project Folder

### Step 1.1: Open a terminal inside the repository root

- **What to do:**
  ```bash
  cd /home/manoj/Projects/VERITAS
  pwd
  ```
- **What it means:** Moves your terminal session into the main `VERITAS` project folder and prints your current directory path.
- **Why it is necessary:** All setup, startup, and test scripts expect to be run from this folder because they look up `.venv/`, `frontend/`, `backend/`, and `storage/` relative to the repository root.
- **Expected result:** Terminal outputs `/home/manoj/Projects/VERITAS`.

### Step 1.2: Verify required system tools are installed

- **What to do:**
  ```bash
  python3.12 --version
  node -v
  npm -v
  ```
- **What it means:** Checks that Python 3.12 (used by the backend, crypto engine, ledger validators, and desktop app) and Node.js + npm (used by the web console) are installed on your Ubuntu system.
- **Why it is necessary:** Running VERITAS locally requires Python 3.12+ (with native `liboqs` installed on the machine for post-quantum algorithms) and Node.js 20+ for the React/Vite interface.
- **Expected result:** Versions print cleanly without `"command not found"`, for example `Python 3.12.13`, `v22.22.1`, and `10.x.x`.

---

## Part 2: Initial Setup & Installation

### Step 2.1: Run the automated local setup script

- **What to do:**
  ```bash
  ./scripts/setup.sh
  ```
- **What it means:** Runs VERITAS's safe, repeatable installer script ([scripts/setup.sh](file:///home/manoj/Projects/VERITAS/scripts/setup.sh)) that performs five setup tasks:
  1. Checks or creates `.venv/` (an isolated Python environment containing packages from `requirements.txt`).
  2. Verifies Python packages (`fastapi`, `uvicorn`, `sqlalchemy`, `cryptography`, `argon2`, `pymupdf`, `opencv-python-headless`, `PySide6`) and confirms native post-quantum algorithms `ML-KEM-768` and `ML-DSA-65` load through `liboqs-python`.
  3. Checks or installs frontend JavaScript libraries inside `frontend/node_modules/`.
  4. Copies `.env.example` to `.env` and `frontend/.env.example` to `frontend/.env` *only if they do not exist yet*.
  5. Initializes `storage/validators/` and `storage/registry_authority/` with cryptographic keys and genesis blocks for the 4 validators *only if they do not exist yet*.
- **Why it is necessary:** Prepares every runtime dependency and creates the initial 4-node blockchain state safely without overwriting existing databases or validator identities.
- **Expected result:** Terminal prints steps `[1/5]` through `[5/5]`, ending with:
  `Setup complete. Run ./scripts/start_all.sh to launch all local services.`

---

## Part 3: Understanding Configuration Files & Data Storage

### Step 3.1: Inspect default backend and frontend settings (no edits required)

- **What to do:**
  ```bash
  cat .env.example
  cat frontend/.env.example
  ```
- **What it means:** Displays the local configuration defaults.
  - `.env` tells the backend to bind only to `127.0.0.1` on port `8000`, run in `offline` mode, store SQLite data in `storage/database/veritas.db`, and store encrypted files in `storage/encrypted_documents/`.
  - `frontend/.env` tells the React web UI where to reach the backend (`VITE_API_BASE_URL=http://127.0.0.1:8000`).
- **Why it is necessary:** Knowing where ports and file paths are defined makes troubleshooting easy if you ever move directories or change ports. **Never put real passwords or private keys into `.env`.**
- **Expected result:** Prints the default variables; defaults work immediately out of the box.

### Step 3.2: Understand where VERITAS saves runtime data

- **What to do:** (Read-only inspection)
  ```bash
  ls -la storage/
  ```
- **What it means:** Shows the `storage/` folder on disk:
  - `storage/database/veritas.db` — SQLite metadata database (recipients, document metadata, provenance receipts, investigation reports). Never stores raw uploaded PDFs or private keys.
  - `storage/encrypted_documents/` — AES-256-GCM encrypted document files (owner-only `0600` permissions inside `0700` folders).
  - `storage/validators/validator-1` through `validator-4` — Each node's private signing key (`0600`) and independent blockchain SQLite database.
  - **Desktop Vault (Outside Repo):** When you run the Desktop App, your private keys stay outside the repo in your Linux XDG user data directory (such as `~/.local/share/veritas-desktop/`).
- **Why it is necessary:** Keeps Git clean (all runtime `storage/` data and keys are `.gitignore`d) and physically separates recipient secrets from server databases.
- **Expected result:** Shows directories inside `storage/` alongside `.gitkeep`.

---

## Part 4: Starting and Checking the Running System

### Step 4.1: Launch all background services

- **What to do:**
  ```bash
  ./scripts/start_all.sh
  ```
- **What it means:** Starts 6 local processes bound exclusively to `127.0.0.1`:
  1. `validator-1` on `127.0.0.1:8101`
  2. `validator-2` on `127.0.0.1:8102`
  3. `validator-3` on `127.0.0.1:8103`
  4. `validator-4` on `127.0.0.1:8104`
  5. FastAPI Backend on `http://127.0.0.1:8000`
  6. React Web Console on `http://127.0.0.1:5173`
- **Why it is necessary:** Starting validators before the backend ensures quorum health checks succeed immediately. Each process saves its tracked PID file so VERITAS can stop cleanly later without harming unrelated apps.
- **Expected result:** Prints startup lines for all 4 validators, Backend, and Frontend, followed by URLs (`http://127.0.0.1:5173`, `http://127.0.0.1:8000/docs`).

### Step 4.2: Verify every service is healthy

- **What to do:**
  ```bash
  ./scripts/status.sh
  ```
- **What it means:** Checks every managed PID file and queries the HTTP `/health` and `/api/system/health` endpoints.
- **Why it is necessary:** Confirms that all 4 validators, the backend, and the web UI are actually responding before you open the browser.
- **Expected result:** Displays `healthy` next to `Backend`, `Frontend`, and all four `validator-1`..`validator-4` rows with `height=...` and key fingerprints.

### Step 4.3: Open the Web Console & API Docs in your browser

- **What to do:** Open these URLs in your web browser:
  - Main Web Console: `http://127.0.0.1:5173`
  - Interactive Backend API Docs (Swagger UI): `http://127.0.0.1:8000/docs`
- **What it means:** Loads the VERITAS Administrator Plane + Investigator Console in the browser, and gives you Swagger UI for inspecting or invoking REST endpoints directly.
- **Why it is necessary:** You will use the Web Console (`http://127.0.0.1:5173`) for administration and leak investigations, and Swagger UI (`http://127.0.0.1:8000/docs`) when submitting exported recipient provenance JSONs (explained in Step 5.7).
- **Expected result:** The Overview screen loads showing **Backend Online** in green at top right, `Registered Recipients`, `Encrypted Documents`, `Provenance Receipts`, and `Validator Quorum & Height` (`4 / 4`).

### Step 4.4: Launch the Recipient Desktop App (in a new terminal)

- **What to do:** Open a **second terminal** in a graphical Ubuntu desktop session (X11 or Wayland) and run:
  ```bash
  cd /home/manoj/Projects/VERITAS
  ./scripts/start_desktop.sh
  ```
- **What it means:** Launches the PySide6 desktop GUI (`desktop.main`) representing a recipient's offline workstation.
- **Why it is necessary:** Recipients generate private keys, decrypt packages, embed hidden watermarks, and sign decryption proofs locally inside this app rather than in a web browser.
- **Expected result:** A dark navy window titled **VERITAS — Recipient Desktop Client** opens showing **Vault: Not Created** (or Locked/Unlocked if you already created one).

---

## Part 5: Using Every Feature End-to-End (Complete Manual Walkthrough)

Follow Steps 5.1 through 5.8 in order to experience the full lifecycle of a protected document from key generation to forensic leak attribution.

### Step 5.1: Create a Recipient Cryptographic Identity Offline (Desktop App)

- **What to do:**
  1. In the Desktop App sidebar, click **My Cryptographic Keys**.
  2. Under **Create Local Cryptographic Identity**, enter a passphrase (at least 8 characters, e.g., `VeritasDemoPass!2026`), type it again to confirm, and click **Generate PQC Keys & Create Encrypted Vault**.
  3. Once created, click **Export Public Identity JSON...** and save the file (for example, `veritas_public_identity.json` in your Home or Downloads folder).
- **What it means:** Generates two real post-quantum keypairs on your machine:
  - `ML-KEM-768` (used later to unwrap document encryption keys)
  - `ML-DSA-65` (used later to digitally sign decryption provenance receipts)
  Both private keys are locked inside an `Argon2id + AES-256-GCM` vault file. Exporting saves **only public keys**.
- **Why it is necessary:** The backend needs the recipient's public keys to encrypt documents for them and later verify their signatures—while guaranteeing the server never sees private keys.
- **Expected result:** Your ML-KEM-768 and ML-DSA-65 SHA-256 fingerprints appear on screen, top badge turns green (`Vault: Unlocked`), and `veritas_public_identity.json` is saved.

### Step 5.2: Register the Recipient in the Admin Web Console

- **What to do:**
  1. Open `http://127.0.0.1:5173/recipients` (click **Recipients** in the left sidebar).
  2. Click **Register Recipient** (top-right cyan button).
  3. Click **Import Public Identity JSON** and select the `veritas_public_identity.json` file you exported. Notice the ML-KEM-768 and ML-DSA-65 public key boxes fill automatically.
  4. Fill in **Recipient Code** (e.g., `REC-ALICE-01`) and **Full Name** (e.g., `Alice Demo`), then click **Register Public Identity**.
  5. After registration succeeds, copy the **Recipient UUID** shown in the green confirmation banner (or click **Inspect Keys** on Alice's row and click **Copy** next to `Recipient UUID`).
- **What it means:** Sends only the recipient's public keys to the backend (`POST /api/recipients`), checks their exact byte lengths (`1184 B` for ML-KEM-768, `1952 B` for ML-DSA-65), stores SHA-256 fingerprints, and assigns a unique Recipient UUID.
- **Why it is necessary:** Only registered `active` recipients can receive encrypted documents.
- **Expected result:** Alice appears in the **Recipient Directory** with a green **active** badge, and you have her Recipient UUID copied to your clipboard.

### Step 5.3: Bind the Recipient UUID Inside the Desktop App

- **What to do:**
  1. Return to the Desktop App (**My Cryptographic Keys** screen; make sure the vault is unlocked).
  2. Scroll to **Registered Backend Recipient ID Binding**.
  3. Paste the copied Recipient UUID into the input box and click **Bind Recipient UUID**.
- **What it means:** Uses your local `ML-DSA-65` private key to sign an identity-binding file linking your backend Recipient UUID to your local vault.
- **Why it is necessary:** Prevents tricking the desktop app with tampered package metadata—when you import an encrypted `.zip`, the app checks that the package was sealed specifically for your cryptographically bound Recipient UUID.
- **Expected result:** `Bound Recipient UUID:` updates to display your UUID cleanly.

### Step 5.4: Upload, Encrypt & Download a Protected PDF (Admin Console)

- **What to do:**
  1. Open `http://127.0.0.1:5173/documents` (click **Documents** in the sidebar).
  2. Under **Upload, Encrypt & Seal Envelopes**, click **Select PDF** and choose any non-empty `.pdf` file from your computer (Tip: a PDF with at least 1–2 pages of visible text or graphics works best for watermarking).
  3. Enter a **Document Title** (e.g., `Confidential Strategy Brief`).
  4. Under **Authorized Active Recipients**, check the box next to **Alice Demo**.
  5. Click **Encrypt & Seal Packages**.
  6. In the **Encrypted Document Registry** below, click **Packages** on your document row (or open the **Distribution** sidebar page).
  7. Next to **Alice Demo**, click **Download .zip** and save the downloaded file (e.g., `package_REC-ALICE-01.zip`).
- **What it means:** The backend encrypts your PDF **once** using a random `AES-256-GCM` key, discards the unencrypted PDF from memory immediately, wraps that document key inside an `ML-KEM-768` envelope tailored strictly for Alice's public key, and builds an offline `.zip` archive (`encrypted_document.bin`, `manifest.json`, `recipient_envelope.json`).
- **Why it is necessary:** Enables safe offline delivery of the `.zip` archive while ensuring nobody else (even another recipient) can unwrap Alice's key envelope.
- **Expected result:** Your document appears in the registry showing **AES-256-GCM**, SHA-256 hashes, and **1 sealed** envelope, and the `.zip` package downloads cleanly.

### Step 5.5: Decrypt, Watermark & Generate Signed Provenance Offline (Desktop App)

- **What to do:**
  1. In the Desktop App sidebar, click **Import Document Package**.
  2. Click **Select Package ZIP...** and pick the `.zip` file you downloaded in Step 5.4.
  3. Confirm the package metadata loads (`State: Ready to decrypt` — if your vault was locked, unlock it with your passphrase inline).
  4. Click **Decrypt & Watermark Document**.
  5. Once finished, click **Save Watermarked PDF...** and save it locally (for example, `alice_copy_leaked.pdf`).
  6. Next, click **Export Signed Provenance JSON...** (or open **Decrypted Documents** in the sidebar and click **Export JSON...**) and save `veritas_provenance_<id>.json`.
- **What it means:** The Desktop App locally:
  1. Unwraps the `AES-256-GCM` key using Alice's private `ML-KEM-768` key.
  2. Decrypts the PDF in memory and checks its SHA-256 against `manifest.json`.
  3. Generates a brand-new unique 128-bit **Session Watermark ID** and embeds it invisibly across pages using 2D DCT frequency coefficients + `Hamming(7,4)` error-correction coding.
  4. Re-extracts the watermark in memory to prove it succeeded (`EXTRACTED`) before letting you save **only the watermarked PDF**.
  5. Signs a `DECRYPTION_PROVENANCE` JSON receipt with Alice's `ML-DSA-65` private key binding Document ID, Recipient ID, Watermark ID, original SHA-256, and watermarked SHA-256.
- **Why it is necessary:** Guarantees every single decryption session produces a traceable watermarked PDF backed by a non-repudiable cryptographic signature from the recipient's vault.
- **Expected result:** Screen displays `EXTRACTED`, the unique `watermark_id`, saved PDF path, and saved signed provenance JSON file.

### Step 5.6: Verify Invisible Watermark Locally (Desktop App)

- **What to do:**
  1. In the Desktop App sidebar, click **Verify Watermark**.
  2. Click **Select PDF...**, choose `alice_copy_leaked.pdf`, and click **Extract & Verify Watermark**.
  3. Optionally repeat with your original unwatermarked PDF to compare.
- **What it means:** Runs `watermark_engine` extraction locally on any PDF to check whether a session watermark exists and how strongly its bits match (`confidence` and `bit_agreement`).
- **Why it is necessary:** Demonstrates that the invisible watermark survives normal PDF saving without distorting the visible document—while reminding you that extraction alone only reveals a lookup ID, not full identity proof.
- **Expected result:** `alice_copy_leaked.pdf` reports **Watermark successfully extracted** and prints the exact 32-character hex `watermark_id`; the original PDF reports **Watermark not found**.

### Step 5.7: Submit Signed Provenance & Anchor to the 4-Validator Ledger

- **What to do:**
  1. Open `http://127.0.0.1:8000/docs` in your browser, expand **`POST /api/provenance`**, click **Try it out**, paste the entire contents of `veritas_provenance_<id>.json`, and click **Execute** (make sure it returns HTTP `201`).
     *(Tip: Notice that if you investigate `alice_copy_leaked.pdf` BEFORE anchoring the next step, the Investigator Console honestly returns **`EVENT_NOT_ANCHORED`**!)*
  2. Now open `http://127.0.0.1:5173/audit-ledger` (click **Audit Ledger** in the Web Console sidebar).
  3. Verify `Provenance Anchor Queue` shows `1 pending`, then click the cyan **Anchor Pending (1)** button.
  4. Click **Verify Full Chain** and click **Certificate** on Block `#1`.
- **What it means:**
  - Submitting to `POST /api/provenance` makes the backend check Alice's `ML-DSA-65` signature against her registered public key and queue the record as `pending_ledger`.
  - Clicking **Anchor Pending** broadcasts the event to `validator-1..4`, each of which independently checks signatures/rules, signs a vote, enforces single-vote height locks, and seals a committed block once **3 or more of 4** validators agree.
- **Why it is necessary:** Prevents the central backend from forging or backdating decryption history without consensus across independent validator nodes.
- **Expected result:** A new block (`Block #1`) appears showing `4/4 ML-DSA` signatures, full chain verification reports **Ledger Integrity Verified Across Validator Quorum**, and pending count returns to `0`.

### Step 5.8: Trace the Suspected Leaked PDF (Investigator Console)

- **What to do:**
  1. In the Web Console sidebar, click **New Investigation** (`http://127.0.0.1:5173/investigations/new`).
  2. Drag and drop (or click to browse) `alice_copy_leaked.pdf` into the upload area. Note that uploaded suspect PDFs are validated in memory and **never stored** on disk.
  3. Click **Start Investigation**.
  4. Inspect the resulting **Forensic Attribution Report**:
     - Verdict Banner (`Attribution Verified` · `ATTRIBUTION_VERIFIED`)
     - 7-stage **Cryptographic Evidence Chain** separating **Observed**, **Cryptographically Verified**, and **Limitation** checks
     - **Watermark Details**, **Provenance & ML-DSA-65 Signature**, **Replicated Ledger Proof & 3-of-4 Validator Quorum**, **Forensic Limitations**, and **Download JSON** / **Download PDF** buttons.
  5. Repeat Step 5.8 using your **original clean unwatermarked PDF** to verify VERITAS returns **`WATERMARK_NOT_FOUND`** and withholds recipient identity (`Withheld (signature not verified)`).
  6. Open **Investigation History** (`http://127.0.0.1:5173/investigations/history`) to search, filter by status, or export past reports.
- **What it means:** Runs the complete forensic pipeline in memory: PDF intake → DCT watermark extraction → provenance lookup → ML-DSA-65 signature check → independent 4-validator block/Merkle/quorum audit → canonical SHA-256 report generation.
- **Why it is necessary:** Proves end-to-end cryptographic attribution while refusing to accuse anyone when watermarks are missing, unanchored, forged, or ledger consensus fails.
- **Expected result:** `alice_copy_leaked.pdf` yields **`ATTRIBUTION_VERIFIED`** pointing to Alice's Recipient UUID, Document ID, Block `#1`, and `4/4` validator votes; clean PDF yields **`WATERMARK_NOT_FOUND`**; **Download PDF** downloads a structured forensic report.

---

## Part 6: Automated Testing & End-to-End Verification

### Step 6.1: Run the One-Command Automated End-to-End Demo

- **What to do:**
  ```bash
  ./scripts/run_demo.sh
  ```
- **What it means:** Runs [scripts/run_demo.py](file:///home/manoj/Projects/VERITAS/scripts/run_demo.py) in an isolated temporary directory on temporary localhost ports (leaving your main database and validators untouched). It programmatically creates Demo Alice & Bob vaults, encrypts a multi-page synthetic PDF once, tests decryption/watermarking, tests `ATTRIBUTION_VERIFIED`, tests `WATERMARK_NOT_FOUND`, tests pending `EVENT_NOT_ANCHORED` before anchoring, anchors Block #1 & #2, verifies the full ledger, and cleans up automatically.
- **Why it is necessary:** Lets you verify in ~9 seconds that every real cryptographic algorithm, database model, validator server, and API endpoint integrates seamlessly.
- **Expected result:** Prints Steps `[A]` through `[J]` finishing with:
  `=== Isolated demo passed and temporary processes/data cleaned up cleanly ===`

### Step 6.2: Run the Full Python, Cryptography, Ledger & Desktop Test Suite

- **What to do:**
  ```bash
  QT_QPA_PLATFORM=offscreen .venv/bin/pytest -v
  ```
- **What it means:** Executes all automated backend, post-quantum cryptography, envelope, PySide6 desktop vault, watermarking robustness, tamper detection, validator outage/conflict, and forensic attribution unit/integration tests. Setting `QT_QPA_PLATFORM=offscreen` lets PySide6 GUI tests run reliably even in terminal/SSH sessions.
- **Why it is necessary:** Verifies security edge cases (forged ML-DSA-65 signatures, modified ciphertexts, ZIP path traversal, validator equivocation locks, dropped quorums, and corrupted watermarks) that shouldn't be triggered against your live persistent database.
- **Expected result:** Exits with status `0` and reports `67 passed`.

### Step 6.3: Run Frontend Unit Tests & Production Build Check

- **What to do:**
  ```bash
  npm --prefix frontend test
  npm --prefix frontend run build
  ```
- **What it means:** Runs Node SSR & API client tests ([frontend/tests/investigator_console.test.mjs](file:///home/manoj/Projects/VERITAS/frontend/tests/investigator_console.test.mjs)) and compiles the React + Tailwind Vite bundle into `frontend/dist/`.
- **Why it is necessary:** Guarantees every page, route, validation check, and CSS bundle compiles cleanly with zero runtime import errors.
- **Expected result:** `npm --prefix frontend test` reports `pass 8`, `fail 0`; `npm --prefix frontend run build` exits cleanly with `built in ~2s`.

---

## Part 7: Clean Shutdown

### Step 7.1: Stop all background VERITAS services

- **What to do:**
  ```bash
  ./scripts/stop_all.sh
  ./scripts/status.sh
  ```
- **What it means:** Reads VERITAS's saved PID files and cleanly stops the Frontend, Backend, and Validators 1–4 without touching any unrelated programs on your system.
- **Why it is necessary:** Frees ports `5173`, `8000`, and `8101–8104` cleanly before you close your terminal or reboot. (Also close the Desktop App window manually if it is still open, which automatically locks the key vault on exit.)
- **Expected result:** `stop_all.sh` logs `stopped` for each service, and `status.sh` shows `offline` across all 6 rows.

---

## Part 8: Troubleshooting Guide

| Symptom / Message | Likely Cause | How to Fix It |
| --- | --- | --- |
| **Port already in use (`8000`, `5173`, `8101–8104`)** | A previous VERITAS instance is still running or another app occupies that port. | Run `./scripts/status.sh`. If tracked by VERITAS, run `./scripts/stop_all.sh` cleanly and retry `./scripts/start_all.sh`. |
| **Web console shows `Backend Offline`** | Backend server was not started or crashed. | Run `./scripts/start_all.sh`, then inspect `storage/runtime/backend.log` if it fails to start. |
| **Validator error / Quorum Degraded (`< 3/4` reachable)** | One or more validator processes stopped or were never initialized. | Run `./scripts/status.sh` and `./scripts/start_validators.sh`. Inspect `storage/validators/validator-*/logs/validator.log`. |
| **`ValidatorIdentityError` on `init_validators.sh`** | Validator keys and genesis DB already exist. | This is a built-in safety lock against erasing your ledger. Only pass `--force-reset` if you intentionally want a blank test chain. |
| **Desktop App won't open (`qt.qpa.plugin` display error)** | Running inside SSH/headless shell with no display server. | Launch `./scripts/start_desktop.sh` inside a local graphical X11/Wayland terminal, or use `QT_QPA_PLATFORM=offscreen` when running tests. |
| **`Import Public Identity JSON` says private vault refused** | Selected `identity_vault.json` instead of `veritas_public_identity.json`. | In the Desktop App (**My Cryptographic Keys**), click **Export Public Identity JSON...** and upload that exported public file. |
| **Investigation returns `EVENT_NOT_ANCHORED`** | Recipient submitted signed provenance to `/api/provenance`, or hasn't yet, and **Anchor Pending** was not run. | Go to `http://127.0.0.1:5173/audit-ledger`, verify `1 pending`, click **Anchor Pending**, then re-run the investigation. |
| **`liboqs-python` import failure** | System `liboqs` shared C library cannot be resolved. | Verify `liboqs` is installed on Ubuntu and re-run `./scripts/setup.sh`. |
