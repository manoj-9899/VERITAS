# VERITAS — Simple Step-by-Step Manual Testing Guide (Start to End)

Welcome! This guide walks you through testing **every single feature** of VERITAS from a completely blank slate—written in plain, everyday language so you always know **what to click, what command to run, why you are doing it, and how to tell it worked**.

---

## How VERITAS Works (The 30-Second Plain-English Picture)

Think of VERITAS like sending sealed, tamper-evident confidential documents through three separate roles on your local computer (`127.0.0.1` only, completely offline from the internet):

1. **The Recipient Desktop App (Alice & Bob's personal security box):**
   - Generates each person's private keys locally on their own machine and locks them behind a passphrase.
   - **Important rule:** Private keys **never** leave this app. Only **public** keys are exported so the Administrator knows how to lock a file for Alice or Bob.
   - When a recipient opens a locked `.zip` package, the Desktop App unlocks the PDF, stamps a **unique invisible watermark** inside the pages, saves the watermarked PDF, and creates a digitally signed receipt proving *"Yes, my key decrypted this document and produced this exact watermark ID."*

2. **The Web Console — Administrator Mode (`http://127.0.0.1:5173`):**
   - Registers each recipient's **public** keys (and rejects any accidental private vault upload).
   - Encrypts confidential PDFs once (`AES-256-GCM`) and wraps individual digital keys (`ML-KEM-768`) inside per-recipient `.zip` packages.
   - Anchors decryption receipts onto a **4-Validator Ledger** (4 independent local processes acting as 4 separate witnesses; at least **3 out of 4** must agree before any record becomes permanent).
   - Lets you revoke a recipient's future access at any time.

3. **The Web Console — Investigator Mode (`http://127.0.0.1:5173/investigations`):**
   - When a confidential PDF leaks, an Investigator uploads the suspected leaked PDF here.
   - The server reads the PDF in memory (never saving leaked PDFs to disk), extracts the hidden watermark ID, checks the recipient's digital signature, verifies the 3-of-4 validator ledger proof, and produces a permanent forensic report (JSON + downloadable PDF).
   - If the PDF has no valid watermark or proof, VERITAS refuses to guess and marks the recipient **Withheld**.

---

## Ready-to-Use Test Files (Already Created for You)

You do not need to create PDFs from scratch. These ready-to-use files live outside the project repository inside `~/veritas_test_files/`:

| File / Folder | What It Is For |
| --- | --- |
| `~/veritas_test_files/confidential_board_briefing.pdf` | Main 3-page confidential PDF you will encrypt, send to Alice & Bob, decrypt, watermark, and investigate as a "leaked" document. |
| `~/veritas_test_files/financial_audit_q4.pdf` | Second 2-page PDF so you can test encrypting multiple documents and filtering lists. |
| `~/veritas_test_files/unwatermarked_control.pdf` | Clean control PDF with **no** watermark—used to prove VERITAS never falsely blames anyone. |
| `~/veritas_test_files/not_a_pdf.txt` | Plain text file—used to verify that non-PDF uploads are rejected. |
| `~/veritas_test_files/exports/` | Folder where you will save exported public identity JSON files, signed provenance receipts, and investigation reports. |
| `~/veritas_test_files/packages/` | Folder where you will save downloaded `.zip` packages for Alice and Bob. |
| `~/veritas_test_files/downloads/` | Folder where you will save decrypted, watermarked PDFs. |

---

## Phase 1 — Start All Services & Check Health

### Step 1.1 — Start VERITAS (Backend, Frontend, and 4 Validators)
- **What this does:** Starts all 6 local programs needed for VERITAS on your computer (`127.0.0.1`): 4 validator ledger nodes, the FastAPI backend API, and the React web interface.
- **Run in terminal** (from `/home/manoj/Projects/VERITAS`):
  ```bash
  ./scripts/start_all.sh
  ./scripts/status.sh
  ```
- **What you should see:** All 6 lines print `healthy`:
  - `Backend        127.0.0.1:8000   [...] healthy`
  - `Frontend       127.0.0.1:5173   [...] healthy`
  - `validator-1` through `validator-4` (`127.0.0.1:8101`–`8104`) -> all `healthy` with `height=0`.

### Step 1.2 — Open the Web Console & Check Everything Starts Empty
- **Action:** Open `http://127.0.0.1:5173` in Chrome/Firefox.
- **How to check everything in the shell:**
  1. Look at the top-right status pill: it should say **Backend Online**.
  2. Click the **Bell icon** next to it: it shows `mode: offline` and the last health-check timestamp. Click anywhere outside to close.
  3. Look at the top-right role selector dropdown: it should say **Administrator**, and the left sidebar should show **only** Administrator pages (`Overview`, `Documents`, `Recipients`, `Distribution`, `Audit Ledger`, `Settings`).
  4. Try switching the top-right selector to **Investigator** -> notice the URL changes to `/investigations` and the sidebar switches to Investigator pages (`Investigator Overview`, `New Investigation`, `Investigation History`, `Settings`). Switch back to **Administrator**.
  5. On **Security Overview** (`/`), confirm:
     - **Registered Recipients:** `0`
     - **Encrypted Documents:** `0`
     - **Validator Quorum:** `4 / 4 Online`

*(Optional check)* Open `http://127.0.0.1:8000/docs` in another tab if you want to see the backend Swagger API documentation.

---

## Phase 2 — Create Two Offline Recipient Key Vaults (Alice & Bob)

To test VERITAS like a real multi-user system (including proving Bob **cannot** open Alice's `.zip` package), we will run the Desktop App for **Alice** using default storage (`~/.local/share/veritas-desktop`), and for **Bob** using a separate isolated folder (`~/veritas_test_files/bob_vault`).

### Step 2.1 — Open Alice's Desktop App & Test Passphrase Rules (Negative Checks)
- **What this does:** Opens Alice's Desktop client and verifies it refuses weak or mistyped passphrases before creating any keys.
- **Run in terminal:**
  ```bash
  ./scripts/start_desktop.sh
  ```
- **Action:**
  1. Confirm the window title says **VERITAS — Recipient Desktop Client** and the top-right badge says **`Vault: Not Created`**.
  2. Click **My Cryptographic Keys** in the left sidebar (or **Manage Cryptographic Keys** on the overview).
  3. **Negative test (too short):** Type `short` in **Enter vault passphrase** and `short` in **Confirm vault passphrase**, then click **Generate PQC Keys & Create Encrypted Vault**.
     - *Expected result:* Error message telling you the passphrase must be at least **8 characters**. Badge stays `Vault: Not Created`.
  4. **Negative test (mismatch):** Type `AliceStrongPass1` and `AliceMismatch2`, click **Generate PQC Keys & Create Encrypted Vault**.
     - *Expected result:* Error message telling you the passphrases do not match.

### Step 2.2 — Create Alice's Vault, Test Lock/Unlock & Export Public Keys
- **What this does:** Generates Alice's real post-quantum encryption (`ML-KEM-768`) and signing (`ML-DSA-65`) keypairs, locks the secret keys locally using `Argon2id + AES-256-GCM`, and exports **only** her public keys to share with the Administrator.
- **Action:**
  1. Type `AliceStrongPass1` into both passphrase boxes and click **Generate PQC Keys & Create Encrypted Vault**.
     - *How to confirm:* Top badge turns to **`Vault: Unlocked`**, a **Lock Vault** button appears at top-right, and a 64-character **Key Fingerprint** appears.
  2. Click **Lock Vault** -> badge changes to **`Vault: Locked`**.
  3. **Negative test (wrong passphrase):** Under unlock, type `WrongPass999` and click **Unlock Vault**.
     - *Expected result:* Rejected (`incorrect passphrase or tampered vault file`), badge remains `Vault: Locked`.
  4. Enter `AliceStrongPass1` and click **Unlock Vault** -> badge returns to **`Vault: Unlocked`**.
  5. Click **Export Public Identity JSON** -> save as:
     `~/veritas_test_files/exports/alice_public_identity.json`
  6. Keep Alice's window open or close it for a moment while we create Bob.

### Step 2.3 — Create Bob's Separate Vault
- **What this does:** Creates a completely separate person (**Bob**) with different cryptographic keys so we can test cross-user security.
- **Run in a terminal:**
  ```bash
  XDG_DATA_HOME=~/veritas_test_files/bob_vault ./scripts/start_desktop.sh
  ```
- **Action:**
  1. Open **Settings** in the sidebar just to verify `Data Directory` ends in `veritas_test_files/bob_vault/veritas-desktop` (confirming Bob is isolated from Alice!).
  2. Open **My Cryptographic Keys**, enter `BobStrongPass1` in both boxes, and click **Generate PQC Keys & Create Encrypted Vault**.
  3. Click **Export Public Identity JSON** -> save as:
     `~/veritas_test_files/exports/bob_public_identity.json`
  4. Compare Bob's **Key Fingerprint** with Alice's—they will be completely different. Close Bob's window for now.

---

## Phase 3 — Administrator Role: Register Recipients, Encrypt PDFs & Download Packages

Make sure your browser is at `http://127.0.0.1:5173` in **Administrator** mode.

### Step 3.1 — Register Alice & Test Security Validation (`/recipients`)
Click **Recipients** in the left sidebar.

1. Click **+ Register Recipient**.
2. **Negative Security Check — Reject Private Key Files:**
   - Click **Import Public Identity JSON**.
   - Try selecting the *private vault* file instead of the exported public file: `~/.local/share/veritas-desktop/identity_vault.json`. (In Linux file pickers, press `Ctrl+H` if hidden `.local` folders don't show.)
   - *Expected result:* The form **immediately blocks it** with: `"Refused private vault file. Export only veritas_public_identity.json from the Desktop App."`
3. **Negative Validation Check — Bad Email Format (`422`):**
   - Click **Import Public Identity JSON** and select `~/veritas_test_files/exports/alice_public_identity.json`.
   - Notice the `ML-KEM-768` and `ML-DSA-65` key fields fill automatically!
   - Fill:
     - **Recipient Code:** `ALICE`
     - **Full Name:** `Alice`
     - **Email:** `alice@demo` *(intentionally missing `.local` / `.com`)*
   - Click **Register Public Identity**.
   - *Expected result:* Rejects cleanly with `"Request validation failed: email: Invalid email address format."` (NO browser CORS error, NO 500 error, NO false "backend unreachable" message).
4. **Positive Test — Register Alice:**
   - Fix **Email** to `alice@org.local` (optional fields like Department `Security Forensics` and Designation `Senior Analyst` can also be filled).
   - Click **Register Public Identity**.
   - *How to confirm:* Green banner confirms `ALICE` is registered; **Public-Key Fingerprint Inspector** opens on the right showing:
     - **Recipient UUID** (copy this UUID—you need it in Step 3.3!)
     - `ML-KEM-768 (1184 B)` and `ML-DSA-65 (1952 B)` with SHA-256 fingerprints matching Alice's Desktop App.
5. **Negative Conflict Check — Duplicate Registration (`409`):**
   - Click **+ Register Recipient** again, import `alice_public_identity.json`, type code `ALICE` and name `Alice Duplicate`, email `alice2@org.local`, submit -> rejected (`409` duplicate recipient code). Even with a different code `ALICE-2`, submitting Alice's identical keys is rejected (`DUPLICATE_PUBLIC_KEY`).

### Step 3.2 — Register Bob
1. Click **+ Register Recipient**.
2. Click **Import Public Identity JSON** -> choose `~/veritas_test_files/exports/bob_public_identity.json`.
3. Fill:
   - **Recipient Code:** `BOB`
   - **Full Name:** `Bob`
   - **Email:** `bob@org.local`
4. Click **Register Public Identity**.
5. Copy **Bob's Recipient UUID** from the **Public-Key Fingerprint Inspector**.
6. Test the directory controls: type `ALICE` into the search bar (`Search code, name, or email...`) and press Enter, or filter by `Active` / `Revoked`.

### Step 3.3 — Bind Recipient UUIDs Inside Both Desktop Apps
- **Why we do this:** The backend assigned Alice and Bob each a unique `Recipient UUID`. By pasting and signing that UUID inside their local Desktop App, their app proves *"I belong to this exact backend account"* and prevents importing someone else's package cleanly.
- **Action for Alice:**
  1. Open Alice's Desktop App (`./scripts/start_desktop.sh`).
  2. Go to **My Cryptographic Keys** (make sure vault is **Unlocked**).
  3. **Negative check:** Paste `not-a-uuid` into `Paste verified backend Recipient UUID...` and click **Bind Recipient UUID** -> rejected.
  4. **Positive check:** Paste **Alice's real Recipient UUID** -> click **Bind Recipient UUID** -> status changes to **`Bound`** showing Alice's UUID.
- **Action for Bob:**
  1. Launch Bob (`XDG_DATA_HOME=~/veritas_test_files/bob_vault ./scripts/start_desktop.sh`), unlock with `BobStrongPass1`, paste **Bob's real Recipient UUID**, click **Bind Recipient UUID** -> status shows **`Bound`**. Close Bob's window for now.

### Step 3.4 — Encrypt PDFs Once for Multiple Recipients (`/documents`)
Click **Documents** in the left sidebar (`http://127.0.0.1:5173/documents`).

1. **Negative test (non-PDF rejected):** Try uploading `~/veritas_test_files/not_a_pdf.txt` -> UI immediately rejects it because only `.pdf` files are accepted.
2. **Negative test (no recipients selected):** Select `~/veritas_test_files/confidential_board_briefing.pdf`, type Title `Test No Recipients`, leave both `ALICE` and `BOB` unchecked, click **Encrypt & Seal Packages** -> rejected (`Select at least one recipient`).
3. **Positive upload (#1 — shared between Alice & Bob):**
   - Select `~/veritas_test_files/confidential_board_briefing.pdf`.
   - **Document Title:** `Board Security Briefing Q4`
   - **Distribution Notes:** `Confidential briefing for Alice and Bob`
   - Under **Authorized Active Recipients**, check **both** `ALICE` and `BOB`.
   - Click **Encrypt & Seal Packages**.
   - *How to confirm:* The document appears in **Encrypted Document Registry** with `2` distributions. Click **Packages** on its row -> expand **Cryptographic Ciphertext & Plaintext Digests** to see both `original_sha256` and `encrypted_sha256` (`AES-256-GCM`).
4. **Positive upload (#2 — Alice only):**
   - Upload `~/veritas_test_files/financial_audit_q4.pdf`, Title `Q4 Financial Audit`, select **`ALICE` only**, click **Encrypt & Seal Packages**.
   - Try typing `Financial` in the **Search** box (`Search title or filename...`) to confirm search filtering works, then clear search.

### Step 3.5 — Download Per-Recipient `.zip` Packages (`/distribution`)
Click **Distribution** in the left sidebar (`http://127.0.0.1:5173/distribution`).

1. Select `Board Security Briefing Q4` in the **Active Document** dropdown.
2. Notice the **Shared Ciphertext SHA-256** card at the top.
3. Click **Download .zip** on **Alice**'s row -> save as `~/veritas_test_files/packages/alice_briefing.zip`.
4. Click **Download .zip** on **Bob**'s row -> save as `~/veritas_test_files/packages/bob_briefing.zip`.
5. *(Optional proof of single-ciphertext efficiency)* Run this in terminal to see that both `.zip` files contain the **exact same encrypted document** (`encrypted_document.bin`) paired with **two different per-recipient key envelopes** (`recipient_envelope.json`):
   ```bash
   python3 -c '
   import os, zipfile, hashlib
   p = os.path.expanduser("~/veritas_test_files/packages")
   for fn in ["alice_briefing.zip", "bob_briefing.zip"]:
       with zipfile.ZipFile(f"{p}/{fn}") as z:
           print(fn, "files:", z.namelist())
           print("  encrypted_document.bin sha256 :", hashlib.sha256(z.read("encrypted_document.bin")).hexdigest()[:20])
           print("  recipient_envelope.json sha256:", hashlib.sha256(z.read("recipient_envelope.json")).hexdigest()[:20])
   '
   ```

---

## Phase 4 — Recipient Role: Decrypt, Watermark, Verify & Export Provenance

Open **Alice's** Desktop App (`./scripts/start_desktop.sh`).

### Step 4.1 — Negative Security Checks on Import Document Package
Click **Import Document Package** in the left sidebar.

1. **Locked vault test:** Click **Lock Vault** in the top bar -> click **Select Package ZIP...** and pick `~/veritas_test_files/packages/alice_briefing.zip` -> status shows **`Vault locked`**. Unlock inline using `AliceStrongPass1` -> **Unlock Vault**.
2. **Wrong recipient `.zip` test (Bob's package inside Alice's app):**
   - Click **Select Package ZIP...** -> pick `~/veritas_test_files/packages/bob_briefing.zip`.
   - Click **Decrypt & Watermark Document**.
   - *Expected result:* **Fails** clearly (`Decryption failed`—package belongs to a different recipient / `ML-KEM` decapsulation fails). **Save Watermarked PDF...** stays disabled.

### Step 4.2 — Positive Test: Decrypt Alice's Package, Watermark & Sign Provenance
1. Click **Select Package ZIP...** -> pick `~/veritas_test_files/packages/alice_briefing.zip`.
2. Status changes to **`Ready to decrypt`**. Click **Decrypt & Watermark Document**.
3. Wait a few seconds while the background worker decrypts the PDF, verifies `original_sha256`, embeds a brand-new 128-bit invisible watermark across all pages, re-extracts it in memory to confirm `EXTRACTED`, and signs a `DECRYPTION_PROVENANCE` receipt with Alice's `ML-DSA-65` private key.
4. Once status says **`Final watermarked document ready to save`**:
   - Write down the 32-character **Watermark ID** shown on screen.
   - Click **Save Watermarked PDF...** -> save as:
     `~/veritas_test_files/downloads/alice_leaked_briefing.pdf`
   - Click **Export Signed Provenance JSON...** -> save as:
     `~/veritas_test_files/exports/alice_provenance.json`
   - *(Optional overwrite protection check)* Click **Export Signed Provenance JSON...** again and choose the same filename -> verify a `Confirm Overwrite` dialog pops up; click **No**.

### Step 4.3 — Check Decrypted History & Local Watermark Verifier
1. Click **Decrypted Documents** in the Desktop sidebar:
   - Under **Completed Watermarked Decryption Records**, verify `Board Security Briefing Q4` is listed with status `EXTRACTED` and the saved file path.
   - Under **Signed Decryption Provenance Outbox**, verify Alice's signed event is stored with an **Export JSON...** button.
2. Click **Verify Watermark** in the Desktop sidebar:
   - **Positive test:** Click **Select PDF...** -> choose `~/veritas_test_files/downloads/alice_leaked_briefing.pdf` -> leave optional HMAC key empty -> click **Extract & Verify Watermark**.
     - *Expected result:* **`Watermark successfully extracted`** (`EXTRACTED`), matching Alice's 32-char Watermark ID.
   - **Negative test:** Click **Select PDF...** -> choose `~/veritas_test_files/unwatermarked_control.pdf` -> click **Extract & Verify Watermark**.
     - *Expected result:* **`Watermark not found`** (`NOT_FOUND`).

### Step 4.4 — Submit Alice's Signed Provenance Receipt to the Backend
- **Why Alice exported a `.json` file:** Because the Recipient Desktop App is strictly **offline** (it never opens internet/HTTP connections), it saves Alice's `ML-DSA-65` signed receipt to `alice_provenance.json` so it can be uploaded into the Web Console.
- **1. Negative test (Tampered receipt rejected):** Run this snippet to create a 1-character altered copy:
  ```bash
  python3 - <<'PY'
  import json, pathlib
  p = pathlib.Path.home() / "veritas_test_files/exports"
  d = json.loads((p / "alice_provenance.json").read_text())
  w = d["event"]["watermark_id"]
  d["event"]["watermark_id"] = ("0" if w[0] != "0" else "1") + w[1:]
  (p / "alice_provenance_tampered.json").write_text(json.dumps(d, indent=2))
  PY
  ```
  In the Web Console (**Administrator** role -> **Audit Ledger** `http://127.0.0.1:5173/audit-ledger`), click **Import Provenance JSON** and select `~/veritas_test_files/exports/alice_provenance_tampered.json`.
  - *Expected result:* Rejected (`Provenance Receipt Rejected`, `ML-DSA-65` signature mismatch); **Anchor Pending** stays at `0`.
- **2. Positive test (Genuine receipt verified):** Click **Import Provenance JSON** again and select `~/veritas_test_files/exports/alice_provenance.json`.
  - *Expected result:* Green banner confirms `Signed Provenance Receipt Accepted`, `ledger_status: pending_ledger`, and **Anchor Pending** updates to **`Anchor Pending (1)`**!
  - *(Bonus check)* Import `alice_provenance.json` a **second** time -> confirms *"Already verified earlier (idempotent replay)"* without duplicating the event.

---

## Phase 5 — Test the 4-Validator Ledger & Consensus Fault Tolerance

Open **Audit Ledger** in the Web Console (`http://127.0.0.1:5173/audit-ledger`, under **Administrator**).

### Step 5.1 — Anchor Alice's Receipt Across All 4 Validators
1. Verify all 4 validator cards (`validator-1` through `validator-4`) are online at height `#0`.
2. Notice the top-right button says **`Anchor Pending (1)`**. Click it!
3. *How to confirm:*
   - Toast announces **`Committed Block #1`** with `4/4 validator votes`.
   - All 4 validator cards update to height `#1`.
   - Click **Verify Full Chain** -> **Full Chain Audit** card turns green **`VALID`** (`4/4 nodes verified`).
   - Scroll to **Committed Ledger Blocks** and click **Certificate** on Block `#1` -> opens the certificate panel showing Alice's `event_id`, Merkle root, and all 4 validator signatures.

### Step 5.2 — Test 3-of-4 Resilience (What Happens When 1 Validator Goes Down)
- **What this proves:** VERITAS uses a **3-of-4** threshold. Even if **1 validator crashes**, the remaining 3 still form a quorum and commit blocks safely!
- **Action:**
  1. Stop only `validator-4` in terminal:
     ```bash
     ./scripts/stop_validators.sh validator-4
     ./scripts/status_validators.sh
     ```
     Confirm `validator-1`..`validator-3` are `healthy` and `validator-4` is `offline`.
  2. Have **Bob** decrypt his package (`bob_briefing.zip`):
     ```bash
     XDG_DATA_HOME=~/veritas_test_files/bob_vault ./scripts/start_desktop.sh
     ```
     - Unlock with `BobStrongPass1` -> **Import Document Package** -> choose `~/veritas_test_files/packages/bob_briefing.zip` -> **Decrypt & Watermark Document**.
     - Save PDF as `~/veritas_test_files/downloads/bob_leaked_briefing.pdf`.
     - Export provenance as `~/veritas_test_files/exports/bob_provenance.json`.
  3. In Web Console -> **Audit Ledger**, click **Import Provenance JSON** and select `~/veritas_test_files/exports/bob_provenance.json`.
  4. Refresh `/audit-ledger` if needed: notice `Validator Reachability` says `3 / 4` (`Quorum Online`). Click **`Anchor Pending (1)`**!
     - *Expected result:* **Block `#2` commits cleanly** with `3/4` signatures!
  5. Restart `validator-4`:
     ```bash
     ./scripts/start_validators.sh validator-4
     ./scripts/status_validators.sh
     ```

### Step 5.3 — Negative Quorum Test (What Happens When 2 Validators Go Down)
- **What this proves:** If fewer than 3 validators are reachable (`2/4`), VERITAS **refuses** to pretend the ledger is trustworthy (`LEDGER_UNAVAILABLE`).
- **Action:**
  1. Stop 2 validators (`validator-3` and `validator-4`):
     ```bash
     ./scripts/stop_validators.sh validator-3 validator-4
     ./scripts/status_validators.sh
     ```
  2. In the Web Console, refresh `/audit-ledger` -> `Validator Reachability` says `2 / 4` (`Quorum Degraded`) and **Anchor Pending** cannot commit.
  3. Switch the top-right role selector to **Investigator**, open **New Investigation** (`/investigations/new`), upload `~/veritas_test_files/downloads/alice_leaked_briefing.pdf`, and click **Start Investigation**.
     - *Expected result:* Status returns **`LEDGER_UNAVAILABLE`** (*Ledger Quorum Unavailable* — only 2 of 4 validators reachable).
  4. **Restore both validators right away:**
     ```bash
     ./scripts/start_validators.sh validator-3 validator-4
     ./scripts/status_validators.sh
     ```
     Confirm all 4 validators show `healthy`.

---

## Phase 6 — Investigator Console: Leak Attribution, Exports, Revocation & Privacy Audit

Make sure your browser role selector is set to **Investigator** (`http://127.0.0.1:5173/investigations`).

### Step 6.1 — Trace Alice's & Bob's Leaked PDFs (`/investigations/new`)
1. Open **New Investigation** (`http://127.0.0.1:5173/investigations/new`).
2. Drop or browse for `~/veritas_test_files/downloads/alice_leaked_briefing.pdf`, then click **Start Investigation**.
   - *How to confirm:*
     - Overall verdict shows **`ATTRIBUTION_VERIFIED`**.
     - **Watermark Details** matches Alice's Watermark ID from Step 4.2.
     - **Provenance & ML-DSA-65 Signature** shows `VERIFIED` and reveals **`ALICE` (`Alice`)** + matching key fingerprint.
     - **Replicated Ledger Proof & 3-of-4 Validator Quorum** shows `VERIFIED` on **Block `#1`**.
     - **Forensic Limitations & Legal Interpretation Boundaries** lists all 7 honesty/prototype disclosures.
3. Click **Open Permanent Report Details →**:
   - Click **Re-Verify & Refresh** -> badge confirms **`Backend Hash Verified`**.
   - Click **Download JSON** -> save to `~/veritas_test_files/exports/alice_report.json`.
   - Click **Download PDF** -> save to `~/veritas_test_files/exports/alice_report.pdf` and open it to verify the formatted forensic report!
4. Go back to **New Investigation** and upload `~/veritas_test_files/downloads/bob_leaked_briefing.pdf`:
   - *How to confirm:* Returns **`ATTRIBUTION_VERIFIED`** pointing to **`BOB` (`Bob`)** on **Block `#2`** with a completely different Watermark ID!

### Step 6.2 — Negative Investigation Checks & History Filter
1. On **New Investigation**:
   - **Negative test 1 (Unwatermarked PDF):** Upload `~/veritas_test_files/unwatermarked_control.pdf` and click **Start Investigation**.
     - *Expected result:* Verdict is **`WATERMARK_NOT_FOUND`** and recipient identity shows **`Withheld`** (never falsely accuses Alice or Bob).
   - **Negative test 2 (Non-PDF):** Try selecting `~/veritas_test_files/not_a_pdf.txt` -> blocked client-side before upload.
2. Open **Investigation History** (`http://127.0.0.1:5173/investigations/history`):
   - Confirm all reports appear newest-first, and unverified reports show **`Withheld`** in `Recipient / Block`.
   - Test the status filter dropdown (`Attribution Verified`, `Watermark Not Found`, `Ledger Quorum Unavailable`, `All Attribution Statuses`) and the search box (`ALICE`).
3. *(Optional 404 check)* Visit `http://127.0.0.1:5173/not-a-real-page` -> renders clean `404 · Unmapped Security Route` screen inside the shell.

### Step 6.3 — Test Recipient Revocation (Administrator -> Investigator)
1. Switch top-right role back to **Administrator** and open **Recipients** (`/recipients`).
2. Click **Revoke** on **`BOB`**, enter Audit Reason `Testing offboarding revocation`, and click **Revoke Access**.
3. Verify all 3 security effects immediately:
   - On **Recipients**, Bob's status badge turns to `revoked` (no `Revoke` button remains).
   - On **Distribution** (`Board Security Briefing Q4`), Bob's row displays **`Package Disabled`** instead of `Download .zip` (while Alice's stays downloadable).
   - On **Documents**, `BOB` no longer appears in the **Authorized Active Recipients** checklist for new PDFs.
4. *(Historical proof check)* Switch back to **Investigator** -> **New Investigation** -> re-upload `~/veritas_test_files/downloads/bob_leaked_briefing.pdf`.
   - *Expected result:* Still returns **`ATTRIBUTION_VERIFIED`**, because revoking Bob stops *future* access while keeping *past* cryptographic leak evidence valid!

### Step 6.4 — Verify Zero Plaintext Leaks on Server Storage
Run in terminal from `/home/manoj/Projects/VERITAS`:
```bash
find storage/ -name "*.pdf"
ls -la storage/encrypted_documents/
```
- **How to confirm:**
  - `find storage/ -name "*.pdf"` prints **nothing** (proving neither original confidential PDFs nor uploaded suspect leaked PDFs are saved in plaintext on the server).
  - `storage/encrypted_documents/` contains only `.enc` ciphertext files.

---

## Phase 7 — Clean Shutdown (and Optional Automated Test Suite)

### Step 7.1 — Stop All Local Services Cleanly
```bash
./scripts/stop_all.sh
./scripts/status.sh
```
Confirm all 6 lines show `offline` / `stopped`.

### Step 7.2 — Optional: Run Full Automated Test Suites & Build Check
```bash
QT_QPA_PLATFORM=offscreen .venv/bin/pytest -v
npm --prefix frontend test
npm --prefix frontend run build
```
