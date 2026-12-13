# VERITAS — Simple Start-to-Finish Project Walkthrough & Presentation Guide

Use this document whenever you want to **explain VERITAS to someone else** (a teammate, reviewer, teacher, interviewer, or stakeholder) and walk them live through the entire working system from start to finish in plain, everyday language.

---

## 1. The 60-Second Explanation (What VERITAS Is & Why It Matters)

Imagine a company needs to send a super-confidential PDF (like a board briefing or financial audit) to two people: **Alice** and **Bob**.

If you just email a normal PDF or put a password on it:
- Once Alice unlocks the file, she has an unmarked copy.
- If that unlocked PDF leaks online later, **nobody can prove** whether it came from Alice or Bob—or prove it wasn't forged.

**VERITAS solves this in 4 simple layers, running 100% locally with zero cloud or internet dependency:**

1. **Future-Proof Locks (Post-Quantum Encryption):** Files are encrypted with strong symmetric encryption (`AES-256-GCM`), and the decryption key is wrapped inside a personal quantum-resistant lock (`ML-KEM-768`) for each recipient.
2. **Secret Keys Stay on the Recipient's Computer:** Private keys live inside an encrypted offline Desktop App (`Argon2id + AES-256-GCM`). The server **never** sees anyone's private key.
3. **Mandatory Invisible Watermark:** The moment Alice decrypts her package, the Desktop App stamps a hidden, session-unique digital watermark (`8x8` 2D DCT + `Hamming(7,4)` error correction) directly inside the PDF pages *before* saving it—never saving an unwatermarked copy.
4. **Tamper-Proof Receipt & 4 Witnesses (3-of-4 Quorum Ledger):** When Alice decrypts the PDF, her Desktop App signs a receipt (`ML-DSA-65`) and **4 independent validator servers** vote and record it. At least **3 out of 4** must agree before the record becomes permanent. Later, if the PDF leaks, an Investigator can upload it to prove *exactly* which decryption session leaked—without the server ever storing leaked PDFs on disk.

---

## 2. How All the Pieces Fit Together (Simple Visual Map)

```mermaid
flowchart LR
    subgraph Desktop["1. Recipient Desktop App (Offline PC)"]
        Keys["Private Vault (Argon2id + AES-GCM)<br/>Private keys stay here forever"]
        Dec["Open .zip -> Decrypt -> Invisible Watermark<br/>-> Signed Receipt (.json)"]
    end

    subgraph Admin["2. Admin Web Console (127.0.0.1:5173)"]
        Reg["Register Public Keys Only"]
        Enc["Encrypt PDF Once -> Seal .zip per Person"]
        LedUI["Import Receipt -> Anchor to Ledger"]
    end

    subgraph Ledger["3. 4 Independent Witnesses (Ports 8101-8104)"]
        V1["Validator 1"]
        V2["Validator 2"]
        V3["Validator 3"]
        V4["Validator 4"]
    end

    subgraph Inv["4. Investigator Console (127.0.0.1:5173/investigations)"]
        Attr["Upload Leaked PDF (In-Memory Only)<br/>Verify Watermark + Signature + 3/4 Ledger Proof"]
    end

    Keys -- "Public Keys JSON Only" --> Reg
    Enc -- "Encrypted .zip Package" --> Dec
    Dec -- "Signed Provenance JSON" --> LedUI
    LedUI -- "Needs 3 of 4 Votes" --> V1 & V2 & V3 & V4
    Attr -- "Checks Proof & Chain" --> V1 & V2 & V3 & V4
```

### Real-World Analogy You Can Use Out Loud
- **Shared ciphertext + per-recipient `.zip`:** Locking one steel briefcase (`AES-256-GCM`), then mailing Alice a sealed padlock key box only Alice can open (`ML-KEM-768`), and Bob a separate key box only Bob can open.
- **Invisible watermark:** Putting invisible micro-dots on every page as soon as someone unlocks the briefcase.
- **4 Validators (3-of-4 quorum):** Having 4 independent notaries stamp the logbook; even if 1 notary goes home sick (`validator-4` offline), the other 3 still confirm the record cleanly.
- **Investigator "Withheld" rule:** If an investigator tests a random PDF with no valid watermark or forged signature, the system refuses to guess and marks the identity **Withheld** instead of accusing an innocent person.

---

## 3. Quick Setup Before You Start Showing Someone

Open a terminal in `/home/manoj/Projects/VERITAS`:

```bash
./scripts/start_all.sh    # Starts 4 validators (8101..8104), backend (8000), and frontend (5173)
./scripts/status.sh       # Confirm all 6 services say 'healthy'
```

Ready-to-use sample PDFs are already prepared outside the repo in `~/veritas_test_files/`:
- `confidential_board_briefing.pdf` (3-page confidential file to encrypt & "leak")
- `unwatermarked_control.pdf` (clean control PDF for proving VERITAS never falsely accuses)
- `not_a_pdf.txt` (for showing non-PDF rejection)

Keep the browser ready at **`http://127.0.0.1:5173`**.

---

## 4. Complete Live Walkthrough Script (Start to Finish)

Follow Steps 1 to 7 in order. Each step tells you **what to show**, **what to say**, and **what proves it worked**.

---

### Step 1 — Tour the Web Console (`http://127.0.0.1:5173`)

- **What to show:**
  1. Point at the top-right status badge (**Backend Online**), the **Bell / Enclave Status** button (`mode: offline`), and the single **Administrator / Investigator** role switcher dropdown.
  2. Switch briefly to **Investigator** and back to **Administrator**, showing how the left sidebar changes cleanly per role.
  3. Point at **Security Overview**: metrics (`Registered Recipients`, `Encrypted Documents`, `Validator Quorum`) and the 4-step workflow cards (`Step 1` → `Step 4`).
- **What to say:**
  > *"Everything runs locally on `127.0.0.1`—no cloud servers. The same web portal cleanly separates Administrator duties (managing people, files, and ledger blocks) from Investigator duties (tracing leaked PDFs)."*

---

### Step 2 — Show the Offline Recipient Desktop App (`./scripts/start_desktop.sh`)

- **What to show:**
  1. Launch Alice's Desktop App:
     ```bash
     ./scripts/start_desktop.sh
     ```
     *(If demonstrating two separate people on one laptop, launch Bob in an isolated folder using `XDG_DATA_HOME=~/veritas_test_files/bob_vault ./scripts/start_desktop.sh`.)*
  2. Show **Overview** (with its live **Recommended Next Step** cue), then open **My Cryptographic Keys**.
  3. Enter a passphrase (`>= 8` characters) and click **Generate PQC Keys & Create Encrypted Vault**.
  4. Show **Lock Vault** in the top header and unlock again, then click **Export Public Identity JSON** (save to `~/veritas_test_files/exports/alice_public_identity.json`).
- **What to say:**
  > *"Each recipient generates their own quantum-safe encryption key (`ML-KEM-768`) and signing key (`ML-DSA-65`) locally. Secret keys stay locked inside this encrypted file on their device and are never uploaded anywhere—only this small public identity JSON is shared."*

---

### Step 3 — Register Alice (and Show Security Guards)

- **What to show (Web Console → `Recipients`):**
  1. Click **+ Register Recipient**.
  2. **Security demo (takes 5 seconds):** Click **Import Public Identity JSON** and intentionally pick Alice's *private vault* (`~/.local/share/veritas-desktop/identity_vault.json`). Point at the red block: **"Refused private vault file."**
  3. Now import `~/veritas_test_files/exports/alice_public_identity.json`, fill code `ALICE-01`, name `Alice`, email `alice@org.local`, and click **Register Public Identity**.
  4. Point at the green confirmation banner + **Public-Key Fingerprint Inspector**, copy **Alice's Recipient UUID**.
  5. Switch to Alice's Desktop App → **My Cryptographic Keys → Step 2: Bind Registered Backend Recipient UUID**, paste her UUID, and click **Bind Recipient UUID**.
  6. *(Repeat quickly for Bob if showing multi-recipient isolation!)*
- **What to say:**
  > *"The server validates key lengths (`1184` bytes for ML-KEM-768, `1952` bytes for ML-DSA-65), checks SHA-256 fingerprints, and strictly blocks accidental private-key uploads. Binding the UUID locally inside the Desktop App cryptographically ties Alice's device to her registered account."*

---

### Step 4 — Encrypt Once & Download Per-Recipient `.zip` Packages

- **What to show (Web Console → `Documents` and `Distribution`):**
  1. Open **Documents**, pick `~/veritas_test_files/confidential_board_briefing.pdf`, enter Title `Board Security Briefing`, check both `ALICE-01` and `BOB-02`, and click **Encrypt & Seal Packages**.
  2. Click **Packages** on the row and expand **Cryptographic Ciphertext & Plaintext Digests** to show `original_sha256`, `encrypted_sha256`, and `AES-256-GCM`.
  3. Open **Distribution** and download the `.zip` files for Alice and Bob. Point out the clean filenames: `<doc-title-slug>-ALICE-01-<id>.zip` and `<doc-title-slug>-BOB-02-<id>.zip`.
- **What to say:**
  > *"Notice we don't re-encrypt the whole PDF for every recipient. The server encrypts the PDF **once**, immediately throws away the unencrypted copy from memory, and wraps only the small decryption key separately for Alice and Bob inside each `.zip`."*

---

### Step 5 — Decrypt, Stamp the Invisible Watermark & Create a Signed Receipt

- **What to show (Alice's Desktop App → `Import Document Package`):**
  1. Point at the live 4-step tracker at the top of the screen.
  2. **Isolation demo:** Select **Bob's** `.zip` inside **Alice's** app and click **Decrypt & Watermark Document** → show that it fails cleanly because Alice lacks Bob's private key.
  3. Now select **Alice's** `.zip` → click **Decrypt & Watermark Document**.
  4. Wait a couple seconds for `EXTRACTED` + **Watermark ID** + **Signed Provenance Event ID**.
  5. Click **Save Watermarked PDF...** (`~/veritas_test_files/downloads/alice_leaked_briefing.pdf`), notice the reminder banner, and click **Export Signed Provenance JSON...** (`~/veritas_test_files/exports/alice_provenance.json`).
  6. Open **Decrypted Documents** (show **Copy Watermark ID** + the outbox) and **Verify Watermark** (inspect Alice's PDF → `EXTRACTED`!).
- **What to say:**
  > *"You can open the saved PDF in any PDF viewer and it looks 100% normal to the human eye—yet every page now carries an invisible, error-corrected watermark ID, and Alice's private key just signed a tamper-proof receipt tying her key to this exact watermarked copy."*

---

### Step 6 — Record the Receipt Across 4 Independent Validators

- **What to show (Web Console → `Audit Ledger`):**
  1. Point out the 4 validator cards (`validator-1` through `validator-4` on ports `8101–8104`).
  2. Click **Import Provenance JSON** and select `~/veritas_test_files/exports/alice_provenance.json`. Show the green banner (`pending_ledger`) and notice **Anchor Pending** update to **`Anchor Pending (1)`**.
  3. Click **Anchor Pending (1)** → **Block #1** commits! Click **Verify Full Chain** and click **Certificate** on Block #1 to show the Merkle root and 4 `ML-DSA-65` validator signatures.
  4. *(Optional wow moment in terminal)* Stop 1 validator (`./scripts/stop_validators.sh validator-4`) to show **3-of-4 consensus keeps working**; or stop 2 (`./scripts/stop_validators.sh validator-3 validator-4`) to show the system refuses unsafe 2-node commits (`LEDGER_UNAVAILABLE`). Restore with `./scripts/start_validators.sh`.
- **What to say:**
  > *"No single server can rewrite history. All 4 independent validators verify Alice's signature and sign off on a hash-chained block. Even if 1 validator goes offline, 3-of-4 quorum still works."*

---

### Step 7 — Investigate a "Leaked" PDF & Prove Zero Server Plaintext

- **What to show (Web Console → switch top-right dropdown to `Investigator`):**
  1. Open **New Investigation**, upload `~/veritas_test_files/downloads/alice_leaked_briefing.pdf`, and click **Start Investigation**.
  2. Walk through the result:
     - Top verdict: **`ATTRIBUTION_VERIFIED`**
     - 7-stage **Cryptographic Evidence Chain**
     - **Watermark Details** (matching Alice's Watermark ID)
     - **Provenance & ML-DSA-65 Signature** (`VERIFIED` → reveals **`ALICE-01`**)
     - **Replicated Ledger Proof & 3-of-4 Quorum** (`Block #1` verified)
     - **Forensic Limitations** disclosure box at the bottom
  3. Click **Open Permanent Report Details →**, show **Backend Hash Verified**, **Download JSON**, and **Download PDF**.
  4. **Honesty / Negative check:** Upload `~/veritas_test_files/unwatermarked_control.pdf` → verdict is **`WATERMARK_NOT_FOUND`** and recipient is **`Withheld`**.
  5. **Revocation check:** Switch to **Administrator → Recipients**, revoke a user, and show **Distribution** changes to **`Package Disabled`** (while historical leaks before revocation remain provable!).
  6. **Zero-plaintext terminal check:**
     ```bash
     find storage/ -name "*.pdf"    # Prints nothing — 0 raw PDFs on server!
     ```
- **What to say:**
  > *"When a PDF leaks, the investigator uploads it here. The backend inspects it purely in memory—never writing the leaked PDF to disk—extracts the watermark, verifies Alice's post-quantum signature, audits the 3-of-4 ledger block, and outputs an integrity-hashed forensic report."*

---

## 5. Folder-by-Folder Map (If Anyone Asks "Where Is That Code?")

| Folder | Plain-English Responsibility |
| --- | --- |
| [crypto_engine/](file:///home/manoj/Projects/VERITAS/crypto_engine) | Core cryptography: `ML-KEM-768`, `ML-DSA-65`, `AES-256-GCM`, `HKDF-SHA256`, canonical JSON hashing. |
| [watermark_engine/](file:///home/manoj/Projects/VERITAS/watermark_engine) | Invisible PDF watermarking using `8x8` 2D DCT frequencies + `Hamming(7,4)` ECC + `CRC-32`. |
| [desktop/](file:///home/manoj/Projects/VERITAS/desktop) | Offline PySide6 Recipient Desktop App: Argon2id key vault, `.zip` importer, watermarked PDF saver, signed outbox. |
| [backend/](file:///home/manoj/Projects/VERITAS/backend) | FastAPI REST API + SQLite metadata DB + encrypted `.enc` blob storage + forensic attribution pipeline. |
| [ledger/](file:///home/manoj/Projects/VERITAS/ledger) | 4 independent validator HTTP nodes + 3-of-4 quorum coordinator + tamper-evident block storage. |
| [shared/](file:///home/manoj/Projects/VERITAS/shared) | Canonical provenance & ledger block schemas shared identically across desktop, backend, and validators. |
| [frontend/](file:///home/manoj/Projects/VERITAS/frontend) | React + Vite + Tailwind Web Console for both Administrator and Investigator roles. |
| [scripts/](file:///home/manoj/Projects/VERITAS/scripts) | Start/stop/status/setup scripts + one-command automated demo (`./scripts/run_demo.sh`). |
| [tests/](file:///home/manoj/Projects/VERITAS/tests) | 70 automated Python unit & integration tests (plus 9 frontend tests in `frontend/tests/`). |

---

## 6. Questions People Commonly Ask (and Easy Answers)

- **Q: Why does VERITAS use `ML-KEM-768` and `ML-DSA-65` instead of just RSA?**
  - **A:** RSA and ECC can be broken in the future by large quantum computers ("harvest now, decrypt later"). `ML-KEM-768` (FIPS 203) and `ML-DSA-65` (FIPS 204) are NIST-standardized post-quantum algorithms via `liboqs`.
- **Q: Why isn't a watermark alone enough to prove who leaked a document?**
  - **A:** A watermark ID is just a lookup tag (`Observed Signal`), not a signature. VERITAS combines the watermark lookup with Alice's `ML-DSA-65` signed receipt and 3-of-4 validator consensus before attributing identity.
- **Q: Does VERITAS prove *human intent* or *who pressed Upload*?**
  - **A:** No, and the UI explicitly discloses that in **Forensic Limitations**: it proves *which recipient key decrypted and produced that watermarked PDF session*, not whether a user leaked it intentionally or had malware on their PC.
- **Q: Can this survive aggressive image editing or heavy print-scan?**
  - **A:** The `8x8` DCT + `Hamming(7,4)` ECC survives normal viewing and moderate PDF re-saving, though heavy cropping, rotation, resizing, or image stripping can degrade the signal (`WATERMARK_CORRUPTED` or `WATERMARK_NOT_FOUND`).

---

When finished presenting, shut everything down cleanly:
```bash
./scripts/stop_all.sh
```
