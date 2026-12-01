# VERITAS Forensic PDF Watermarking Engine

This document specifies the standalone forensic watermarking engine (`watermark_engine/`), its binary payload format, 2D DCT embedding/extraction strategy, error-correction coding, measured robustness results, and known limitations.

> **Attribution Principle:** A forensic watermark is **only a random session identifier**—never cryptographic proof of human identity by itself. Full attribution requires matching an extracted `watermark_id` against a separately signed (`ML-DSA-65`) and ledger-verified (`3-of-4` validator quorum) decryption provenance record.

---

## 1. Binary Payload Format (`v2`: `40 Bytes = 320 Bits`, legacy `v1`: `32 Bytes`)

Implemented in `watermark_engine/payload.py`:

| Offset (`v2`) | Length | Field | Purpose |
| --- | --- | --- | --- |
| `0..1` | 2 bytes | `magic` (`b"VW"`) | Fixed format preamble to filter unwatermarked noise |
| `2` | 1 byte | `version` (`0x02`) | Payload schema version (`0x02` current; `0x01` legacy supported) |
| `3` | 1 byte | `flags` (`0x00` or `0x01`) | `0x01` indicates keyed 128-bit `HMAC-SHA256` authentication |
| `4..19` | 16 bytes | `watermark_id` | 128-bit CSPRNG identifier (`secrets.token_bytes(16)`) |
| `20..35` | 16 bytes | `hmac_tag` | First 16 bytes (128 bits) of `HMAC-SHA256(auth_key, bytes[0..19])` (zeros if unkeyed; `v1` used 8 bytes) |
| `36..39` | 4 bytes | `crc32` | Unsigned big-endian CRC-32 over bytes `0..35` (integrity check only, **not** cryptographic authenticity) |

* **Zero PII:** Contains no names, emails, user IDs, timestamps, or sequential counters.
* **Collision Resistance:** 128-bit CSPRNG randomness makes accidental collisions negligible.
* **Keyed Authentication & Security Boundary:**
  * When `auth_key` (>= 16 bytes) is provided, `v2` embeds a 128-bit `HMAC-SHA256` tag and extraction verifies it with `hmac.compare_digest` (returning `AUTH_FAILED` on mismatch or missing key).
  * VERITAS **never** embeds a shared HMAC secret across all recipients and **never** derives an authentication key from public identifiers.
  * When the desktop client operates without a per-session authentication key in Milestone 5, it generates an unkeyed `v2` session watermark (`authenticated = False`); cryptographic binding between `watermark_id`, recipient identity, and the session is established by the upcoming `ML-DSA-65`-signed provenance event and 4-node audit ledger.
  * `CRC-32` detects transmission/extraction bit errors—it **never** provides cryptographic authenticity.

---

## 2. Error Correction & Interleaving (`watermark_engine/ecc.py`)

1. **Hamming(7,4) Encoding:** Each 4-bit nibble of the 40-byte `v2` payload (80 nibbles total) is encoded into a 7-bit systematic Hamming codeword (`560` coded bits total; `448` coded bits for `v1`), enabling single-bit error correction per codeword (`ecc_corrected_bits` reported on extraction).
2. **Block Interleaving:** The `80 × 7` codeword matrix is written row-wise and transmitted column-wise so localized visual distortions spread across independent codewords rather than overwhelming one nibble.
3. **Spatial & Cross-Page Repetition:** The 560 coded bits repeat cyclically across all `8 × 8` DCT blocks on every page (e.g., `32,754` blocks ≈ `58` full copies on a single `150 DPI` Letter page).

---

## 3. DCT Embedding & Extraction Strategy (`watermark_engine/dct.py`)

* **Color Space:** BGR page rasters are converted to `YCrCb`, modifying only the luminance (`Y`) channel.
* **Coefficient Pair Selection:** Symmetric mid-band `8 × 8` DCT pair **`(3, 2)` vs `(2, 3)`** (`DEFAULT_STRENGTH = 12.0`). Mid-band coefficients resist moderate JPEG quantization better than high frequencies while avoiding low-frequency brightness artifacts.
* **Pure-White Clipping Protection:** On flat white PDF blocks (`mean > 251.0`) or pure-black blocks (`mean < 4.0`), block luminance is shifted by `±2.5` levels prior to DCT so 8-bit clamping does not erase AC differences.
* **Embedding Rule:**
  * Bit `1`: enforce `DCT[3,2] - DCT[2,3] >= strength` symmetrically around their midpoint.
  * Bit `0`: enforce `DCT[2,3] - DCT[3,2] >= strength` symmetrically around their midpoint.
* **Soft-Decision Extraction:** Accumulates signed `DCT[3,2] - DCT[2,3]` margins across every `8 × 8` block on all pages, tracks non-zero `signal_coverage` and `bit_agreement_ratio`, takes the sign of accumulated margins, de-interleaves, Hamming(7,4)-decodes, and validates magic/version/CRC-32/HMAC.
* **Status Classification (`watermark_engine/validator.py`):**
  * `"EXTRACTED"`: Valid structure, CRC-32, HMAC (when keyed), `signal_coverage >= 0.15`, and `bit_agreement_ratio >= 0.54`.
  * `"AUTH_FAILED"`: Valid watermark structure/CRC-32, but HMAC verification failed or missing required key.
  * `"CORRUPTED"`: Substantial signal coverage (`>= 0.15`) and spatial agreement (`>= 0.62`), yet payload structure/CRC-32 failed.
  * `"UNSUPPORTED_VERSION"`: Extracted payload carried an unrecognized version byte.
  * `"NOT_FOUND"`: Unwatermarked PDF (`signal_coverage < 0.15`) or indistinguishable noise.

---

## 4. PDF Pipeline & Resource Safety (`watermark_engine/pdf_pipeline.py`)

* Uses `import pymupdf` (never `fitz`) and `opencv-python-headless` (preventing Qt plugin conflicts with PySide6).
* Rejects missing, empty, non-`%PDF-`, or password-protected PDFs (`InvalidPDFError`).
* Enforces `DEFAULT_MAX_PDF_BYTES = 50 MiB`, `DEFAULT_MAX_PAGES = 100`, and `DEFAULT_MAX_PAGE_PIXELS = 25,000,000`.
* Renders pages at `DEFAULT_DPI = 150`, embeds watermarks, reconstructs pages preserving exact page count, `(width, height)`, and orientation using lossless PNG page rasters, adds zero visible text/annotations/metadata watermarks, refuses to overwrite `input_pdf`, and writes output atomically.

---

## 5. Measured Robustness & Visual Quality Results

Measured on a 2-page synthetic Letter (`612 × 792 pt`) PDF fixture (`strength = 12.0`, `dpi = 150`) configured with an optional keyed 128-bit HMAC-SHA256 authentication tag (the normal desktop decryption workflow intentionally uses **unkeyed** v2 payloads via `create_watermark_payload()` without `auth_key` so offline verification requires no shared secret):

* **Visual Quality (Page 1):** `PSNR = 39.22 dB` (no visible alteration under normal viewing).

| Transformation | Status | ID Match | Bit Agreement | Confidence | ECC Corrected Bits |
| --- | --- | --- | --- | --- | --- |
| Direct extraction (unmodified watermarked PDF) | `EXTRACTED` | Yes | `0.9966` | `0.9932` | `0` |
| Rasterized + JPEG compression (`Q=85`) | `EXTRACTED` | Yes | `0.9961` | `0.9922` | `0` |
| Rasterized + JPEG compression (`Q=75`) | `EXTRACTED` | Yes | `0.9961` | `0.9922` | `0` |
| Rasterized re-export at `200 DPI` | `EXTRACTED` | Yes | `0.9965` | `0.9930` | `0` |
| Raster scale `0.95x` (re-fitted to page rect) | `EXTRACTED` | Yes | `0.9961` | `0.9922` | `0` |
| Raster scale `1.05x` (re-fitted to page rect) | `EXTRACTED` | Yes | `0.9954` | `0.9908` | `0` |
| Raster scale `0.80x` (re-fitted to page rect) | `EXTRACTED` | Yes | `0.9963` | `0.9926` | `0` |
| Heavy JPEG compression (`Q=50` / `Q=30`) | `NOT_FOUND` | No | `0.9637` / `0.9689` | `0.0156` | `55` |

*Note:* Heavy JPEG compression (`Q <= 50`) quantizes subtle `±2.5` white-background perturbations to zero (`signal_coverage < 0.15`), causing safe rejection rather than false attribution.

---

## 6. Known Limitations & Attack Vectors

1. **Rasterized Output Size:** Reconstructing pages as rasterized PNG images converts selectable vector text into page images and increases output PDF size compared to vector PDFs.
2. **Geometric Attacks Without Re-Alignment:** Heavy cropping that alters page aspect ratio, arbitrary rotation (e.g., 15° skew), or camera perspective distortion without geometric registration will desynchronize the `8 × 8` DCT block grid.
3. **Aggressive Re-Compression / Low-DPI Print-Scan:** Aggressive lossy compression (`JPEG Q <= 50`) or low-resolution printing/scanning can strip mid-band DCT signals.
4. **Collusion & Endpoint Bypass:** Two recipients comparing copies could attempt averaging attacks, and a user with full control over an unlocked endpoint could inspect memory before watermarking (mitigated only partly by tying watermarking into the trusted viewer pipeline in later milestones).
5. **Session Identifier Only:** Extracting a valid `watermark_id` identifies *which session* produced the document; proving *who* received it requires matching the ID against an `ML-DSA-65`-signed provenance record on the replicated audit ledger.
