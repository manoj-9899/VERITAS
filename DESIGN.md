# VERITAS — Visual Design System & Architecture (`DESIGN.md`)

## Phase 0: Brief
- **Subject:** VERITAS (*Verified Encrypted Records, Immutable Tracking & Attribution System*) — an offline-first post-quantum encrypted document distribution and digital forensics attribution platform running locally on `127.0.0.1`.
- **Audience:** Technical evaluation committees, security administrators, digital forensics investigators, and offline document recipients.
- **Job:** Enable real operational execution and clear demonstration across all four system layers:
  1. Administrator Control Plane (`Overview`, `Recipients`, `Documents`, `Distribution`, `Audit Ledger`, `Settings`)
  2. Investigator Forensic Console (`Investigator Overview`, `New Investigation`, `Attribution Results`, `Investigation History`)
  3. Offline Recipient Desktop Client (`PySide6` local key vault, package decryptor, DCT watermark embedder, ML-DSA-65 provenance signer)
  4. Four-validator replicated ledger telemetry (`127.0.0.1:8101–8104`, 3-of-4 quorum)
- **Strict Constraints:** Preserve all FastAPI endpoints, API contracts, PQC/vault security boundaries, and zero fake data.

---

## Phase 1: Concept Generation & Selection

### Candidate Concepts (Three Distinct Territories)
1. **The Clean-Room Chain-of-Custody Bench (Process Metaphor — Forensics Workbench)**
   - **Idea:** Every screen operates as a clinical evidence-handling bench separated into strict zones: *Observed Telemetry*, *Cryptographically Verified Proofs*, and *Boundary / Trust Constraints*.
   - **Anchor:** VERITAS relies on keeping private keys, plaintext PDFs, and backend telemetry strictly compartmentalized; nothing blends across boundaries.
   - **Signature:** Crisp hairline custody rails, tabular monospace SHA-256 verification badges, and real 4-node quorum indicator ticks (`1..4`) showing live consensus state without decorative flair.
   - **Scores (O/F/Fe/P):** 4 / 5 / 5 / 2
2. **Cryptographic Counterfoil & Envelope Seal (Identity / Material)**
   - **Idea:** Distribution behaves like physical cryptographic counterfoils: one sealed payload paired with numbered recipient stubs (`ML-KEM-768`), matching watermark stub to signed provenance receipt.
   - **Anchor:** Single-pass AES-256-GCM encryption + per-recipient ML-KEM-768 key encapsulation.
   - **Scores:** 4 / 4 / 4 / 2
3. **Zero-Glow Telemetry Terminal (Formal)**
   - **Idea:** Strict typographic hierarchy where state (`verified` / `pending` / `tampered`) drives hairline border polarity across modular split panes.
   - **Anchor:** Distinction between cryptographic truth (`ML-DSA-65`, `3-of-4`) and temporary operational unavailability.
   - **Scores:** 3 / 4 / 5 / 3

### Selected Concept Card
- **Idea:** VERITAS is a **Clean-Room Cryptographic Chain-of-Custody Bench**: every document envelope, provenance event, validator block, and forensic leak report sits inside calibrated dark-slate instrument panels that separate observed facts from cryptographically proven records.
- **Metaphor:** High-security HSM & digital forensics examination laboratory — disciplined, dark, border-led precision with zero unverified claims.
- **Signature:** **Live Chain-of-Custody Rail & Quorum Matrix** — crisp hairline panels with semantic left-edge accent bars, expandable cryptographic digest drawers, and a calm heartbeat dot tied exclusively to live backend/validator polling (disabled under `prefers-reduced-motion`).
- **Emotion:** Authoritative precision, calm credibility under committee scrutiny, immediate legibility of cryptographic verdicts.
- **Motion verb:** **Lock & Verify** — mechanical `160ms–220ms` `cubic-bezier(0.22, 1, 0.36, 1)` label shifts, border illumination, and hairline rule draws (`transform`/`opacity` only, never layout properties; completely static under `prefers-reduced-motion`).
- **Screenshot:** The **Attribution Result Verdict & Evidence Timeline** alongside the **4-Validator Block Quorum Matrix**, showing verifiable `ML-DSA-65` + `3-of-4` signatures and explicit legal interpretation boundaries on a deep slate-obsidian canvas.

---

## Phase 2: Art Direction & Design System

### Color Tokens (Dark Obsidian / Charcoal Foundation)
| Role | Token | Hex / Value | Usage |
| --- | --- | --- | --- |
| Ground | `--veritas-bg` | `#060911` | Primary viewport canvas |
| Surface | `--veritas-surface` | `#0b101b` | Sidebar, header, primary structured panels |
| Surface Elevated | `--veritas-surface-2` | `#101726` | Interactive containers, table headers, nested subcards |
| Line / Hairline | `--veritas-border` | `#1c2638` | Calibrated `1px` instrument borders |
| Line Active | `--veritas-border-strong` | `#2b3b57` | Focused / hovered container boundaries |
| Ink Primary | `--veritas-ink` | `#eef2f7` | Primary headings & readable body copy (>13:1 contrast) |
| Ink Muted | `--veritas-muted` | `#8f9eb5` | Secondary metadata & labels (>5.8:1 AA contrast) |
| Accent (Electric Cyan) | `--veritas-accent` | `#38bdf8` | Focus rings, primary CTAs, active navigation markers |
| Accent Deep | `--veritas-accent-dim` | `#0284c7` | Primary button fill (`>4.8:1` contrast with white ink) |
| Semantic Verified | `--veritas-verified` | `#10b981` (`#6ee7b7` text) | Cryptographically verified provenance, active keys, 3-of-4 quorum |
| Semantic Warning / Pending | `--veritas-warning` | `#f59e0b` (`#fcd34d` text) | Pending anchor, unreachable quorum, not found |
| Semantic Critical / Tamper | `--veritas-danger` | `#f43f5e` (`#fda4af` text) | Signature invalid, ledger mismatch, revoked / tampered |

### Typography Scale (Offline Self-Hosted)
- **Primary UI & Headings:** `IBM Plex Sans` (self-hosted WOFF2 `/fonts/ibm-plex-sans-400_700-normal.woff2`)
  - Page H1: `clamp(1.375rem, 1.8vw, 1.625rem)`, `font-weight: 600`, `letter-spacing: -0.02em`, `line-height: 1.2`
  - Section H2: `0.9375rem` (`15px`), `font-weight: 600`, `letter-spacing: -0.01em`
  - Body / Form Controls: `0.875rem` (`14px`), `line-height: 1.55`, `font-variant-numeric: tabular-nums`
  - Table / Micro Metadata: `0.75rem` (`12px`), `line-height: 1.4`
- **Cryptographic Digests & Telemetry:** `JetBrains Mono` (self-hosted WOFF2 `/fonts/jetbrains-mono-400_600-normal.woff2`)
  - Applied strictly to SHA-256 hashes, UUIDs, watermark IDs, block heights, key fingerprints, and algorithm identifiers (`font-variant-numeric: tabular-nums`).

### Shape, Spacing & Rhythm
- **Radius Rule:** Crisp instrument corners — `rounded-md` (`6px`) for inputs/buttons/badges, `rounded-lg` (`8px`) for nested sub-panels, `rounded-xl` (`10px`) for top-level structural panels. Zero bloated pill cards or inconsistent soft blobs.
- **Spacing Unit:** `4px` base (`gap-3` / `gap-4` / `gap-6`; panel padding `p-4` on mobile, `p-5` on desktop).
- **Genericness Test:** Generic AI dashboards lean on glowing neon purple/blue blobs, fabricated sparklines, `"Overview"` cards full of fake percentages, and placeholder routes. Here, every metric comes directly from live SQLite & validator endpoints, raw digests stay tucked behind copyable single-line truncations or expandable details, and the visual language adapts coherently across React Web (`IBM Plex Sans` + `JetBrains Mono`) and PySide6 Desktop (`DARK_NAVY_QSS` harmonized to `#060911` / `#0b101b` / `#1c2638` / `#38bdf8`).
