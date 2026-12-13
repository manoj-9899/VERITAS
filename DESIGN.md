# VERITAS — Light Editorial Design System & Architecture (`DESIGN.md`)

## 1. Visual Identity & Direction

- **Subject:** VERITAS (*Verified Encrypted Records, Immutable Tracking & Attribution System*) — an offline-first post-quantum encrypted document distribution, 4-validator provenance ledger, and digital forensics attribution platform running locally on `127.0.0.1`.
- **Aesthetic Direction:** **Light Editorial / Premium Enterprise** — authoritative, clinical, restrained, and highly legible for security administrators, forensic investigators, and evaluation committees.
- **Strict Constraints:** Preserve all FastAPI endpoints, API contracts, PQC/vault boundaries, offline asset self-hosting, and zero fabricated telemetry or decorative charts.

---

## 2. Color Tokens (`Light Editorial`)

| Role | Token / Tailwind Name | Hex / Value | Usage |
| :--- | :--- | :--- | :--- |
| Warm Ivory Ground | `--veritas-bg` / `canvas` | `#F7F6F2` | Primary viewport canvas & subtle table hover |
| Primary Surface | `--veritas-surface` / `surface` | `#FFFFFF` | Sidebar, top header, primary panels, dialogs, inputs |
| Secondary Surface | `--veritas-surface-2` / `surface-secondary` | `#F0EFE9` | Recessed wells, table headers, subtle hover states |
| Primary Ink | `--veritas-ink` / `ink` | `#202824` | Headings, active labels, primary body copy |
| Secondary Ink | `--veritas-secondary` / `ink-secondary` | `#69736D` | Descriptions, labels, secondary metadata |
| Muted Ink | `--veritas-muted` / `ink-muted` | `#929A94` | Captions, placeholders, timestamps |
| Primary Accent | `--veritas-accent` / `accent` | `#347A6A` | Selective primary CTAs, active nav marker, key icons/links |
| Accent Hover | `--veritas-accent-hover` / `accent-hover` | `#286454` | Hover/active state on primary `#347A6A` actions |
| Subtle Accent Fill | `--veritas-accent-subtle` / `accent-subtle` | `#E8F1ED` | Active nav background, restrained icon containers |
| Default Border | `--veritas-border` / `border` | `#E5E5DE` | Hairline `1px` borders and row dividers |
| Success | `--veritas-verified` / `success` | `#27845B` | Verified provenance, online validator quorum (`#EAF5EF` tint) |
| Warning | `--veritas-warning` / `warning` | `#B7791F` | Pending ledger anchor, degraded quorum (`#FDF6E7` tint) |
| Danger | `--veritas-danger` / `danger` | `#C34D4D` | Signature invalid, tampered node, revocation (`#FCEAEA` tint) |
| Information | `--veritas-info` / `info` | `#4779A8` | Informational notices, sealed/observed stages (`#EDF3F9` tint) |

---

## 3. Typography (Offline Self-Hosted WOFF2)

- **Editorial Headings (`Newsreader`):** Self-hosted variable WOFF2 (`/fonts/newsreader-latin-opsz-normal.woff2`)
  - Page H1: `1.75rem` (`28px`), `font-weight: 500`, `letter-spacing: -0.02em`, `line-height: 1.25`
  - Section H2: `1.125rem` (`18px`), `font-weight: 500`, `letter-spacing: -0.015em`, `line-height: 1.3`
- **Interface & Data (`Inter`):** Self-hosted variable WOFF2 (`/fonts/inter-latin-wght-normal.woff2` + `inter-latin-ext-wght-normal.woff2`)
  - Navigation, tables, forms, buttons, KPI readouts (`tabular-nums`), metadata, body copy (`14px` body, `13px` nav/table, `12px` captions/timestamps)
- **Cryptographic Digests (`JetBrains Mono`):** Self-hosted WOFF2 (`/fonts/jetbrains-mono-400_600-normal.woff2`)
  - Applied strictly to SHA-256 hashes, UUIDs, watermark IDs, block heights, and cryptographic parameters (`font-variant-numeric: tabular-nums`)

---

## 4. Application Shell & Component Language

- **Application Shell:** Persistent `256px` (`16rem`) white sidebar (`1px solid #E5E5DE`) with grouped **Administrator** and **Investigator** navigation + bottom role/enclave switcher (`Local Enclave · 127.0.0.1`), paired with a `60px` sticky white top header (`backdrop-blur-sm`) featuring breadcrumb context, live backend connectivity pill, notifications/status refresh control, role switcher dropdown, and contextual primary CTA (`Encrypt Document`).
- **Administrator Overview (`Security Overview`):** Calm editorial introduction, compact 3-column key metrics (`Registered Recipients`, `Encrypted Documents`, `Validator Quorum`), 4 understated quick actions, and a chronological `Recent Activity` provenance/ledger table — keeping detailed backend diagnostics, localhost ports, and subsystem inventories off the overview.
- **Radii & Elevation:** `8px` (`rounded-lg`) for primary cards/dialogs, `6px` (`rounded-md`) for buttons/inputs/tiles, `4px` (`rounded`) for status pills; hairline `1px solid #E5E5DE` borders with `0 1px 2px rgba(32, 40, 36, 0.04)` subtle elevation.
- **Recipient Desktop (`desktop/app/theme.py`):** PySide6 local key vault client uses `LIGHT_EDITORIAL_QSS`, matching the exact Light Editorial palette (`#F7F6F2` warm ivory canvas, `#FFFFFF` elevated cards & sidebar, `#347A6A` pine-teal accent, `#E8F1ED` active nav surface, `#E5E5DE` borders, `#202824` / `#69736D` typography, and `#27845B` / `#B7791F` / `#C34D4D` semantic indicators).
