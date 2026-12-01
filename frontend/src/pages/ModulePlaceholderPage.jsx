import {
  FileLock2,
  Link2,
  SearchCheck,
  Send,
  Users,
} from "lucide-react";
import { ComingSoonView } from "../components/common/ComingSoonView.jsx";

const MODULE_META = {
  documents: {
    title: "Protected Documents",
    milestone: "Milestone 2–4",
    icon: FileLock2,
    description:
      "Ingest PDFs, encrypt once with AES-256-GCM using a fresh 256-bit Content Encryption Key, and discard plaintext immediately.",
    plannedCapabilities: [
      "Upload PDF files for local AES-256-GCM encryption",
      "Verify SHA-256 document fingerprints and metadata",
      "Inspect encrypted storage references without exposing plaintext",
    ],
  },
  recipients: {
    title: "Authorized Recipients",
    milestone: "Milestone 2 & 4",
    icon: Users,
    description:
      "Manage recipient identities using ML-KEM-768 and ML-DSA-65 public keys exported from the recipient desktop application.",
    plannedCapabilities: [
      "Import and validate recipient public-key bundles",
      "Verify proof-of-possession signatures before registration",
      "Display key fingerprints without ever storing private keys on the server",
    ],
  },
  distribution: {
    title: "Key Envelope Distribution",
    milestone: "Milestone 2 & 4",
    icon: Send,
    description:
      "Seal individual recipient ML-KEM-768 key envelopes and export self-contained offline .veritas distribution packages.",
    plannedCapabilities: [
      "Generate per-recipient ML-KEM-768 + HKDF-SHA256 key envelopes",
      "Export air-gapped .veritas archives for removable media delivery",
      "Log DOCUMENT_REGISTERED and ENVELOPE_ISSUED events to the ledger",
    ],
  },
  ledger: {
    title: "Replicated Audit Ledger",
    milestone: "Milestone 3–4",
    icon: Link2,
    description:
      "Inspect the SHA-256 hash-chained audit trail replicated across four local validator nodes with 3-of-4 ML-DSA-65 endorsements.",
    plannedCapabilities: [
      "Monitor live status and chain tips across Validator Nodes 1–4",
      "Verify hash-chain continuity and 3-of-4 validator signature quorums",
      "Detect single-node tampering or sequence divergence",
    ],
  },
  investigations: {
    title: "Forensic Leak Investigations",
    milestone: "Milestone 6–7",
    icon: SearchCheck,
    description:
      "Analyze suspected leaked PDFs or page images to extract session watermarks, match ledger provenance, and verify cryptographic signatures.",
    plannedCapabilities: [
      "Extract invisible frequency-domain watermark_id payloads via PyMuPDF and OpenCV",
      "Look up matching DECRYPTION_SESSION records across validator replicas",
      "Cryptographically verify recipient ML-DSA-65 and 3-of-4 validator signatures",
    ],
  },
};

/**
 * Reusable route wrapper for upcoming VERITAS console modules.
 */
export function ModulePlaceholderPage({ moduleKey }) {
  const meta = MODULE_META[moduleKey] || MODULE_META.documents;
  return <ComingSoonView {...meta} />;
}
