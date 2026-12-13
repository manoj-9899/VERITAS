import {
  Download,
  FileCheck2,
  FileText,
  Fingerprint,
  Info,
  Layers,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import {
  downloadInvestigationJson,
  formatBytes,
  formatUtcDisplay,
  getInvestigationPdfExportUrl,
} from "../../api/investigationsApi.js";
import { StatusBadge } from "../common/StatusBadge.jsx";
import { KeyValueRow } from "../ui/KeyValueList.jsx";
import { AttributionStatusBanner } from "./AttributionStatusBanner.jsx";
import { CopyableHash } from "./CopyableHash.jsx";
import { EvidenceChainTimeline } from "./EvidenceChainTimeline.jsx";

/**
 * Full forensic attribution inspector displaying observed telemetry, recipient provenance,
 * 3-of-4 ledger certificate details, canonical report integrity SHA-256, and limitations.
 */
export function AttributionReportView({ report, evidenceData = null }) {
  const isVerified = report.overall_attribution_status === "ATTRIBUTION_VERIFIED";
  const cert =
    report.ledger_certificate_summary || evidenceData?.ledger_certificate_summary || null;
  const prov =
    report.provenance_record_summary || evidenceData?.provenance_record_summary || null;
  const validatorIds = cert?.validator_ids || report.validator_ids || [];

  const ledgerConditionBadge = (() => {
    if (
      report.ledger_inclusion_status === "VERIFIED" &&
      report.chain_verification_status === "VERIFIED"
    ) {
      return { variant: "verified", text: "Fully Verified Ledger Inclusion" };
    }
    if (report.ledger_inclusion_status === "UNAVAILABLE") {
      return { variant: "warning", text: "Temporarily Unavailable Validator Quorum" };
    }
    if (
      report.ledger_inclusion_status === "NOT_ANCHORED" ||
      report.ledger_inclusion_status === "NOT_CHECKED"
    ) {
      return { variant: "warning", text: "Incomplete / Pending Verification" };
    }
    return { variant: "error", text: "Invalid Proof / Integrity Failure" };
  })();

  const sigVariant =
    report.provenance_signature_status === "VERIFIED"
      ? "verified"
      : report.provenance_signature_status === "INVALID"
        ? "error"
        : "warning";

  return (
    <div className="space-y-6">
      <AttributionStatusBanner report={report} />

      {/* Export & Canonical Report Integrity Bar */}
      <section
        aria-labelledby="report-integrity-heading"
        className="veritas-panel veritas-surface-border p-5"
      >
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <FileCheck2 aria-hidden="true" className="h-4 w-4 text-[#347A6A]" />
              <h3 id="report-integrity-heading" className="font-headline text-base font-medium text-[#202824]">
                Report Metadata &amp; Integrity SHA-256
              </h3>
              {evidenceData?.report_hash_valid === true && (
                <StatusBadge variant="verified" label="Backend Hash Verified" />
              )}
              {evidenceData?.report_hash_valid === false && (
                <StatusBadge variant="error" label="Hash Mismatch Detected" />
              )}
            </div>
            <p className="mt-1 text-xs text-[#69736D]">
              Integrity digest detects post-generation modifications to this report. It is an integrity check,{" "}
              <strong className="text-[#202824]">not</strong> a validator or third-party digital signature.
            </p>
            <div className="mt-3 space-y-2">
              <div className="flex flex-wrap items-center gap-3 text-xs text-[#69736D]">
                <span>
                  Report ID: <code className="font-mono text-[#202824]">{report.report_id}</code>
                </span>
                <span>
                  Generated (Investigator UTC Clock):{" "}
                  <code className="font-mono text-[#202824]">{formatUtcDisplay(report.created_at)}</code>
                </span>
                <span>
                  PDF Size: <code className="font-mono text-[#202824] tabular-nums">{formatBytes(report.uploaded_file_size_bytes)}</code>
                </span>
              </div>
              <div>
                <p className="mb-1 text-[11px] uppercase tracking-wider text-[#69736D]">
                  Canonical Report SHA-256 (Integrity Check Only)
                </p>
                <CopyableHash value={report.report_hash} label="report SHA-256" />
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              onClick={() => downloadInvestigationJson(report)}
              className="vt-btn-secondary inline-flex items-center gap-1.5 px-3.5 py-2 text-xs"
            >
              <Download aria-hidden="true" className="h-3.5 w-3.5 text-[#347A6A]" />
              <span>Download JSON</span>
            </button>
            <a
              href={getInvestigationPdfExportUrl(report.report_id)}
              download={`veritas_attribution_${report.report_id}.pdf`}
              className="vt-btn-primary inline-flex items-center gap-1.5 px-3.5 py-2 text-xs"
            >
              <FileText aria-hidden="true" className="h-3.5 w-3.5" />
              <span>Download PDF</span>
            </a>
          </div>
        </div>
      </section>

      <EvidenceChainTimeline report={report} />

      <div className="grid gap-6 lg:grid-cols-2">
        {/* Watermark Details */}
        <section
          aria-labelledby="watermark-details-heading"
          className="veritas-panel veritas-surface-border p-5"
        >
          <div className="flex items-center gap-2 border-b border-[#E5E5DE] pb-3">
            <Fingerprint aria-hidden="true" className="h-4 w-4 text-[#347A6A]" />
            <h3 id="watermark-details-heading" className="font-headline text-base font-medium text-[#202824]">
              Watermark Details (Observed Signal)
            </h3>
          </div>
          <p className="mt-3 rounded-md border border-[#E5E5DE] bg-[#F0EFE9] px-3 py-2 text-xs text-[#69736D]">
            Notice: An unkeyed session watermark is an extraction identifier used for provenance lookup; it is{" "}
            <strong className="text-[#202824]">not</strong> a cryptographic identity proof.
          </p>
          <dl className="mt-3">
            <KeyValueRow label="Extraction Status">
              <span className="font-mono font-semibold text-[#202824]">{report.extraction_status}</span>
            </KeyValueRow>
            <KeyValueRow label="Watermark ID">
              <CopyableHash value={report.watermark_id} label="watermark ID" emptyText="Not extracted" />
            </KeyValueRow>
            <KeyValueRow label="Payload Version">
              <span className="font-mono">
                {report.watermark_version != null ? `v${report.watermark_version}` : "—"}
              </span>
            </KeyValueRow>
            <KeyValueRow label="Confidence / Agreement">
              <span className="font-mono tabular-nums">
                {report.extraction_confidence != null
                  ? `${(report.extraction_confidence * 100).toFixed(2)}% confidence · `
                  : "— "}
                {report.bit_agreement_ratio != null
                  ? `${(report.bit_agreement_ratio * 100).toFixed(2)}% bit agreement`
                  : ""}
              </span>
            </KeyValueRow>
            <KeyValueRow label="ECC / Pages">
              <span className="font-mono tabular-nums">
                {report.ecc_corrected_bits != null ? `${report.ecc_corrected_bits} bits corrected` : "—"}
                {report.pages_analyzed != null ? ` · ${report.pages_analyzed} pages analyzed` : ""}
              </span>
            </KeyValueRow>
            <KeyValueRow label="Authentication Status">
              <span className="font-mono text-[#69736D]">
                Unkeyed v2/v1 identifier (lookup only)
              </span>
            </KeyValueRow>
          </dl>
        </section>

        {/* Provenance Details */}
        <section
          aria-labelledby="provenance-details-heading"
          className="veritas-panel veritas-surface-border p-5"
        >
          <div className="flex items-center gap-2 border-b border-[#E5E5DE] pb-3">
            <ShieldCheck aria-hidden="true" className="h-4 w-4 text-[#347A6A]" />
            <h3 id="provenance-details-heading" className="font-headline text-base font-medium text-[#202824]">
              Provenance &amp; ML-DSA-65 Signature
            </h3>
          </div>
          <p className="mt-3 rounded-md border border-[#E5E5DE] bg-[#F0EFE9] px-3 py-2 text-xs text-[#69736D]">
            Recipient identity is revealed <strong className="text-[#202824]">only</strong> when the
            post-quantum ML-DSA-65 decryption receipt signature and key binding verify cleanly.
          </p>
          <dl className="mt-3">
            <KeyValueRow label="Signature Verification">
              <StatusBadge
                variant={sigVariant}
                label={`${report.provenance_signature_status} (${prov?.signature_algorithm || "ML-DSA-65"})`}
              />
            </KeyValueRow>
            <KeyValueRow label="Event ID">
              <CopyableHash value={report.event_id} label="provenance event ID" emptyText="Not matched" />
            </KeyValueRow>
            <KeyValueRow label="Document ID">
              <CopyableHash value={report.document_id} label="document ID" emptyText="Unverified" />
            </KeyValueRow>
            <KeyValueRow label="Recipient ID">
              {isVerified || report.provenance_signature_status === "VERIFIED" ? (
                <CopyableHash value={report.recipient_id} label="recipient ID" emptyText="Unverified" />
              ) : (
                <span className="font-mono text-[#69736D]">Withheld (signature not verified)</span>
              )}
            </KeyValueRow>
            <KeyValueRow label="Session ID">
              <CopyableHash value={report.session_id} label="session ID" emptyText="Unverified" />
            </KeyValueRow>
            <KeyValueRow label="Recipient Key Fingerprint">
              <CopyableHash
                value={report.recipient_key_fingerprint}
                label="ML-DSA-65 fingerprint"
                emptyText="Unverified"
              />
            </KeyValueRow>
            <KeyValueRow label="Original PDF SHA-256">
              <CopyableHash value={report.original_sha256} label="original SHA-256" />
            </KeyValueRow>
            <KeyValueRow label="Watermarked PDF SHA-256">
              <CopyableHash value={report.watermarked_sha256} label="watermarked SHA-256" />
            </KeyValueRow>
            <KeyValueRow label="Event Timestamp">
              <div>
                <span className="font-mono">{formatUtcDisplay(report.provenance_event_timestamp)}</span>
                <p className="mt-0.5 text-[11px] text-[#929A94]">
                  Device-reported local UTC clock at decryption; not an externally trusted timestamp.
                </p>
              </div>
            </KeyValueRow>
          </dl>
        </section>
      </div>

      {/* Ledger Proof */}
      <section
        aria-labelledby="ledger-proof-heading"
        className="veritas-panel veritas-surface-border p-5"
      >
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E5E5DE] pb-3">
          <div className="flex items-center gap-2">
            <Layers aria-hidden="true" className="h-4 w-4 text-[#347A6A]" />
            <h3 id="ledger-proof-heading" className="font-headline text-base font-medium text-[#202824]">
              Replicated Ledger Proof &amp; 3-of-4 Validator Quorum
            </h3>
          </div>
          <StatusBadge variant={ledgerConditionBadge.variant} label={ledgerConditionBadge.text} />
        </div>
        <p className="mt-3 rounded-md border border-[#E5E5DE] bg-[#F0EFE9] px-3 py-2 text-xs text-[#69736D]">
          Confirms this provenance event was permanently committed into a hash-chained block signed by at least 3 of 4 independent validators.
        </p>

        <dl className="mt-3">
          <KeyValueRow label="Chain ID">
            <span className="font-mono">{cert?.chain_id || "veritas-provenance-ledger-v1"}</span>
          </KeyValueRow>
          <KeyValueRow label="Inclusion / Chain Status">
            <span className="font-mono">
              Inclusion: {report.ledger_inclusion_status} · Chain Audit: {report.chain_verification_status}
            </span>
          </KeyValueRow>
          <KeyValueRow label="Block Height">
            <span className="font-mono tabular-nums">
              {report.block_height != null ? `#${report.block_height}` : "Not anchored"}
            </span>
          </KeyValueRow>
          <KeyValueRow label="Block Hash">
            <CopyableHash value={report.block_hash} label="block hash" emptyText="Not anchored" />
          </KeyValueRow>
          <KeyValueRow label="Previous Block Hash">
            <CopyableHash
              value={cert?.previous_block_hash}
              label="previous block hash"
              emptyText="Unavailable"
            />
          </KeyValueRow>
          <KeyValueRow label="Merkle Root">
            <CopyableHash value={report.merkle_root || cert?.merkle_root} label="merkle root" emptyText="Unavailable" />
          </KeyValueRow>
          <KeyValueRow label="Quorum Signatures">
            <span className="font-mono tabular-nums">
              {report.quorum_signature_count != null
                ? `${report.quorum_signature_count} verified signature(s) · Required threshold: ${cert?.threshold || 3} of 4`
                : "No verified quorum certificate (threshold 3 of 4)"}
            </span>
          </KeyValueRow>
          <KeyValueRow label="Signing Validators">
            {validatorIds.length > 0 ? (
              <div className="flex flex-wrap gap-2">
                {validatorIds.map((vid) => (
                  <StatusBadge
                    key={vid}
                    variant="verified"
                    label={`${vid} · ML-DSA-65 verified`}
                  />
                ))}
              </div>
            ) : (
              <span className="font-mono text-[#929A94]">None verified</span>
            )}
          </KeyValueRow>
        </dl>
      </section>

      {/* Limitations & Interpretation */}
      <section
        aria-labelledby="limitations-heading"
        className="veritas-surface-border rounded-lg border border-[#B7791F]/30 bg-[#FDF6E7] p-5"
      >
        <div className="flex items-start gap-2.5">
          <ShieldAlert aria-hidden="true" className="mt-0.5 h-5 w-5 shrink-0 text-[#B7791F]" />
          <div>
            <h3 id="limitations-heading" className="font-headline text-base font-medium text-[#B7791F]">
              Forensic Limitations &amp; Legal Interpretation Boundaries
            </h3>
            <p className="mt-2 rounded-md border border-[#B7791F]/25 bg-[#FFFFFF] p-3 text-sm leading-relaxed text-[#202824]">
              VERITAS verifies cryptographic evidence linking an extracted session watermark to a
              recipient-signed provenance event and a validator-approved ledger record. This does not
              independently establish physical custody, human identity, or malicious intent.
            </p>
            <ul className="mt-3 space-y-1.5 text-xs text-[#69736D]">
              {(report.limitations || []).map((item, idx) => (
                <li key={idx} className="flex items-start gap-2">
                  <Info aria-hidden="true" className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#B7791F]" />
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>
      </section>
    </div>
  );
}
