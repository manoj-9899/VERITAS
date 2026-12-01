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
import { AttributionStatusBanner } from "./AttributionStatusBanner.jsx";
import { CopyableHash } from "./CopyableHash.jsx";
import { EvidenceChainTimeline } from "./EvidenceChainTimeline.jsx";

function DetailRow({ label, children }) {
  return (
    <div className="grid gap-1 border-b border-slate-800/70 py-2.5 last:border-b-0 sm:grid-cols-[13rem_1fr] sm:items-start sm:gap-4">
      <dt className="text-xs font-medium text-slate-400">{label}</dt>
      <dd className="min-w-0 text-xs text-slate-200">{children}</dd>
    </div>
  );
}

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

  const ledgerConditionLabel = (() => {
    if (
      report.ledger_inclusion_status === "VERIFIED" &&
      report.chain_verification_status === "VERIFIED"
    ) {
      return {
        text: "Fully Verified Ledger Inclusion",
        classes: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
      };
    }
    if (report.ledger_inclusion_status === "UNAVAILABLE") {
      return {
        text: "Temporarily Unavailable Validator Quorum",
        classes: "border-amber-500/30 bg-amber-500/10 text-amber-300",
      };
    }
    if (
      report.ledger_inclusion_status === "NOT_ANCHORED" ||
      report.ledger_inclusion_status === "NOT_CHECKED"
    ) {
      return {
        text: "Incomplete / Pending Verification",
        classes: "border-amber-500/30 bg-amber-500/10 text-amber-300",
      };
    }
    return {
      text: "Invalid Proof / Integrity Failure",
      classes: "border-rose-500/30 bg-rose-500/10 text-rose-300",
    };
  })();

  return (
    <div className="space-y-6">
      <AttributionStatusBanner report={report} />

      {/* Export & Canonical Report Integrity Bar */}
      <section
        aria-labelledby="report-integrity-heading"
        className="veritas-surface-border rounded-xl border border-slate-800 bg-[#0c1220] p-5"
      >
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <FileCheck2 aria-hidden="true" className="h-4 w-4 text-sky-400" />
              <h3 id="report-integrity-heading" className="text-sm font-semibold text-slate-100">
                Report Metadata &amp; Integrity SHA-256
              </h3>
              {evidenceData?.report_hash_valid === true && (
                <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
                  Backend Hash Verified
                </span>
              )}
              {evidenceData?.report_hash_valid === false && (
                <span className="rounded-full border border-rose-500/40 bg-rose-500/10 px-2 py-0.5 text-[11px] font-medium text-rose-300">
                  Hash Mismatch Detected
                </span>
              )}
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Integrity digest detects post-generation modifications to this report. It is an integrity check,{" "}
              <strong className="text-slate-200">not</strong> a validator or third-party digital signature.
            </p>
            <div className="mt-3 space-y-2">
              <div className="flex flex-wrap items-center gap-3 text-xs text-slate-300">
                <span>
                  Report ID: <code className="font-mono text-slate-100">{report.report_id}</code>
                </span>
                <span>
                  Generated (Investigator UTC Clock):{" "}
                  <code className="font-mono text-slate-100">{formatUtcDisplay(report.created_at)}</code>
                </span>
                <span>
                  PDF Size: <code className="font-mono text-slate-100">{formatBytes(report.uploaded_file_size_bytes)}</code>
                </span>
              </div>
              <div>
                <p className="mb-1 text-[11px] uppercase tracking-wider text-slate-400">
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
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-100 transition-colors hover:border-sky-500/40 hover:bg-slate-800"
            >
              <Download aria-hidden="true" className="h-3.5 w-3.5 text-sky-400" />
              <span>Download JSON</span>
            </button>
            <a
              href={getInvestigationPdfExportUrl(report.report_id)}
              download={`veritas_attribution_${report.report_id}.pdf`}
              className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/40 bg-sky-500/15 px-3.5 py-2 text-xs font-medium text-sky-200 transition-colors hover:bg-sky-500/25"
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
          className="veritas-surface-border rounded-xl border border-slate-800 bg-[#0c1220] p-5"
        >
          <div className="flex items-center gap-2 border-b border-slate-800/80 pb-3">
            <Fingerprint aria-hidden="true" className="h-4 w-4 text-sky-400" />
            <h3 id="watermark-details-heading" className="text-base font-semibold text-slate-100">
              Watermark Details
            </h3>
          </div>
          <p className="mt-3 rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 text-xs text-slate-300">
            Notice: An unkeyed session watermark is an extraction identifier used for provenance lookup—it is{" "}
            <strong className="text-slate-100">not</strong> a cryptographic identity proof.
          </p>
          <dl className="mt-3">
            <DetailRow label="Extraction Status">
              <span className="font-mono font-semibold text-slate-100">{report.extraction_status}</span>
            </DetailRow>
            <DetailRow label="Watermark ID">
              <CopyableHash value={report.watermark_id} label="watermark ID" emptyText="Not extracted" />
            </DetailRow>
            <DetailRow label="Payload Version">
              <span className="font-mono">
                {report.watermark_version != null ? `v${report.watermark_version}` : "—"}
              </span>
            </DetailRow>
            <DetailRow label="Confidence / Agreement">
              <span className="font-mono">
                {report.extraction_confidence != null
                  ? `${(report.extraction_confidence * 100).toFixed(2)}% confidence · `
                  : "— "}
                {report.bit_agreement_ratio != null
                  ? `${(report.bit_agreement_ratio * 100).toFixed(2)}% bit agreement`
                  : ""}
              </span>
            </DetailRow>
            <DetailRow label="ECC / Pages">
              <span className="font-mono">
                {report.ecc_corrected_bits != null ? `${report.ecc_corrected_bits} bits corrected` : "—"}
                {report.pages_analyzed != null ? ` · ${report.pages_analyzed} pages analyzed` : ""}
              </span>
            </DetailRow>
            <DetailRow label="Authentication Status">
              <span className="font-mono text-slate-300">
                Unkeyed v2/v1 identifier (lookup only)
              </span>
            </DetailRow>
          </dl>
        </section>

        {/* Provenance Details */}
        <section
          aria-labelledby="provenance-details-heading"
          className="veritas-surface-border rounded-xl border border-slate-800 bg-[#0c1220] p-5"
        >
          <div className="flex items-center gap-2 border-b border-slate-800/80 pb-3">
            <ShieldCheck aria-hidden="true" className="h-4 w-4 text-sky-400" />
            <h3 id="provenance-details-heading" className="text-base font-semibold text-slate-100">
              Provenance &amp; Signature Details
            </h3>
          </div>
          <dl className="mt-3">
            <DetailRow label="Signature Verification">
              <span
                className={`inline-block rounded border px-2 py-0.5 font-mono text-xs font-medium ${
                  report.provenance_signature_status === "VERIFIED"
                    ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                    : report.provenance_signature_status === "INVALID"
                      ? "border-rose-500/30 bg-rose-500/10 text-rose-300"
                      : "border-amber-500/30 bg-amber-500/10 text-amber-300"
                }`}
              >
                {report.provenance_signature_status} ({prov?.signature_algorithm || "ML-DSA-65"})
              </span>
            </DetailRow>
            <DetailRow label="Event ID">
              <CopyableHash value={report.event_id} label="provenance event ID" emptyText="Not matched" />
            </DetailRow>
            <DetailRow label="Document ID">
              <CopyableHash value={report.document_id} label="document ID" emptyText="Unverified" />
            </DetailRow>
            <DetailRow label="Recipient ID">
              {isVerified || report.provenance_signature_status === "VERIFIED" ? (
                <CopyableHash value={report.recipient_id} label="recipient ID" emptyText="Unverified" />
              ) : (
                <span className="font-mono text-slate-400">Withheld (signature not verified)</span>
              )}
            </DetailRow>
            <DetailRow label="Session ID">
              <CopyableHash value={report.session_id} label="session ID" emptyText="Unverified" />
            </DetailRow>
            <DetailRow label="Recipient Key Fingerprint">
              <CopyableHash
                value={report.recipient_key_fingerprint}
                label="ML-DSA-65 fingerprint"
                emptyText="Unverified"
              />
            </DetailRow>
            <DetailRow label="Original PDF SHA-256">
              <CopyableHash value={report.original_sha256} label="original SHA-256" />
            </DetailRow>
            <DetailRow label="Watermarked PDF SHA-256">
              <CopyableHash value={report.watermarked_sha256} label="watermarked SHA-256" />
            </DetailRow>
            <DetailRow label="Event Timestamp">
              <div>
                <span className="font-mono">{formatUtcDisplay(report.provenance_event_timestamp)}</span>
                <p className="mt-0.5 text-[11px] text-slate-400">
                  Device-reported local UTC clock at decryption; not an externally trusted timestamp.
                </p>
              </div>
            </DetailRow>
          </dl>
        </section>
      </div>

      {/* Ledger Proof */}
      <section
        aria-labelledby="ledger-proof-heading"
        className="veritas-surface-border rounded-xl border border-slate-800 bg-[#0c1220] p-5"
      >
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 pb-3">
          <div className="flex items-center gap-2">
            <Layers aria-hidden="true" className="h-4 w-4 text-sky-400" />
            <h3 id="ledger-proof-heading" className="text-base font-semibold text-slate-100">
              Replicated Ledger Proof &amp; 3-of-4 Validator Quorum
            </h3>
          </div>
          <span
            className={`rounded-full border px-2.5 py-0.5 text-xs font-medium ${ledgerConditionLabel.classes}`}
          >
            {ledgerConditionLabel.text}
          </span>
        </div>

        <dl className="mt-3">
          <DetailRow label="Chain ID">
            <span className="font-mono">{cert?.chain_id || "veritas-provenance-ledger-v1"}</span>
          </DetailRow>
          <DetailRow label="Inclusion / Chain Status">
            <span className="font-mono">
              Inclusion: {report.ledger_inclusion_status} · Chain Audit: {report.chain_verification_status}
            </span>
          </DetailRow>
          <DetailRow label="Block Height">
            <span className="font-mono">
              {report.block_height != null ? `#${report.block_height}` : "Not anchored"}
            </span>
          </DetailRow>
          <DetailRow label="Block Hash">
            <CopyableHash value={report.block_hash} label="block hash" emptyText="Not anchored" />
          </DetailRow>
          <DetailRow label="Previous Block Hash">
            <CopyableHash
              value={cert?.previous_block_hash}
              label="previous block hash"
              emptyText="Unavailable"
            />
          </DetailRow>
          <DetailRow label="Merkle Root">
            <CopyableHash value={report.merkle_root || cert?.merkle_root} label="merkle root" emptyText="Unavailable" />
          </DetailRow>
          <DetailRow label="Quorum Signatures">
            <span className="font-mono">
              {report.quorum_signature_count != null
                ? `${report.quorum_signature_count} verified signature(s) · Required threshold: ${cert?.threshold || 3} of 4`
                : "No verified quorum certificate (threshold 3 of 4)"}
            </span>
          </DetailRow>
          <DetailRow label="Signing Validators">
            {validatorIds.length > 0 ? (
              <div className="flex flex-wrap gap-2">
                {validatorIds.map((vid) => (
                  <span
                    key={vid}
                    className="inline-flex items-center gap-1 rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] text-emerald-200"
                  >
                    {vid} · ML-DSA-65 verified
                  </span>
                ))}
              </div>
            ) : (
              <span className="font-mono text-slate-400">None verified</span>
            )}
          </DetailRow>
        </dl>
      </section>

      {/* Limitations & Interpretation */}
      <section
        aria-labelledby="limitations-heading"
        className="veritas-surface-border rounded-xl border border-amber-500/30 bg-amber-500/5 p-5"
      >
        <div className="flex items-start gap-2.5">
          <ShieldAlert aria-hidden="true" className="mt-0.5 h-5 w-5 shrink-0 text-amber-400" />
          <div>
            <h3 id="limitations-heading" className="text-base font-semibold text-amber-200">
              Forensic Limitations &amp; Legal Interpretation Boundaries
            </h3>
            <p className="mt-2 rounded-lg border border-amber-500/30 bg-slate-950/80 p-3 text-sm text-slate-100">
              VERITAS verifies cryptographic evidence linking an extracted session watermark to a
              recipient-signed provenance event and a validator-approved ledger record. This does not
              independently establish physical custody, human identity, or malicious intent.
            </p>
            <ul className="mt-3 space-y-1.5 text-xs text-slate-300">
              {(report.limitations || []).map((item, idx) => (
                <li key={idx} className="flex items-start gap-2">
                  <Info aria-hidden="true" className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400/90" />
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
