import { AlertTriangle, CheckCircle2, HelpCircle, XCircle } from "lucide-react";

const CATEGORY_LABELS = {
  observed: {
    text: "Observed",
    classes: "border-sky-500/35 bg-sky-500/10 text-sky-300",
  },
  cryptographically_verified: {
    text: "Cryptographically Verified",
    classes: "border-emerald-500/35 bg-emerald-500/10 text-emerald-300",
  },
  assumption_boundary: {
    text: "Unresolved / Boundary",
    classes: "border-amber-500/35 bg-amber-500/10 text-amber-300",
  },
};

function findCheck(evidenceChecks, stepNames) {
  for (const name of stepNames) {
    const hit = (evidenceChecks || []).find((item) => item.step === name);
    if (hit) return hit;
  }
  return null;
}

/**
 * 7-stage visual cryptographic evidence chain driven strictly by backend evidence_checks.
 */
export function EvidenceChainTimeline({ report }) {
  const checks = report.evidence_checks || [];

  const wmCheck = findCheck(checks, ["watermark_extraction"]);
  const matchCheck = findCheck(checks, ["provenance_lookup"]);
  const sigCheck = findCheck(checks, [
    "recipient_signature_verification",
    "provenance_canonical_validation",
    "provenance_payload_consistency",
  ]);
  const inclusionCheck = findCheck(checks, [
    "ledger_event_inclusion",
    "ledger_block_presence",
    "ledger_event_hash_commitment",
    "ledger_snapshot_registry_check",
    "ledger_inclusion",
  ]);
  const quorumCheck = findCheck(checks, [
    "ledger_quorum_certificate",
    "ledger_chain_verification",
    "ledger_cluster_chain_verification",
    "ledger_quorum_reachability",
    "ledger_block_retrieval",
    "ledger_consensus_consistency",
    "ledger_independent_chain_audit",
    "ledger_genesis",
  ]);

  const stages = [
    {
      index: 1,
      title: "Leaked PDF Intake",
      status: "OBSERVED",
      passed: true,
      category: "observed",
      identifier: report.uploaded_file_sha256,
      detail: `In-memory PDF validated (${report.uploaded_file_size_bytes} bytes); SHA-256 recorded without retaining document bytes.`,
    },
    {
      index: 2,
      title: "Session Watermark Extraction",
      status: wmCheck?.status || report.extraction_status,
      passed: wmCheck ? wmCheck.passed : false,
      category: wmCheck?.category || "observed",
      identifier: report.watermark_id || "No valid ID extracted",
      detail: wmCheck?.detail || "Watermark extraction status recorded.",
    },
    {
      index: 3,
      title: "Signed Provenance Event Lookup",
      status:
        matchCheck?.status ||
        (report.event_id ? "MATCHED" : "NOT_EVALUATED"),
      passed: Boolean(report.event_id) && matchCheck?.status !== "AMBIGUOUS",
      category: matchCheck?.category || (report.event_id ? "observed" : "assumption_boundary"),
      identifier: report.event_id || "No matched event",
      detail:
        matchCheck?.detail ||
        (report.event_id
          ? `Matched canonical provenance event ${report.event_id}.`
          : "Provenance lookup not reached or returned zero matches."),
    },
    {
      index: 4,
      title: "Recipient ML-DSA-65 Signature Verification",
      status: sigCheck?.status || report.provenance_signature_status,
      passed: Boolean(sigCheck?.passed),
      category: sigCheck?.category || "cryptographically_verified",
      identifier: report.recipient_key_fingerprint || "Not verified",
      detail:
        sigCheck?.detail ||
        "Recipient signature verification could not be completed.",
    },
    {
      index: 5,
      title: "Ledger Block Inclusion",
      status: inclusionCheck?.status || report.ledger_inclusion_status,
      passed: Boolean(inclusionCheck?.passed),
      category: inclusionCheck?.category || "cryptographically_verified",
      identifier:
        report.block_height != null && report.block_hash
          ? `Height #${report.block_height} (${report.block_hash.slice(0, 16)}...)`
          : report.block_height != null
            ? `Height #${report.block_height}`
            : "Not anchored",
      detail:
        inclusionCheck?.detail ||
        "Event inclusion in a committed block could not be verified.",
    },
    {
      index: 6,
      title: "3-of-4 Validator Quorum & Chain Audit",
      status: quorumCheck?.status || report.chain_verification_status,
      passed: Boolean(quorumCheck?.passed),
      category: quorumCheck?.category || "cryptographically_verified",
      identifier:
        report.quorum_signature_count != null
          ? `${report.quorum_signature_count} of 4 valid signatures`
          : "Threshold not verified",
      detail:
        quorumCheck?.detail ||
        "3-of-4 validator certificate and full hash chain audit did not run or failed.",
    },
    {
      index: 7,
      title: "Final Attribution Decision",
      status: report.overall_attribution_status,
      passed: report.overall_attribution_status === "ATTRIBUTION_VERIFIED",
      category:
        report.overall_attribution_status === "ATTRIBUTION_VERIFIED"
          ? "cryptographically_verified"
          : "assumption_boundary",
      identifier: report.report_hash,
      detail: report.summary,
    },
  ];

  return (
    <section
      aria-labelledby="evidence-chain-heading"
      className="veritas-panel veritas-surface-border p-5"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1c2638] pb-3.5">
        <div>
          <h3 id="evidence-chain-heading" className="text-[15px] font-semibold text-[#eef2f7]">
            Cryptographic Evidence Chain
          </h3>
          <p className="mt-0.5 text-xs text-[#93a3ba]">
            Separates observed telemetry, cryptographically verified proofs, and unresolved boundaries.
          </p>
        </div>
      </div>

      <ol className="mt-4 space-y-2.5">
        {stages.map((stage) => {
          const isUnavailable =
            stage.status === "UNAVAILABLE" ||
            stage.status === "NOT_ANCHORED" ||
            stage.status === "NOT_CHECKED" ||
            stage.status === "NOT_EVALUATED" ||
            stage.status === "NOT_FOUND";

          const catBadge =
            CATEGORY_LABELS[stage.category] || CATEGORY_LABELS.observed;

          let StateIcon = CheckCircle2;
          let iconClass = "text-emerald-400";
          let borderClass = "border-[#1c2638] border-l-emerald-500/70";
          if (!stage.passed) {
            if (isUnavailable) {
              StateIcon = stage.status === "NOT_EVALUATED" ? HelpCircle : AlertTriangle;
              iconClass = "text-amber-400";
              borderClass = "border-[#1c2638] border-l-amber-500/70";
            } else {
              StateIcon = XCircle;
              iconClass = "text-rose-400";
              borderClass = "border-[#1c2638] border-l-rose-500/80";
            }
          }

          return (
            <li
              key={stage.index}
              className={`rounded-lg border border-l-4 ${borderClass} bg-[#060911]/85 p-3.5`}
            >
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="flex items-start gap-2.5">
                  <StateIcon aria-hidden="true" className={`mt-0.5 h-4 w-4 shrink-0 ${iconClass}`} />
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-[#eef2f7] tabular-nums">
                      {stage.index}. {stage.title}
                    </p>
                    <p className="mt-1 text-xs text-slate-300">{stage.detail}</p>
                    <p className="mt-1.5 break-all font-mono text-[11px] text-[#93a3ba]">
                      Ref: {stage.identifier}
                    </p>
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <span
                    className={`rounded-md border px-2 py-0.5 text-[11px] font-medium ${catBadge.classes}`}
                  >
                    {catBadge.text}
                  </span>
                  <span className="rounded-md border border-[#26344b] bg-[#101726] px-2 py-0.5 font-mono text-[11px] text-slate-200">
                    {stage.status}
                  </span>
                </div>
              </div>
            </li>
          );
        })}
      </ol>
    </section>
  );
}
