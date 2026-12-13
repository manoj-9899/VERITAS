import { AlertTriangle, CheckCircle2, ShieldAlert } from "lucide-react";
import { ATTRIBUTION_STATUS_META } from "../../api/investigationsApi.js";
import { CopyableHash } from "./CopyableHash.jsx";

const TONE_CLASSES = {
  verified: {
    container: "border-[#27845B]/30 bg-[#EAF5EF]",
    badge: "border-[#27845B]/30 bg-[#FFFFFF] text-[#27845B]",
    title: "text-[#27845B]",
    Icon: CheckCircle2,
    iconColor: "text-[#27845B]",
  },
  warning: {
    container: "border-[#B7791F]/30 bg-[#FDF6E7]",
    badge: "border-[#B7791F]/30 bg-[#FFFFFF] text-[#B7791F]",
    title: "text-[#B7791F]",
    Icon: AlertTriangle,
    iconColor: "text-[#B7791F]",
  },
  error: {
    container: "border-[#C34D4D]/30 bg-[#FCEAEA]",
    badge: "border-[#C34D4D]/30 bg-[#FFFFFF] text-[#C34D4D]",
    title: "text-[#C34D4D]",
    Icon: ShieldAlert,
    iconColor: "text-[#C34D4D]",
  },
};

/**
 * Prominent verdict banner faithfully presenting the exact backend overall_attribution_status.
 * Never displays recipient attribution summary unless backend returned ATTRIBUTION_VERIFIED.
 */
export function AttributionStatusBanner({ report }) {
  const meta = ATTRIBUTION_STATUS_META[report.overall_attribution_status] || {
    tone: "error",
    label: report.overall_attribution_status,
    summaryLabel: "Verification did not complete cleanly.",
  };
  const style = TONE_CLASSES[meta.tone] || TONE_CLASSES.error;
  const Icon = style.Icon;
  const isVerified = report.overall_attribution_status === "ATTRIBUTION_VERIFIED";

  return (
    <section
      aria-labelledby="attribution-verdict-heading"
      className={`veritas-surface-border rounded-lg border p-5 ${style.container}`}
    >
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex items-start gap-3">
          <Icon aria-hidden="true" className={`mt-0.5 h-6 w-6 shrink-0 ${style.iconColor}`} />
          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <h2 id="attribution-verdict-heading" className={`font-headline text-xl font-medium ${style.title}`}>
                {meta.label}
              </h2>
              <span
                className={`rounded border px-2.5 py-0.5 font-mono text-xs font-medium ${style.badge}`}
              >
                {report.overall_attribution_status}
              </span>
            </div>
            <p className="mt-1.5 text-sm leading-relaxed text-[#202824]">{report.summary}</p>
            {!isVerified && (
              <p className="mt-1 text-xs text-[#69736D]">{meta.summaryLabel}</p>
            )}
          </div>
        </div>
      </div>

      {isVerified && (
        <div className="mt-4 grid gap-3 rounded-md border border-[#27845B]/25 bg-[#FFFFFF] p-4 sm:grid-cols-2 lg:grid-cols-3">
          <div>
            <p className="text-[11px] font-semibold uppercase tracking-wider text-[#27845B]">
              Verified Recipient ID
            </p>
            <div className="mt-1">
              <CopyableHash value={report.recipient_id} label="recipient ID" />
            </div>
          </div>
          <div>
            <p className="text-[11px] font-semibold uppercase tracking-wider text-[#27845B]">
              Verified Document ID
            </p>
            <div className="mt-1">
              <CopyableHash value={report.document_id} label="document ID" />
            </div>
          </div>
          <div>
            <p className="text-[11px] font-semibold uppercase tracking-wider text-[#27845B]">
              Session Watermark &amp; Ledger Block
            </p>
            <p className="mt-1 break-all font-mono text-xs text-[#202824] tabular-nums">
              {report.watermark_id} · Block #{report.block_height} ({report.quorum_signature_count}/4 sigs)
            </p>
          </div>
        </div>
      )}
    </section>
  );
}
