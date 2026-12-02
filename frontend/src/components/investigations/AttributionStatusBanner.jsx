import { AlertTriangle, CheckCircle2, ShieldAlert } from "lucide-react";
import { ATTRIBUTION_STATUS_META } from "../../api/investigationsApi.js";
import { CopyableHash } from "./CopyableHash.jsx";

const TONE_CLASSES = {
  verified: {
    container: "border-emerald-500/40 bg-emerald-500/10",
    badge: "border-emerald-500/50 bg-emerald-500/20 text-emerald-200",
    title: "text-emerald-200",
    Icon: CheckCircle2,
    iconColor: "text-emerald-400",
  },
  warning: {
    container: "border-amber-500/40 bg-amber-500/10",
    badge: "border-amber-500/50 bg-amber-500/20 text-amber-200",
    title: "text-amber-200",
    Icon: AlertTriangle,
    iconColor: "text-amber-400",
  },
  error: {
    container: "border-rose-500/40 bg-rose-500/10",
    badge: "border-rose-500/50 bg-rose-500/20 text-rose-200",
    title: "text-rose-200",
    Icon: ShieldAlert,
    iconColor: "text-rose-400",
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
      className={`veritas-surface-border rounded-xl border p-5 ${style.container}`}
    >
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex items-start gap-3">
          <Icon aria-hidden="true" className={`mt-0.5 h-6 w-6 shrink-0 ${style.iconColor}`} />
          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <h2 id="attribution-verdict-heading" className={`text-lg font-semibold ${style.title}`}>
                {meta.label}
              </h2>
              <span
                className={`rounded-md border px-2.5 py-0.5 font-mono text-xs font-semibold ${style.badge}`}
              >
                {report.overall_attribution_status}
              </span>
            </div>
            <p className="mt-1.5 text-sm leading-relaxed text-[#eef2f7]">{report.summary}</p>
            {!isVerified && (
              <p className="mt-1 text-xs text-slate-300/90">{meta.summaryLabel}</p>
            )}
          </div>
        </div>
      </div>

      {isVerified && (
        <div className="mt-4 grid gap-3 rounded-lg border border-emerald-500/30 bg-[#060911]/85 p-4 sm:grid-cols-2 lg:grid-cols-3">
          <div>
            <p className="text-[11px] font-medium uppercase tracking-wider text-emerald-300/90">
              Verified Recipient ID
            </p>
            <div className="mt-1">
              <CopyableHash value={report.recipient_id} label="recipient ID" />
            </div>
          </div>
          <div>
            <p className="text-[11px] font-medium uppercase tracking-wider text-emerald-300/90">
              Verified Document ID
            </p>
            <div className="mt-1">
              <CopyableHash value={report.document_id} label="document ID" />
            </div>
          </div>
          <div>
            <p className="text-[11px] font-medium uppercase tracking-wider text-emerald-300/90">
              Session Watermark &amp; Ledger Block
            </p>
            <p className="mt-1 break-all font-mono text-xs text-slate-100 tabular-nums">
              {report.watermark_id} · Block #{report.block_height} ({report.quorum_signature_count}/4 sigs)
            </p>
          </div>
        </div>
      )}
    </section>
  );
}
