import { ArrowRight, Clock3, ShieldCheck } from "lucide-react";
import { Link } from "react-router";
import { StatusBadge } from "../common/StatusBadge.jsx";
import { EmptyState, ErrorBanner, LoadingState } from "../ui/States.jsx";
import { Panel } from "../ui/Panel.jsx";

function provenanceBadgeVariant(status) {
  if (status === "anchored") return "verified";
  if (status === "pending_ledger" || status === "proposed") return "pending";
  if (status === "rejected" || status === "ledger_error") return "error";
  return "neutral";
}

/**
 * Displays actual backend DECRYPTION_PROVENANCE records (no simulated feed entries).
 */
export function RecentActivityPanel({
  events = [],
  loading = false,
  error = null,
}) {
  return (
    <Panel
      title="Recent Decryption Provenance"
      subtitle="Live signed recipient events from GET /api/provenance"
      icon={Clock3}
      actions={
        <Link
          to="/audit-ledger"
          className="inline-flex items-center gap-1 text-xs font-medium text-sky-400 hover:text-sky-300"
        >
          <span>Ledger View</span>
          <ArrowRight aria-hidden="true" className="h-3.5 w-3.5" />
        </Link>
      }
      headingId="recent-activity-heading"
    >
      {loading ? (
        <LoadingState label="Fetching provenance events..." />
      ) : error ? (
        <ErrorBanner title="Provenance feed unavailable" message={error} />
      ) : events.length === 0 ? (
        <EmptyState
          icon={ShieldCheck}
          title="No Provenance Events Recorded"
          description="Events appear here once a recipient decrypts an offline .zip package on desktop and submits their ML-DSA-65 signed provenance receipt."
        />
      ) : (
        <ul className="space-y-2.5">
          {events.map((ev) => (
            <li
              key={ev.event_id}
              className="veritas-subpanel flex flex-wrap items-center justify-between gap-3 p-3.5"
            >
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-xs font-semibold text-[#eef2f7]">
                    WM {ev.watermark_id.slice(0, 12)}…
                  </span>
                  <span className="rounded border border-[#26344b] bg-[#0b101b] px-1.5 py-0.5 font-mono text-[10px] text-[#93a3ba]">
                    {ev.signature_algorithm}
                  </span>
                </div>
                <p className="mt-1 truncate font-mono text-[11px] text-[#93a3ba]">
                  Event {ev.event_id} · {ev.event_timestamp}
                </p>
              </div>
              <StatusBadge
                variant={provenanceBadgeVariant(ev.ledger_status)}
                label={
                  ev.anchored_block_height != null
                    ? `${ev.ledger_status} · #${ev.anchored_block_height}`
                    : ev.ledger_status
                }
              />
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}
