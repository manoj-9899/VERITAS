import { ArrowRight, Clock3, Fingerprint, ShieldCheck } from "lucide-react";
import { Link } from "react-router";
import { StatusBadge } from "../common/StatusBadge.jsx";
import { DataTable } from "../ui/DataTable.jsx";
import { Panel } from "../ui/Panel.jsx";
import { EmptyState, ErrorBanner, LoadingState } from "../ui/States.jsx";

function provenanceBadgeVariant(status) {
  if (status === "anchored") return "verified";
  if (status === "pending_ledger" || status === "proposed") return "pending";
  if (status === "rejected" || status === "ledger_error") return "error";
  return "neutral";
}

function formatActivityStatus(ev) {
  if (ev.ledger_status === "anchored" && ev.anchored_block_height != null) {
    return `Anchored #${ev.anchored_block_height}`;
  }
  if (ev.ledger_status === "pending_ledger") return "Pending Ledger";
  if (ev.ledger_status === "proposed") return "Proposed";
  return ev.ledger_status;
}

function formatTimestamp(ts) {
  if (!ts) return "—";
  return ts.replace("T", " ").replace(/\.\d+Z$/, " UTC").replace(/Z$/, " UTC");
}

/**
 * Clean chronological activity table driven strictly by actual backend DECRYPTION_PROVENANCE records.
 */
export function RecentActivityPanel({
  events = [],
  loading = false,
  error = null,
}) {
  return (
    <Panel
      title="Recent Activity"
      subtitle="Chronological provenance receipts and ledger anchors"
      actions={
        <Link
          to="/audit-ledger"
          className="inline-flex items-center gap-1 text-xs font-medium text-[#347A6A] transition-colors hover:text-[#286454]"
        >
          <span>View Audit Ledger →</span>
        </Link>
      }
      headingId="recent-activity-heading"
      noPadding
    >
      {loading ? (
        <div className="p-5">
          <LoadingState label="Loading chronological provenance activity..." />
        </div>
      ) : error ? (
        <div className="p-5">
          <ErrorBanner title="Activity log unavailable" message={error} />
        </div>
      ) : events.length === 0 ? (
        <div className="p-5">
          <EmptyState
            icon={ShieldCheck}
            title="No Recent Activity Recorded"
            description="Provenance receipts appear here once a recipient decrypts an offline .zip package on desktop and submits their ML-DSA-65 signature."
          />
        </div>
      ) : (
        <DataTable
          minWidthClass="min-w-[680px]"
          columns={[
            { key: "type", label: "Activity Type" },
            { key: "desc", label: "Description & Provenance" },
            { key: "ts", label: "Timestamp" },
            { key: "status", label: "Status", align: "right" },
          ]}
        >
          {events.map((ev) => (
            <tr key={ev.event_id} className="transition-colors hover:bg-[#F7F6F2]">
              <td className="px-5 py-3.5">
                <span className="inline-flex items-center gap-2 font-medium text-[#202824]">
                  {ev.ledger_status === "anchored" ? (
                    <ShieldCheck aria-hidden="true" className="h-4 w-4 shrink-0 text-[#69736D]" />
                  ) : ev.ledger_status === "pending_ledger" ? (
                    <Clock3 aria-hidden="true" className="h-4 w-4 shrink-0 text-[#69736D]" />
                  ) : (
                    <Fingerprint aria-hidden="true" className="h-4 w-4 shrink-0 text-[#69736D]" />
                  )}
                  <span>Provenance Receipt</span>
                </span>
              </td>
              <td className="max-w-md px-5 py-3.5 font-mono text-xs text-[#69736D]">
                <span className="block truncate">
                  WM {ev.watermark_id.slice(0, 12)}… · {ev.signature_algorithm} · Event{" "}
                  {ev.event_id.slice(0, 8)}…
                </span>
              </td>
              <td className="whitespace-nowrap px-5 py-3.5 font-mono text-xs text-[#929A94] tabular-nums">
                {formatTimestamp(ev.event_timestamp)}
              </td>
              <td className="px-5 py-3.5 text-right">
                <StatusBadge
                  variant={provenanceBadgeVariant(ev.ledger_status)}
                  label={formatActivityStatus(ev)}
                />
              </td>
            </tr>
          ))}
        </DataTable>
      )}
    </Panel>
  );
}
