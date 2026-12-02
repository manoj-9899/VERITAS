import {
  ArrowRight,
  Filter,
  History,
  PlusCircle,
  RefreshCw,
  Search,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router";
import {
  ATTRIBUTION_STATUS_META,
  formatUtcDisplay,
  listInvestigations,
} from "../../api/investigationsApi.js";
import { StatusBadge } from "../../components/common/StatusBadge.jsx";
import { PageHeader } from "../../components/ui/PageHeader.jsx";
import { Panel } from "../../components/ui/Panel.jsx";
import { EmptyState, ErrorBanner, LoadingState } from "../../components/ui/States.jsx";

function statusClasses(status) {
  const tone = ATTRIBUTION_STATUS_META[status]?.tone || "error";
  if (tone === "verified") return "border-emerald-500/35 bg-emerald-500/10 text-emerald-300";
  if (tone === "warning") return "border-amber-500/35 bg-amber-500/10 text-amber-300";
  return "border-rose-500/35 bg-rose-500/10 text-rose-300";
}

/**
 * Authoritative metadata-only investigation history fetched from backend SQLite storage.
 * Recipient identities are never exposed unless backend returned verified attribution.
 */
export function InvestigationHistoryPage() {
  const [page, setPage] = useState(1);
  const [statusFilter, setStatusFilter] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [state, setState] = useState({ loading: true, error: null, data: null });

  const load = useCallback(async () => {
    setState((prev) => ({ ...prev, loading: true, error: null }));
    try {
      const data = await listInvestigations({
        page,
        pageSize: 15,
        status: statusFilter,
      });
      setState({ loading: false, error: null, data });
    } catch (err) {
      setState({
        loading: false,
        error: err?.message || "Unable to fetch investigation history.",
        data: null,
      });
    }
  }, [page, statusFilter]);

  useEffect(() => {
    load();
  }, [load]);

  const totalPages = state.data
    ? Math.max(1, Math.ceil(state.data.total / state.data.page_size))
    : 1;

  const trimmedQuery = searchQuery.trim().toLowerCase();
  const visibleItems = (state.data?.items || []).filter((item) => {
    if (!trimmedQuery) return true;
    const fields = [
      item.report_id,
      item.watermark_id || "",
      item.recipient_id || "",
      item.event_id || "",
      item.overall_attribution_status,
    ];
    return fields.some((val) => val.toLowerCase().includes(trimmedQuery));
  });

  return (
    <div className="space-y-6">
      <PageHeader
        breadcrumbs={[
          { label: "Investigator Console", to: "/investigations" },
          { label: "History" },
        ]}
        title="Investigation History"
        description="Metadata-only forensic attribution reports stored on the VERITAS backend (no leaked PDF files retained)."
        actions={
          <>
            <button
              type="button"
              onClick={load}
              className="vt-action-btn inline-flex items-center gap-1.5 rounded-md border border-[#26344b] bg-[#101726] px-3 py-2 text-xs font-medium text-slate-200 hover:border-[#394b69]"
            >
              <RefreshCw
                aria-hidden="true"
                className={`h-3.5 w-3.5 text-sky-400 ${state.loading ? "animate-spin" : ""}`}
              />
              <span>Refresh</span>
            </button>

            <Link
              to="/investigations/new"
              className="vt-action-btn inline-flex items-center gap-1.5 rounded-md border border-sky-500/40 bg-[#0284c7] px-3.5 py-2 text-xs font-semibold text-white hover:bg-sky-500"
            >
              <PlusCircle aria-hidden="true" className="h-3.5 w-3.5" />
              <span>New Investigation</span>
            </Link>
          </>
        }
      />

      <Panel
        title="Recorded Investigations"
        subtitle={
          state.data ? `${state.data.total} total record(s) in database` : "Querying backend..."
        }
        icon={History}
        headingId="history-table-heading"
      >
        <div className="mb-4 flex flex-wrap items-center gap-2.5">
          <div className="relative min-w-[14rem] flex-1">
            <Search
              aria-hidden="true"
              className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#93a3ba]"
            />
            <label htmlFor="history-search" className="sr-only">
              Filter loaded investigations by ID or watermark
            </label>
            <input
              id="history-search"
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter page by Report ID, Watermark ID, or Event ID..."
              className="w-full rounded-md border border-[#26344b] bg-[#060911] py-2 pl-8 pr-3 text-xs text-slate-100 placeholder:text-slate-500"
            />
          </div>

          <div className="flex items-center gap-2 rounded-md border border-[#26344b] bg-[#060911] px-3 py-2">
            <Filter aria-hidden="true" className="h-3.5 w-3.5 text-[#93a3ba]" />
            <label htmlFor="status-filter" className="sr-only">
              Filter by attribution status
            </label>
            <select
              id="status-filter"
              value={statusFilter}
              onChange={(e) => {
                setPage(1);
                setStatusFilter(e.target.value);
              }}
              className="bg-transparent text-xs text-slate-200 focus:outline-none"
            >
              <option value="" className="bg-[#0b101b]">
                All Attribution Statuses
              </option>
              {Object.keys(ATTRIBUTION_STATUS_META).map((code) => (
                <option key={code} value={code} className="bg-[#0b101b]">
                  {code}
                </option>
              ))}
            </select>
          </div>
        </div>

        {state.loading && !state.data ? (
          <LoadingState label="Loading investigation reports..." />
        ) : state.error ? (
          <ErrorBanner
            title="Unable to Load Investigation History"
            message={state.error}
            onRetry={load}
          />
        ) : visibleItems.length === 0 ? (
          <EmptyState
            icon={History}
            title="No matching investigation reports found"
            description="Run a forensic attribution investigation or clear the active search/status filters."
          />
        ) : (
          <div className="space-y-4">
            <div className="overflow-x-auto">
              <table className="w-full min-w-[760px] border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-[#1c2638] text-[11px] uppercase tracking-wider text-[#93a3ba]">
                    <th className="py-2.5 pr-4 font-semibold">Created (UTC)</th>
                    <th className="py-2.5 pr-4 font-semibold">Classification</th>
                    <th className="py-2.5 pr-4 font-semibold">Attribution Status</th>
                    <th className="py-2.5 pr-4 font-semibold">Report / Watermark ID</th>
                    <th className="py-2.5 pr-4 font-semibold">Recipient / Block</th>
                    <th className="py-2.5 text-right font-semibold">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1c2638]">
                  {visibleItems.map((item) => {
                    const isVerified =
                      item.overall_attribution_status === "ATTRIBUTION_VERIFIED";
                    return (
                      <tr key={item.report_id} className="hover:bg-[#101726]/70">
                        <td className="py-3 pr-4 font-mono text-[11px] text-slate-300 tabular-nums">
                          {formatUtcDisplay(item.created_at)}
                        </td>
                        <td className="py-3 pr-4">
                          <StatusBadge
                            variant={isVerified ? "verified" : "warning"}
                            label={isVerified ? "Verified" : "Unverified"}
                          />
                        </td>
                        <td className="py-3 pr-4">
                          <span
                            className={`inline-block rounded border px-2 py-0.5 font-mono text-[11px] font-medium ${statusClasses(
                              item.overall_attribution_status
                            )}`}
                          >
                            {item.overall_attribution_status}
                          </span>
                        </td>
                        <td className="py-3 pr-4 font-mono text-[11px]">
                          <p className="text-slate-200">{item.report_id.slice(0, 12)}…</p>
                          <p className="mt-0.5 text-[#93a3ba]">
                            {item.watermark_id ? `WM ${item.watermark_id.slice(0, 16)}…` : "No watermark"}
                          </p>
                        </td>
                        <td className="py-3 pr-4 font-mono text-[11px] text-slate-300">
                          <p>
                            {isVerified && item.recipient_id
                              ? `${item.recipient_id.slice(0, 12)}…`
                              : "Withheld"}
                          </p>
                          <p className="mt-0.5 text-[#93a3ba]">
                            {item.block_height != null ? `Block #${item.block_height}` : "Not anchored"}
                          </p>
                        </td>
                        <td className="py-3 text-right">
                          <Link
                            to={`/investigations/reports/${item.report_id}`}
                            className="vt-action-btn inline-flex items-center gap-1 rounded-md border border-[#26344b] bg-[#101726] px-2.5 py-1.5 text-[11px] font-medium text-sky-300 hover:border-sky-500/40"
                          >
                            <span>Inspect</span>
                            <ArrowRight aria-hidden="true" className="h-3 w-3" />
                          </Link>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[#1c2638] pt-3 text-xs text-[#93a3ba]">
              <span className="tabular-nums">
                Showing page {state.data.page} of {totalPages} ({state.data.total} total reports)
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={page <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  className="rounded-md border border-[#26344b] bg-[#101726] px-3 py-1 text-slate-200 disabled:opacity-40"
                >
                  Previous
                </button>
                <button
                  type="button"
                  disabled={page >= totalPages}
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                  className="rounded-md border border-[#26344b] bg-[#101726] px-3 py-1 text-slate-200 disabled:opacity-40"
                >
                  Next
                </button>
              </div>
            </div>
          </div>
        )}
      </Panel>
    </div>
  );
}
