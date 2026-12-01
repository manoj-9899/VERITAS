import { ArrowRight, Filter, History, PlusCircle, RefreshCw } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router";
import {
  ATTRIBUTION_STATUS_META,
  formatUtcDisplay,
  listInvestigations,
} from "../../api/investigationsApi.js";

function statusClasses(status) {
  const tone = ATTRIBUTION_STATUS_META[status]?.tone || "error";
  if (tone === "verified") return "border-emerald-500/30 bg-emerald-500/10 text-emerald-300";
  if (tone === "warning") return "border-amber-500/30 bg-amber-500/10 text-amber-300";
  return "border-rose-500/30 bg-rose-500/10 text-rose-300";
}

/**
 * Authoritative metadata-only investigation history fetched from backend SQLite storage.
 */
export function InvestigationHistoryPage() {
  const [page, setPage] = useState(1);
  const [statusFilter, setStatusFilter] = useState("");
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

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100">
            Investigation History
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Metadata-only forensic attribution reports stored on the VERITAS backend (no leaked PDF
            files retained).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div className="flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5">
            <Filter aria-hidden="true" className="h-3.5 w-3.5 text-slate-400" />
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
              <option value="" className="bg-slate-900">
                All Attribution Statuses
              </option>
              {Object.keys(ATTRIBUTION_STATUS_META).map((code) => (
                <option key={code} value={code} className="bg-slate-900">
                  {code}
                </option>
              ))}
            </select>
          </div>

          <button
            type="button"
            onClick={load}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-slate-600 hover:bg-slate-800"
          >
            <RefreshCw
              aria-hidden="true"
              className={`h-3.5 w-3.5 ${state.loading ? "animate-spin text-sky-400" : ""}`}
            />
            <span>Refresh</span>
          </button>

          <Link
            to="/investigations/new"
            className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/40 bg-sky-500/15 px-3.5 py-1.5 text-xs font-medium text-sky-200 hover:bg-sky-500/25"
          >
            <PlusCircle aria-hidden="true" className="h-3.5 w-3.5" />
            <span>New Investigation</span>
          </Link>
        </div>
      </div>

      <section className="veritas-surface-border rounded-xl border border-slate-800 bg-[#0c1220] p-5">
        {state.loading && !state.data ? (
          <p className="text-sm text-slate-400">Loading investigation reports...</p>
        ) : state.error ? (
          <div role="alert" className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-4 text-xs text-rose-200">
            <p className="font-semibold">Unable to Load Investigation History</p>
            <p className="mt-1">{state.error}</p>
          </div>
        ) : state.data.items.length === 0 ? (
          <div className="flex flex-col items-center py-8 text-center">
            <History aria-hidden="true" className="h-8 w-8 text-slate-500" />
            <p className="mt-3 text-sm font-medium text-slate-200">
              No matching investigation reports found
            </p>
            <p className="mt-1 text-xs text-slate-400">
              Run a forensic attribution investigation or clear the status filter.
            </p>
          </div>
        ) : (
          <div className="space-y-4">
            <div className="overflow-x-auto">
              <table className="w-full min-w-[780px] border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                    <th className="py-2.5 pr-4">Created (UTC)</th>
                    <th className="py-2.5 pr-4">Status</th>
                    <th className="py-2.5 pr-4">Report ID</th>
                    <th className="py-2.5 pr-4">Watermark ID</th>
                    <th className="py-2.5 pr-4">Verified Recipient</th>
                    <th className="py-2.5 pr-4">Event / Block</th>
                    <th className="py-2.5 pr-4">Report SHA-256</th>
                    <th className="py-2.5 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {state.data.items.map((item) => (
                    <tr key={item.report_id} className="hover:bg-slate-900/50">
                      <td className="py-3 pr-4 font-mono text-slate-300">
                        {formatUtcDisplay(item.created_at)}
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
                      <td className="py-3 pr-4 font-mono text-slate-200">
                        {item.report_id.slice(0, 12)}…
                      </td>
                      <td className="py-3 pr-4 font-mono text-slate-300">
                        {item.watermark_id || "—"}
                      </td>
                      <td className="py-3 pr-4 font-mono text-slate-200">
                        {item.recipient_id ? item.recipient_id.slice(0, 12) + "…" : "Unverified"}
                      </td>
                      <td className="py-3 pr-4 font-mono text-slate-300">
                        {item.event_id ? `${item.event_id.slice(0, 8)}…` : "—"}
                        {item.block_height != null ? ` / #${item.block_height}` : ""}
                      </td>
                      <td className="py-3 pr-4 font-mono text-slate-400">
                        {item.report_hash.slice(0, 14)}…
                      </td>
                      <td className="py-3 text-right">
                        <Link
                          to={`/investigations/reports/${item.report_id}`}
                          className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-sky-300 hover:border-sky-500/40"
                        >
                          <span>Inspect</span>
                          <ArrowRight aria-hidden="true" className="h-3 w-3" />
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-800/80 pt-3 text-xs text-slate-400">
              <span>
                Showing page {state.data.page} of {totalPages} ({state.data.total} total reports)
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={page <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  className="rounded border border-slate-700 bg-slate-900 px-3 py-1 text-slate-200 disabled:opacity-40"
                >
                  Previous
                </button>
                <button
                  type="button"
                  disabled={page >= totalPages}
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                  className="rounded border border-slate-700 bg-slate-900 px-3 py-1 text-slate-200 disabled:opacity-40"
                >
                  Next
                </button>
              </div>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
