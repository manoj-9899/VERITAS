import {
  ArrowRight,
  History,
  PlusCircle,
  RefreshCw,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router";
import {
  ATTRIBUTION_STATUS_META,
  formatUtcDisplay,
  listInvestigations,
} from "../../api/investigationsApi.js";
import { StatusBadge } from "../../components/common/StatusBadge.jsx";
import { DataTable } from "../../components/ui/DataTable.jsx";
import { PageHeader } from "../../components/ui/PageHeader.jsx";
import { PaginationControls } from "../../components/ui/PaginationControls.jsx";
import { Panel } from "../../components/ui/Panel.jsx";
import { SearchFilterBar } from "../../components/ui/SearchFilterBar.jsx";
import { EmptyState, ErrorBanner, LoadingState } from "../../components/ui/States.jsx";

function mapStatusVariant(status) {
  const tone = ATTRIBUTION_STATUS_META[status]?.tone || "error";
  if (tone === "verified") return "verified";
  if (tone === "warning") return "warning";
  return "error";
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

  const filterOptions = [
    { value: "", label: "All Attribution Statuses" },
    ...Object.keys(ATTRIBUTION_STATUS_META).map((code) => ({ value: code, label: code })),
  ];

  return (
    <div className="space-y-8">
      <PageHeader
        title="Investigation History"
        description="Metadata-only forensic attribution reports stored on the VERITAS backend (no leaked PDF files retained)."
        actions={
          <>
            <button
              type="button"
              onClick={load}
              className="vt-btn-secondary inline-flex items-center gap-1.5 px-3 py-2 text-xs"
            >
              <RefreshCw
                aria-hidden="true"
                className={`h-3.5 w-3.5 text-[#347A6A] ${state.loading ? "animate-spin" : ""}`}
              />
              <span>Refresh</span>
            </button>

            <Link
              to="/investigations/new"
              className="vt-btn-primary inline-flex items-center gap-1.5 px-3.5 py-2 text-xs"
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
        noPadding
      >
        <SearchFilterBar
          searchId="history-search"
          searchLabel="Filter loaded investigations by ID or watermark"
          searchValue={searchQuery}
          searchPlaceholder="Filter current page by Report ID, Watermark ID, or Event ID..."
          onSearchChange={setSearchQuery}
          filterId="status-filter"
          filterLabel="Filter by attribution status"
          filterValue={statusFilter}
          filterOptions={filterOptions}
          onFilterChange={(val) => {
            setPage(1);
            setStatusFilter(val);
          }}
        />

        {state.loading && !state.data ? (
          <div className="p-5">
            <LoadingState label="Loading investigation reports..." />
          </div>
        ) : state.error ? (
          <div className="p-5">
            <ErrorBanner
              title="Unable to Load Investigation History"
              message={state.error}
              onRetry={load}
            />
          </div>
        ) : visibleItems.length === 0 ? (
          <div className="p-5">
            <EmptyState
              icon={History}
              title="No matching investigation reports found"
              description="Run a forensic attribution investigation or clear the active search/status filters."
            />
          </div>
        ) : (
          <>
            <DataTable
              minWidthClass="min-w-[780px]"
              columns={[
                { key: "created", label: "Created (UTC)" },
                { key: "classification", label: "Classification" },
                { key: "status", label: "Attribution Status" },
                { key: "ids", label: "Report / Watermark ID" },
                { key: "recipient", label: "Recipient / Block" },
                { key: "action", label: "Action", align: "right" },
              ]}
            >
              {visibleItems.map((item) => {
                const isVerified =
                  item.overall_attribution_status === "ATTRIBUTION_VERIFIED";
                return (
                  <tr key={item.report_id} className="transition-colors hover:bg-[#F7F6F2]">
                    <td className="whitespace-nowrap px-5 py-3 font-mono text-[11px] text-[#69736D] tabular-nums">
                      {formatUtcDisplay(item.created_at)}
                    </td>
                    <td className="px-5 py-3">
                      <StatusBadge
                        variant={isVerified ? "verified" : "warning"}
                        label={isVerified ? "Verified" : "Unverified"}
                      />
                    </td>
                    <td className="px-5 py-3">
                      <StatusBadge
                        variant={mapStatusVariant(item.overall_attribution_status)}
                        label={item.overall_attribution_status}
                      />
                    </td>
                    <td className="px-5 py-3 font-mono text-[11px]">
                      <p className="text-[#202824]">{item.report_id.slice(0, 12)}…</p>
                      <p className="mt-0.5 text-[#69736D]">
                        {item.watermark_id ? `WM ${item.watermark_id.slice(0, 16)}…` : "No watermark"}
                      </p>
                    </td>
                    <td className="px-5 py-3 font-mono text-[11px] text-[#69736D]">
                      <p className={isVerified && item.recipient_id ? "text-[#202824]" : ""}>
                        {isVerified && item.recipient_id
                          ? `${item.recipient_id.slice(0, 12)}…`
                          : "Withheld"}
                      </p>
                      <p className="mt-0.5 text-[#929A94]">
                        {item.block_height != null ? `Block #${item.block_height}` : "Not anchored"}
                      </p>
                    </td>
                    <td className="px-5 py-3 text-right">
                      <Link
                        to={`/investigations/reports/${item.report_id}`}
                        className="vt-btn-secondary inline-flex items-center gap-1 px-2.5 py-1.5 text-[11px] text-[#347A6A]"
                      >
                        <span>Inspect</span>
                        <ArrowRight aria-hidden="true" className="h-3 w-3" />
                      </Link>
                    </td>
                  </tr>
                );
              })}
            </DataTable>

            <PaginationControls
              padded
              page={state.data.page}
              totalPages={totalPages}
              summaryText={`Showing page ${state.data.page} of ${totalPages} (${state.data.total} total reports)`}
              onPrev={() => setPage((p) => Math.max(1, p - 1))}
              onNext={() => setPage((p) => Math.min(totalPages, p + 1))}
            />
          </>
        )}
      </Panel>
    </div>
  );
}
