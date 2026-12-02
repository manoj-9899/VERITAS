import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  FileSearch,
  History,
  Layers,
  PlusCircle,
  RefreshCw,
  ShieldCheck,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router";
import {
  ATTRIBUTION_STATUS_META,
  formatUtcDisplay,
  getLedgerStatus,
  listInvestigations,
} from "../../api/investigationsApi.js";
import { StatCard } from "../../components/common/StatCard.jsx";
import { StatusBadge } from "../../components/common/StatusBadge.jsx";
import { PageHeader } from "../../components/ui/PageHeader.jsx";
import { Panel } from "../../components/ui/Panel.jsx";
import { EmptyState, ErrorBanner, LoadingState } from "../../components/ui/States.jsx";

function statusToneClasses(status) {
  const tone = ATTRIBUTION_STATUS_META[status]?.tone || "error";
  if (tone === "verified") {
    return "border-emerald-500/35 bg-emerald-500/10 text-emerald-300";
  }
  if (tone === "warning") {
    return "border-amber-500/35 bg-amber-500/10 text-amber-300";
  }
  return "border-rose-500/35 bg-rose-500/10 text-rose-300";
}

/**
 * Investigator Console Overview: summarizes attribution flow, real backend counts,
 * live 4-validator availability, and recent metadata-only investigation reports.
 */
export function InvestigatorOverviewPage() {
  const [reportsState, setReportsState] = useState({
    loading: true,
    error: null,
    data: null,
  });
  const [ledgerState, setLedgerState] = useState({
    loading: true,
    error: null,
    data: null,
  });

  const refresh = useCallback(async () => {
    setReportsState((prev) => ({ ...prev, loading: true, error: null }));
    setLedgerState((prev) => ({ ...prev, loading: true, error: null }));

    const [reportsRes, ledgerRes] = await Promise.allSettled([
      listInvestigations({ page: 1, pageSize: 5 }),
      getLedgerStatus(),
    ]);

    if (reportsRes.status === "fulfilled") {
      setReportsState({ loading: false, error: null, data: reportsRes.value });
    } else {
      setReportsState({
        loading: false,
        error: reportsRes.reason?.message || "Unable to load investigation history.",
        data: null,
      });
    }

    if (ledgerRes.status === "fulfilled") {
      setLedgerState({ loading: false, error: null, data: ledgerRes.value });
    } else {
      setLedgerState({
        loading: false,
        error: ledgerRes.reason?.message || "Ledger validator status unavailable.",
        data: null,
      });
    }
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  const totalReports = reportsState.data ? String(reportsState.data.total) : "—";
  const verifiedCount = reportsState.data ? String(reportsState.data.verified_count) : "—";
  const unverifiedCount = reportsState.data ? String(reportsState.data.unverified_count) : "—";
  const validatorReachability = ledgerState.data
    ? `${ledgerState.data.reachable_validators} / ${ledgerState.data.validator_count}`
    : "—";

  return (
    <div className="space-y-6">
      <PageHeader
        breadcrumbs={[{ label: "Investigator Console" }, { label: "Overview" }]}
        title="Investigator Forensic Overview"
        description="Analyze suspected leaked PDFs by matching invisible DCT session watermarks to ML-DSA-65 signed provenance events and verifying 3-of-4 replicated validator quorum certificates."
        actions={
          <>
            <button
              type="button"
              onClick={refresh}
              className="vt-action-btn inline-flex items-center gap-1.5 rounded-md border border-[#26344b] bg-[#101726] px-3 py-2 text-xs font-medium text-slate-200 hover:border-[#394b69]"
            >
              <RefreshCw
                aria-hidden="true"
                className={`h-3.5 w-3.5 text-sky-400 ${
                  reportsState.loading || ledgerState.loading ? "animate-spin" : ""
                }`}
              />
              <span>Refresh Status</span>
            </button>

            <Link
              to="/investigations/new"
              className="vt-action-btn inline-flex items-center gap-1.5 rounded-md border border-sky-500/40 bg-[#0284c7] px-4 py-2 text-xs font-semibold text-white hover:bg-sky-500"
            >
              <PlusCircle aria-hidden="true" className="h-3.5 w-3.5" />
              <span>New Investigation</span>
            </Link>
          </>
        }
      />

      <section aria-label="Investigation metrics">
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <StatCard
            title="Investigation Reports"
            value={totalReports}
            note={reportsState.error ? "Backend unavailable" : "Metadata-only backend reports"}
            milestone="Live DB"
            icon={FileSearch}
            tone="sky"
          />
          <StatCard
            title="Verified Attributions"
            value={verifiedCount}
            note="Passed extraction, sig & quorum"
            milestone="Verified Only"
            icon={ShieldCheck}
            tone="emerald"
          />
          <StatCard
            title="Unverified / Negative"
            value={unverifiedCount}
            note="Pending, missing, or failed checks"
            milestone="Real Outcomes"
            icon={AlertTriangle}
            tone="amber"
          />
          <StatCard
            title="Validator Availability"
            value={validatorReachability}
            note={
              ledgerState.data
                ? ledgerState.data.healthy_for_commit
                  ? `Committed height #${ledgerState.data.committed_height}`
                  : "Below 3-of-4 quorum threshold"
                : ledgerState.error
                  ? "Validators / backend unreachable"
                  : "Checking validators..."
            }
            milestone="3-of-4 Quorum"
            icon={Layers}
            tone={ledgerState.data?.healthy_for_commit ? "emerald" : "amber"}
          />
        </div>
      </section>

      <div className="grid gap-6 xl:grid-cols-[1fr_1.35fr]">
        <Panel
          title="Ledger & Validator Readiness"
          subtitle="Live consensus node telemetry"
          icon={Activity}
          badge={
            ledgerState.data ? (
              <StatusBadge
                variant={ledgerState.data.healthy_for_commit ? "verified" : "warning"}
                label={ledgerState.data.healthy_for_commit ? "Quorum Ready (3/4)" : "Quorum Degraded"}
              />
            ) : null
          }
          headingId="investigator-ledger-heading"
        >
          {ledgerState.loading && !ledgerState.data ? (
            <LoadingState label="Querying 4 localhost validators..." />
          ) : ledgerState.error ? (
            <ErrorBanner
              title="Ledger / Validator Status Unavailable"
              message={ledgerState.error}
              onRetry={refresh}
            />
          ) : (
            <div className="space-y-3">
              <div className="grid grid-cols-2 gap-3 text-xs">
                <div className="veritas-subpanel p-3">
                  <span className="text-[11px] uppercase tracking-wider text-[#93a3ba]">
                    Committed Height
                  </span>
                  <p className="mt-1 font-mono text-sm font-semibold text-[#eef2f7] tabular-nums">
                    #{ledgerState.data.committed_height}
                  </p>
                </div>
                <div className="veritas-subpanel p-3">
                  <span className="text-[11px] uppercase tracking-wider text-[#93a3ba]">
                    Pending Provenance Events
                  </span>
                  <p className="mt-1 font-mono text-sm font-semibold text-[#eef2f7] tabular-nums">
                    {ledgerState.data.pending_events_count}
                  </p>
                </div>
              </div>

              <ul className="space-y-2">
                {ledgerState.data.validators.map((val) => (
                  <li
                    key={val.validator_id}
                    className="veritas-subpanel flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs"
                  >
                    <div className="flex items-center gap-2">
                      {val.reachable && val.fingerprint_verified ? (
                        <CheckCircle2 aria-hidden="true" className="h-3.5 w-3.5 text-emerald-400" />
                      ) : (
                        <AlertTriangle aria-hidden="true" className="h-3.5 w-3.5 text-rose-400" />
                      )}
                      <span className="font-mono font-medium text-[#eef2f7]">
                        {val.validator_id}
                      </span>
                    </div>
                    <span className="font-mono text-[11px] text-[#93a3ba] tabular-nums">
                      {val.reachable ? `height #${val.height} · ${val.status}` : val.status}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </Panel>

        <Panel
          title="Recent Investigation Reports"
          subtitle="Newest attribution records (raw leaked PDFs are never retained)"
          icon={History}
          actions={
            <Link
              to="/investigations/history"
              className="inline-flex items-center gap-1 text-xs font-medium text-sky-400 hover:text-sky-300"
            >
              <span>View All History</span>
              <ArrowRight aria-hidden="true" className="h-3.5 w-3.5" />
            </Link>
          }
          headingId="recent-investigations-heading"
        >
          {reportsState.loading && !reportsState.data ? (
            <LoadingState label="Loading recent investigations..." />
          ) : reportsState.error ? (
            <ErrorBanner
              title="Backend Investigation API Unavailable"
              message={reportsState.error}
              onRetry={refresh}
            />
          ) : reportsState.data.items.length === 0 ? (
            <EmptyState
              icon={FileSearch}
              title="No forensic investigations recorded yet"
              description="Start an investigation to upload a suspected leaked PDF and inspect cryptographic attribution."
              action={
                <Link
                  to="/investigations/new"
                  className="vt-action-btn inline-flex items-center gap-1.5 rounded-md border border-sky-500/40 bg-[#0284c7] px-3.5 py-2 text-xs font-semibold text-white hover:bg-sky-500"
                >
                  <PlusCircle aria-hidden="true" className="h-3.5 w-3.5" />
                  <span>Start First Investigation</span>
                </Link>
              }
            />
          ) : (
            <ul className="space-y-2.5">
              {reportsState.data.items.map((item) => (
                <li
                  key={item.report_id}
                  className="veritas-subpanel flex flex-wrap items-center justify-between gap-3 p-3.5"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`rounded border px-2 py-0.5 font-mono text-[11px] font-medium ${statusToneClasses(
                          item.overall_attribution_status
                        )}`}
                      >
                        {item.overall_attribution_status}
                      </span>
                      <span className="font-mono text-[11px] text-[#93a3ba]">
                        {formatUtcDisplay(item.created_at)}
                      </span>
                    </div>
                    <p className="mt-1.5 truncate font-mono text-xs text-slate-200">
                      Report: {item.report_id}
                      {item.watermark_id ? ` · WM: ${item.watermark_id}` : ""}
                    </p>
                  </div>
                  <Link
                    to={`/investigations/reports/${item.report_id}`}
                    className="vt-action-btn inline-flex shrink-0 items-center gap-1 rounded-md border border-[#26344b] bg-[#0b101b] px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-sky-500/40 hover:text-sky-300"
                  >
                    <span>Open Report</span>
                    <ArrowRight aria-hidden="true" className="h-3 w-3" />
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>
    </div>
  );
}
