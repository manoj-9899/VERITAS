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

function mapReportBadgeVariant(status) {
  const tone = ATTRIBUTION_STATUS_META[status]?.tone || "error";
  if (tone === "verified") return "verified";
  if (tone === "warning") return "warning";
  return "error";
}

/**
 * Investigator Forensic Overview: compact attribution metrics, live 4-validator readiness,
 * and recent metadata-only investigation reports.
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
    <div className="space-y-8">
      <PageHeader
        title="Investigator Forensic Overview"
        description="Analyze suspected leaked PDFs by extracting invisible DCT session watermarks, verifying ML-DSA-65 provenance events, and auditing 3-of-4 validator quorum certificates."
        actions={
          <>
            <button
              type="button"
              onClick={refresh}
              className="vt-btn-secondary inline-flex items-center gap-1.5 px-3 py-2 text-xs"
            >
              <RefreshCw
                aria-hidden="true"
                className={`h-3.5 w-3.5 text-[#347A6A] ${
                  reportsState.loading || ledgerState.loading ? "animate-spin" : ""
                }`}
              />
              <span>Refresh Status</span>
            </button>

            <Link
              to="/investigations/new"
              className="vt-btn-primary inline-flex items-center gap-1.5 px-4 py-2 text-xs"
            >
              <PlusCircle aria-hidden="true" className="h-3.5 w-3.5" />
              <span>New Investigation</span>
            </Link>
          </>
        }
      />

      <section aria-label="Investigation metrics">
        <div className="grid gap-5 sm:grid-cols-2 xl:grid-cols-4">
          <StatCard
            title="Investigation Reports"
            value={totalReports}
            note={reportsState.error ? "Backend unavailable" : "Metadata-only backend reports"}
            icon={FileSearch}
            tone="sky"
          />
          <StatCard
            title="Verified Attributions"
            value={verifiedCount}
            note="Passed extraction, sig & quorum"
            icon={ShieldCheck}
            tone="emerald"
          />
          <StatCard
            title="Unverified / Negative"
            value={unverifiedCount}
            note="Pending, missing, or failed checks"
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
            icon={Layers}
            tone={ledgerState.data?.healthy_for_commit ? "emerald" : "amber"}
            showDot={Boolean(ledgerState.data)}
          />
        </div>
      </section>

      <div className="grid gap-6 xl:grid-cols-[1fr_1.4fr]">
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
                  <span className="text-[11px] font-medium uppercase tracking-wider text-[#69736D]">
                    Committed Height
                  </span>
                  <p className="mt-1 font-mono text-sm font-semibold text-[#202824] tabular-nums">
                    #{ledgerState.data.committed_height}
                  </p>
                </div>
                <div className="veritas-subpanel p-3">
                  <span className="text-[11px] font-medium uppercase tracking-wider text-[#69736D]">
                    Pending Provenance
                  </span>
                  <p className="mt-1 font-mono text-sm font-semibold text-[#202824] tabular-nums">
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
                        <CheckCircle2 aria-hidden="true" className="h-3.5 w-3.5 text-[#27845B]" />
                      ) : (
                        <AlertTriangle aria-hidden="true" className="h-3.5 w-3.5 text-[#C34D4D]" />
                      )}
                      <span className="font-mono font-medium text-[#202824]">
                        {val.validator_id}
                      </span>
                    </div>
                    <span className="font-mono text-[11px] text-[#69736D] tabular-nums">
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
              className="inline-flex items-center gap-1 text-xs font-medium text-[#347A6A] hover:text-[#286454]"
            >
              <span>View All History →</span>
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
                  className="vt-btn-primary inline-flex items-center gap-1.5 px-3.5 py-2 text-xs"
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
                      <StatusBadge
                        variant={mapReportBadgeVariant(item.overall_attribution_status)}
                        label={item.overall_attribution_status}
                      />
                      <span className="font-mono text-[11px] text-[#929A94] tabular-nums">
                        {formatUtcDisplay(item.created_at)}
                      </span>
                    </div>
                    <p className="mt-1.5 truncate font-mono text-xs text-[#202824]">
                      Report: {item.report_id}
                      {item.watermark_id ? ` · WM: ${item.watermark_id}` : ""}
                    </p>
                  </div>
                  <Link
                    to={`/investigations/reports/${item.report_id}`}
                    className="vt-btn-secondary inline-flex shrink-0 items-center gap-1 px-3 py-1.5 text-xs"
                  >
                    <span>Open Report</span>
                    <ArrowRight aria-hidden="true" className="h-3 w-3 text-[#347A6A]" />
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
