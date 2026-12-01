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

function statusToneClasses(status) {
  const tone = ATTRIBUTION_STATUS_META[status]?.tone || "error";
  if (tone === "verified") {
    return "border-emerald-500/30 bg-emerald-500/10 text-emerald-300";
  }
  if (tone === "warning") {
    return "border-amber-500/30 bg-amber-500/10 text-amber-300";
  }
  return "border-rose-500/30 bg-rose-500/10 text-rose-300";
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
      <section aria-labelledby="investigator-overview-heading">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="max-w-3xl">
            <h1
              id="investigator-overview-heading"
              className="text-2xl font-semibold tracking-tight text-slate-100"
            >
              Investigator Forensic Overview
            </h1>
            <p className="mt-1.5 text-sm text-slate-300">
              Upload suspected leaked PDFs to trace extracted invisible session watermarks to
              ML-DSA-65 signed decryption provenance events and verify 3-of-4 replicated validator
              consensus before drawing attribution conclusions.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              onClick={refresh}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 transition-colors hover:border-slate-600 hover:bg-slate-800"
            >
              <RefreshCw
                aria-hidden="true"
                className={`h-3.5 w-3.5 ${
                  reportsState.loading || ledgerState.loading ? "animate-spin text-sky-400" : ""
                }`}
              />
              <span>Refresh Status</span>
            </button>

            <Link
              to="/investigations/new"
              className="inline-flex items-center gap-2 rounded-lg border border-sky-500/40 bg-sky-500/20 px-4 py-2 text-sm font-medium text-sky-200 transition-colors hover:bg-sky-500/30"
            >
              <PlusCircle aria-hidden="true" className="h-4 w-4" />
              <span>New Investigation</span>
            </Link>
          </div>
        </div>

        <div className="mt-5 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <StatCard
            title="Investigation Reports"
            value={totalReports}
            note={
              reportsState.error
                ? "Backend unavailable"
                : "Metadata-only backend reports"
            }
            milestone="Live DB"
            icon={FileSearch}
          />
          <StatCard
            title="Verified Attributions"
            value={verifiedCount}
            note="Passed extraction, sig & quorum"
            milestone="Verified Only"
            icon={ShieldCheck}
          />
          <StatCard
            title="Unverified / Negative"
            value={unverifiedCount}
            note="Pending, missing, or failed checks"
            milestone="Real Outcomes"
            icon={AlertTriangle}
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
          />
        </div>
      </section>

      <div className="grid gap-6 xl:grid-cols-[1fr_1.35fr]">
        {/* Ledger & Validator Live Panel */}
        <section
          aria-labelledby="investigator-ledger-heading"
          className="veritas-surface-border rounded-xl border border-slate-800 bg-[#0c1220] p-5"
        >
          <div className="flex items-center justify-between gap-2 border-b border-slate-800/80 pb-3">
            <div className="flex items-center gap-2">
              <Activity aria-hidden="true" className="h-4 w-4 text-sky-400" />
              <h2 id="investigator-ledger-heading" className="text-base font-semibold text-slate-100">
                Ledger &amp; Validator Readiness
              </h2>
            </div>
            {ledgerState.data && (
              <span
                className={`rounded-full border px-2.5 py-0.5 text-xs font-medium ${
                  ledgerState.data.healthy_for_commit
                    ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                    : "border-amber-500/30 bg-amber-500/10 text-amber-300"
                }`}
              >
                {ledgerState.data.healthy_for_commit ? "Quorum Ready (3/4)" : "Quorum Degraded"}
              </span>
            )}
          </div>

          {ledgerState.loading && !ledgerState.data ? (
            <p className="mt-4 text-sm text-slate-400">Querying 4 localhost validators...</p>
          ) : ledgerState.error ? (
            <div className="mt-4 rounded-lg border border-amber-500/30 bg-amber-500/10 p-3.5 text-xs text-amber-200">
              <p className="font-semibold">Ledger / Validator Status Unavailable</p>
              <p className="mt-1 text-amber-100/90">{ledgerState.error}</p>
            </div>
          ) : (
            <div className="mt-4 space-y-3">
              <div className="grid grid-cols-2 gap-3 rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs">
                <div>
                  <span className="text-slate-400">Committed Tip Height</span>
                  <p className="mt-0.5 font-mono text-sm font-semibold text-slate-100">
                    #{ledgerState.data.committed_height}
                  </p>
                </div>
                <div>
                  <span className="text-slate-400">Pending Provenance Events</span>
                  <p className="mt-0.5 font-mono text-sm font-semibold text-slate-100">
                    {ledgerState.data.pending_events_count}
                  </p>
                </div>
              </div>

              <ul className="space-y-2">
                {ledgerState.data.validators.map((val) => (
                  <li
                    key={val.validator_id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs"
                  >
                    <div className="flex items-center gap-2">
                      {val.reachable && val.fingerprint_verified ? (
                        <CheckCircle2 aria-hidden="true" className="h-3.5 w-3.5 text-emerald-400" />
                      ) : (
                        <AlertTriangle aria-hidden="true" className="h-3.5 w-3.5 text-rose-400" />
                      )}
                      <span className="font-mono font-medium text-slate-100">
                        {val.validator_id}
                      </span>
                    </div>
                    <span className="font-mono text-[11px] text-slate-400">
                      {val.reachable
                        ? `height #${val.height} · ${val.status}`
                        : val.status}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </section>

        {/* Recent Investigation Reports */}
        <section
          aria-labelledby="recent-investigations-heading"
          className="veritas-surface-border rounded-xl border border-slate-800 bg-[#0c1220] p-5"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-3">
            <div className="flex items-center gap-2">
              <History aria-hidden="true" className="h-4 w-4 text-sky-400" />
              <h2 id="recent-investigations-heading" className="text-base font-semibold text-slate-100">
                Recent Investigation Reports
              </h2>
            </div>
            <Link
              to="/investigations/history"
              className="inline-flex items-center gap-1 text-xs font-medium text-sky-300 hover:text-sky-200"
            >
              <span>View All History</span>
              <ArrowRight aria-hidden="true" className="h-3.5 w-3.5" />
            </Link>
          </div>

          {reportsState.loading && !reportsState.data ? (
            <p className="mt-4 text-sm text-slate-400">Loading recent investigations...</p>
          ) : reportsState.error ? (
            <div className="mt-4 rounded-lg border border-rose-500/30 bg-rose-500/10 p-3.5 text-xs text-rose-200">
              <p className="font-semibold">Backend Investigation API Unavailable</p>
              <p className="mt-1">{reportsState.error}</p>
            </div>
          ) : reportsState.data.items.length === 0 ? (
            <div className="mt-4 rounded-lg border border-dashed border-slate-700 bg-slate-950/60 p-6 text-center">
              <p className="text-sm font-medium text-slate-200">No forensic investigations recorded yet</p>
              <p className="mt-1 text-xs text-slate-400">
                Start an investigation to upload a suspected leaked PDF and inspect cryptographic attribution.
              </p>
              <Link
                to="/investigations/new"
                className="mt-4 inline-flex items-center gap-1.5 rounded-lg border border-sky-500/40 bg-sky-500/15 px-3.5 py-2 text-xs font-medium text-sky-200 hover:bg-sky-500/25"
              >
                <PlusCircle aria-hidden="true" className="h-3.5 w-3.5" />
                <span>Start First Investigation</span>
              </Link>
            </div>
          ) : (
            <ul className="mt-4 space-y-2.5">
              {reportsState.data.items.map((item) => (
                <li
                  key={item.report_id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/60 p-3"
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
                      <span className="font-mono text-[11px] text-slate-400">
                        {formatUtcDisplay(item.created_at)}
                      </span>
                    </div>
                    <p className="mt-1 truncate font-mono text-xs text-slate-200">
                      Report: {item.report_id}
                      {item.watermark_id ? ` · WM: ${item.watermark_id}` : ""}
                    </p>
                  </div>
                  <Link
                    to={`/investigations/reports/${item.report_id}`}
                    className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-sky-500/40 hover:text-sky-300"
                  >
                    <span>Open Report</span>
                    <ArrowRight aria-hidden="true" className="h-3 w-3" />
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </div>
  );
}
