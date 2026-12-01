import { AlertTriangle, ArrowLeft, Loader2, RefreshCw } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router";
import {
  getInvestigationEvidence,
  getInvestigationReport,
} from "../../api/investigationsApi.js";
import { AttributionReportView } from "../../components/investigations/AttributionReportView.jsx";

/**
 * Dedicated metadata-only attribution report inspector backed by
 * GET /api/investigations/{report_id} and /evidence.
 */
export function InvestigationReportDetailPage() {
  const { reportId } = useParams();
  const [state, setState] = useState({
    loading: true,
    error: null,
    report: null,
    evidence: null,
  });

  const load = useCallback(async () => {
    if (!reportId) return;
    setState((prev) => ({ ...prev, loading: true, error: null }));
    try {
      const [report, evidence] = await Promise.all([
        getInvestigationReport(reportId),
        getInvestigationEvidence(reportId),
      ]);
      setState({ loading: false, error: null, report, evidence });
    } catch (err) {
      setState({
        loading: false,
        error: err?.message || "Failed to load forensic attribution report.",
        report: null,
        evidence: null,
      });
    }
  }, [reportId]);

  useEffect(() => {
    load();
  }, [load]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <Link
            to="/investigations/history"
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-slate-600 hover:bg-slate-800"
          >
            <ArrowLeft aria-hidden="true" className="h-3.5 w-3.5" />
            <span>Back to History</span>
          </Link>
          <div>
            <h1 className="text-xl font-semibold tracking-tight text-slate-100">
              Forensic Attribution Report
            </h1>
            <p className="font-mono text-xs text-slate-400">{reportId}</p>
          </div>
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
          <span>Re-Verify &amp; Refresh</span>
        </button>
      </div>

      {state.loading ? (
        <div className="flex items-center gap-2.5 rounded-xl border border-slate-800 bg-[#0c1220] p-6 text-sm text-slate-300">
          <Loader2 aria-hidden="true" className="h-4 w-4 animate-spin text-sky-400" />
          <span>Loading attribution report and verifying backend SHA-256 report hash...</span>
        </div>
      ) : state.error ? (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-xl border border-rose-500/40 bg-rose-500/10 p-5 text-sm text-rose-200"
        >
          <AlertTriangle aria-hidden="true" className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <div>
            <p className="font-semibold">Unable to Load Attribution Report</p>
            <p className="mt-1 text-xs">{state.error}</p>
          </div>
        </div>
      ) : (
        <AttributionReportView
          report={state.report}
          evidenceData={state.evidence}
        />
      )}
    </div>
  );
}
