import { ArrowLeft, RefreshCw } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router";
import {
  getInvestigationEvidence,
  getInvestigationReport,
} from "../../api/investigationsApi.js";
import { AttributionReportView } from "../../components/investigations/AttributionReportView.jsx";
import { PageHeader } from "../../components/ui/PageHeader.jsx";
import { ErrorBanner, LoadingState } from "../../components/ui/States.jsx";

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
      <PageHeader
        breadcrumbs={[
          { label: "Investigator Console", to: "/investigations" },
          { label: "History", to: "/investigations/history" },
          { label: "Report Detail" },
        ]}
        title="Forensic Attribution Report"
        description={`Report Identifier: ${reportId || "—"}`}
        actions={
          <>
            <Link
              to="/investigations/history"
              className="vt-action-btn inline-flex items-center gap-1.5 rounded-md border border-[#26344b] bg-[#101726] px-3 py-2 text-xs font-medium text-slate-200 hover:border-[#394b69]"
            >
              <ArrowLeft aria-hidden="true" className="h-3.5 w-3.5" />
              <span>Back to History</span>
            </Link>
            <button
              type="button"
              onClick={load}
              className="vt-action-btn inline-flex items-center gap-1.5 rounded-md border border-[#26344b] bg-[#101726] px-3 py-2 text-xs font-medium text-slate-200 hover:border-sky-500/40"
            >
              <RefreshCw
                aria-hidden="true"
                className={`h-3.5 w-3.5 text-sky-400 ${state.loading ? "animate-spin" : ""}`}
              />
              <span>Re-Verify &amp; Refresh</span>
            </button>
          </>
        }
      />

      {state.loading ? (
        <LoadingState label="Loading attribution report and verifying backend SHA-256 report hash..." />
      ) : state.error ? (
        <ErrorBanner
          title="Unable to Load Attribution Report"
          message={state.error}
          onRetry={load}
        />
      ) : (
        <AttributionReportView
          report={state.report}
          evidenceData={state.evidence}
        />
      )}
    </div>
  );
}
