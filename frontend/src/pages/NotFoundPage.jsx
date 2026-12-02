import { ArrowLeft, ShieldOff } from "lucide-react";
import { Link } from "react-router";
import { PageHeader } from "../components/ui/PageHeader.jsx";
import { Panel } from "../components/ui/Panel.jsx";

export function NotFoundPage() {
  return (
    <div className="space-y-6">
      <PageHeader
        breadcrumbs={[{ label: "VERITAS Console", to: "/" }, { label: "Unrecognized Route" }]}
        title="404 · Unmapped Security Route"
        description="The requested console view does not correspond to a registered VERITAS endpoint or workflow."
      />

      <Panel
        title="Verification Boundary Notice"
        icon={ShieldOff}
        headingId="not-found-heading"
      >
        <div className="flex flex-col items-start justify-between gap-4 sm:flex-row sm:items-center">
          <div>
            <p className="font-mono text-xs text-amber-300">ROUTE_NOT_BOUND</p>
            <p className="mt-1 text-sm text-[#93a3ba]">
              Return to the Administrator Operations Overview or launch a forensic PDF investigation directly.
            </p>
          </div>
          <div className="flex flex-wrap gap-2.5">
            <Link
              to="/"
              className="vt-action-btn inline-flex items-center gap-1.5 rounded-md border border-[#26344b] bg-[#101726] px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-sky-500/40"
            >
              <ArrowLeft aria-hidden="true" className="h-3.5 w-3.5 text-sky-400" />
              <span>Return to Overview</span>
            </Link>
            <Link
              to="/investigations/new"
              className="vt-action-btn inline-flex items-center gap-1.5 rounded-md border border-sky-500/40 bg-[#0284c7] px-3.5 py-2 text-xs font-semibold text-white hover:bg-sky-500"
            >
              <span>Open Investigator Console</span>
            </Link>
          </div>
        </div>
      </Panel>
    </div>
  );
}
