import { ArrowLeft, ShieldOff } from "lucide-react";
import { Link } from "react-router";
import { PageHeader } from "../components/ui/PageHeader.jsx";
import { Panel } from "../components/ui/Panel.jsx";

export function NotFoundPage() {
  return (
    <div className="space-y-8">
      <PageHeader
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
            <p className="font-mono text-xs font-medium text-[#B7791F]">ROUTE_NOT_BOUND</p>
            <p className="mt-1 text-sm text-[#69736D]">
              Return to the Administrator Security Overview or launch a forensic PDF investigation directly.
            </p>
          </div>
          <div className="flex flex-wrap gap-2.5">
            <Link
              to="/"
              className="vt-btn-secondary inline-flex items-center gap-1.5 px-3.5 py-2 text-xs"
            >
              <ArrowLeft aria-hidden="true" className="h-3.5 w-3.5 text-[#347A6A]" />
              <span>Return to Overview</span>
            </Link>
            <Link
              to="/investigations/new"
              className="vt-btn-primary inline-flex items-center gap-1.5 px-3.5 py-2 text-xs"
            >
              <span>Open Investigator Console</span>
            </Link>
          </div>
        </div>
      </Panel>
    </div>
  );
}
