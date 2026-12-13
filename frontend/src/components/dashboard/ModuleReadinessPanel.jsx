import { Layers } from "lucide-react";
import { StatusBadge } from "../common/StatusBadge.jsx";
import { Panel } from "../ui/Panel.jsx";

/**
 * Displays backend-reported subsystem readiness across VERITAS security subsystems.
 */
export function ModuleReadinessPanel({ infoData, connectionState }) {
  const modules = infoData?.modules || [];

  return (
    <Panel
      title="Subsystem Integrity Inventory"
      subtitle="Runtime modules reported by GET /api/system/info"
      icon={Layers}
      headingId="module-readiness-heading"
    >
      {modules.length === 0 ? (
        <p className="text-sm text-[#69736D]">
          {connectionState === "checking"
            ? "Querying backend subsystem inventory..."
            : "Subsystem inventory unavailable while backend is disconnected."}
        </p>
      ) : (
        <ul className="grid gap-3 md:grid-cols-2">
          {modules.map((mod) => (
            <li key={mod.key} className="veritas-subpanel p-4">
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <p className="text-sm font-semibold text-[#202824]">
                    {mod.name}
                  </p>
                  <p className="mt-1 text-xs leading-relaxed text-[#69736D]">
                    {mod.description}
                  </p>
                </div>
                <StatusBadge
                  variant={mod.status === "active" ? "verified" : "neutral"}
                  label={mod.status === "active" ? "Active" : mod.milestone}
                  className="shrink-0"
                />
              </div>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}
