import {
  Activity,
  FileLock2,
  FileSearch,
  History,
  LayoutDashboard,
  Link2,
  PlusCircle,
  Send,
  Settings,
  ShieldCheck,
  Users,
  X,
} from "lucide-react";
import { NavLink } from "react-router";

export const NAV_ITEMS = [
  { to: "/", label: "Overview", icon: LayoutDashboard, end: true },
  { to: "/documents", label: "Documents", icon: FileLock2 },
  { to: "/recipients", label: "Recipients", icon: Users },
  { to: "/distribution", label: "Distribution", icon: Send },
  { to: "/audit-ledger", label: "Audit Ledger", icon: Link2 },
  { to: "/settings", label: "Settings", icon: Settings },
];

export const INVESTIGATOR_NAV_ITEMS = [
  { to: "/investigations", label: "Investigator Overview", icon: FileSearch, end: true },
  { to: "/investigations/new", label: "New Investigation", icon: PlusCircle },
  { to: "/investigations/history", label: "Investigation History", icon: History },
];

/**
 * Shared sidebar navigation used in both desktop rail and mobile drawer.
 */
export function Sidebar({ onNavigate, onCloseMobile, showCloseButton = false }) {
  return (
    <div className="flex h-full flex-col bg-[#0c1220] text-slate-200">
      <div className="flex items-center justify-between border-b border-slate-800/90 px-5 py-4">
        <div className="flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-sky-500/30 bg-sky-500/10 text-sky-400">
            <ShieldCheck aria-hidden="true" className="h-5 w-5" />
          </div>
          <div>
            <p className="text-sm font-bold tracking-widest text-slate-100">
              VERITAS
            </p>
            <p className="text-[11px] font-medium text-slate-400">
              Forensic Attribution
            </p>
          </div>
        </div>
        {showCloseButton && (
          <button
            type="button"
            onClick={onCloseMobile}
            aria-label="Close navigation menu"
            className="rounded-lg border border-slate-800 p-1.5 text-slate-400 hover:border-slate-700 hover:text-slate-100"
          >
            <X aria-hidden="true" className="h-4 w-4" />
          </button>
        )}
      </div>

      <nav aria-label="Primary" className="flex-1 overflow-y-auto px-3 py-4 space-y-5">
        <div>
          <p className="px-3 pb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
            Platform Console
          </p>
          <ul className="space-y-1">
            {NAV_ITEMS.map(({ to, label, icon: Icon, end }) => (
              <li key={to}>
                <NavLink
                  to={to}
                  end={end}
                  onClick={onNavigate}
                  className={({ isActive }) =>
                    `flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors ${
                      isActive
                        ? "border border-sky-500/30 bg-sky-500/10 text-sky-300"
                        : "border border-transparent text-slate-300 hover:bg-slate-800/60 hover:text-slate-100"
                    }`
                  }
                >
                  <Icon aria-hidden="true" className="h-4 w-4 shrink-0" />
                  <span>{label}</span>
                </NavLink>
              </li>
            ))}
          </ul>
        </div>

        <div>
          <p className="px-3 pb-2 text-[11px] font-semibold uppercase tracking-wider text-sky-400/90">
            Investigator Console
          </p>
          <ul className="space-y-1">
            {INVESTIGATOR_NAV_ITEMS.map(({ to, label, icon: Icon, end }) => (
              <li key={to}>
                <NavLink
                  to={to}
                  end={end}
                  onClick={onNavigate}
                  className={({ isActive }) =>
                    `flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors ${
                      isActive
                        ? "border border-sky-500/30 bg-sky-500/10 text-sky-300"
                        : "border border-transparent text-slate-300 hover:bg-slate-800/60 hover:text-slate-100"
                    }`
                  }
                >
                  <Icon aria-hidden="true" className="h-4 w-4 shrink-0" />
                  <span>{label}</span>
                </NavLink>
              </li>
            ))}
          </ul>
        </div>
      </nav>

      <div className="border-t border-slate-800/90 p-4">
        <div className="rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2.5">
          <div className="flex items-center gap-2 text-xs font-medium text-slate-300">
            <Activity aria-hidden="true" className="h-3.5 w-3.5 text-sky-400" />
            <span>Offline-First Runtime</span>
          </div>
          <p className="mt-1 font-mono text-[11px] text-slate-500">
            Local Prototype · v0.1.0
          </p>
        </div>
      </div>
    </div>
  );
}
