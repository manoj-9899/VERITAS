import {
  FileLock2,
  FileSearch,
  History,
  LayoutDashboard,
  Link2,
  Lock,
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

function renderNavList(items, onNavigate) {
  return (
    <ul className="space-y-1">
      {items.map(({ to, label, icon: Icon, end }) => (
        <li key={to}>
          <NavLink
            to={to}
            end={end}
            onClick={onNavigate}
            className={({ isActive }) =>
              `vt-nav-item group flex items-center gap-3 rounded-md border px-3 py-2 text-[13px] font-medium ${
                isActive
                  ? "border-sky-500/35 bg-sky-500/10 text-sky-200 shadow-[inset_3px_0_0_#38bdf8]"
                  : "border-transparent text-[#93a3ba] hover:border-[#1c2638] hover:bg-[#101726] hover:text-[#eef2f7]"
              }`
            }
          >
            {({ isActive }) => (
              <>
                <Icon
                  aria-hidden="true"
                  className={`h-4 w-4 shrink-0 transition-colors ${
                    isActive
                      ? "text-sky-400"
                      : "text-slate-400 group-hover:text-sky-300"
                  }`}
                />
                <span className="truncate">{label}</span>
              </>
            )}
          </NavLink>
        </li>
      ))}
    </ul>
  );
}

/**
 * Persistent left custody rail for desktop viewports and modal drawer navigation on mobile.
 */
export function Sidebar({ onNavigate, onCloseMobile, showCloseButton = false }) {
  return (
    <div className="flex h-full flex-col bg-[#0b101b] text-[#eef2f7]">
      <div className="flex items-center justify-between border-b border-[#1c2638] px-5 py-4">
        <NavLink
          to="/"
          onClick={onNavigate}
          className="group flex items-center gap-3 rounded-md focus-visible:outline-2"
        >
          <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-sky-500/30 bg-[#060911] text-sky-400 transition-colors group-hover:border-sky-400/60">
            <ShieldCheck aria-hidden="true" className="h-5 w-5" />
          </div>
          <div>
            <p className="text-sm font-semibold tracking-[0.16em] text-[#eef2f7]">
              VERITAS
            </p>
            <p className="text-[11px] font-medium text-[#93a3ba]">
              Cryptographic Custody
            </p>
          </div>
        </NavLink>

        {showCloseButton && (
          <button
            type="button"
            onClick={onCloseMobile}
            aria-label="Close navigation menu"
            className="rounded-md border border-[#1c2638] p-1.5 text-[#93a3ba] hover:border-[#2b3b57] hover:text-slate-100"
          >
            <X aria-hidden="true" className="h-4 w-4" />
          </button>
        )}
      </div>

      <nav aria-label="Primary" className="flex-1 space-y-6 overflow-y-auto px-3 py-4">
        <div>
          <p className="px-3 pb-2 font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-slate-400">
            Administrator Plane
          </p>
          {renderNavList(NAV_ITEMS, onNavigate)}
        </div>

        <div>
          <p className="px-3 pb-2 font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-sky-400">
            Investigator Console
          </p>
          {renderNavList(INVESTIGATOR_NAV_ITEMS, onNavigate)}
        </div>
      </nav>

      <div className="border-t border-[#1c2638] bg-[#080d17] p-4">
        <div className="flex items-center justify-between gap-2 text-xs">
          <span className="inline-flex items-center gap-1.5 font-medium text-slate-300">
            <Lock aria-hidden="true" className="h-3.5 w-3.5 text-emerald-400" />
            <span>Local Enclave</span>
          </span>
          <span className="font-mono text-[11px] text-[#93a3ba]">v0.1.0</span>
        </div>
        <p className="mt-1 font-mono text-[11px] text-[#93a3ba]">
          127.0.0.1 · PQC + 3-of-4 Quorum
        </p>
      </div>
    </div>
  );
}
