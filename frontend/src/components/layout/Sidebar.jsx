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
import { NavLink, useLocation } from "react-router";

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
    <ul className="space-y-0.5">
      {items.map(({ to, label, icon: Icon, end }) => (
        <li key={to}>
          <NavLink
            to={to}
            end={end}
            onClick={onNavigate}
            className={({ isActive }) =>
              `vt-nav-item group flex items-center gap-2.5 px-3 py-2 text-[13px] transition-colors ${
                isActive
                  ? "rounded-r-md border-l-[3px] border-[#347A6A] bg-[#E8F1ED] font-medium text-[#202824]"
                  : "rounded-md border-l-[3px] border-transparent text-[#69736D] hover:bg-[#F0EFE9] hover:text-[#202824]"
              }`
            }
          >
            {({ isActive }) => (
              <>
                <Icon
                  aria-hidden="true"
                  className={`h-4 w-4 shrink-0 transition-colors ${
                    isActive
                      ? "text-[#347A6A]"
                      : "text-[#929A94] group-hover:text-[#69736D]"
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
 * Role-scoped persistent sidebar rail matching the active authenticated role.
 * Never permits unauthenticated cross-role switching inside the sidebar.
 */
export function Sidebar({
  authUser = null,
  onNavigate,
  onCloseMobile,
  showCloseButton = false,
}) {
  const location = useLocation();
  const isInvestigatorMode = authUser?.role
    ? authUser.role === "investigator"
    : location.pathname.startsWith("/investigations");
  const activeGroupLabel = isInvestigatorMode ? "Investigator" : "Administrator";
  const activeItems = isInvestigatorMode ? INVESTIGATOR_NAV_ITEMS : NAV_ITEMS;

  return (
    <div className="flex h-full flex-col bg-[#FFFFFF] text-[#202824]">
      {/* Brand Lockup (pinned top) */}
      <div className="flex h-[60px] shrink-0 items-center justify-between border-b border-[#E5E5DE] px-5">
        <NavLink
          to={isInvestigatorMode ? "/investigations" : "/"}
          onClick={onNavigate}
          className="group flex items-center gap-3 rounded-md focus-visible:outline-2"
        >
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-[#347A6A]/25 bg-[#E8F1ED] text-[#347A6A] transition-colors group-hover:border-[#347A6A]">
            <ShieldCheck aria-hidden="true" className="h-4.5 w-4.5" />
          </div>
          <div className="flex flex-col">
            <span className="font-headline text-[17px] font-medium leading-tight tracking-tight text-[#202824]">
              VERITAS
            </span>
            <span className="text-[10px] font-medium uppercase tracking-[0.12em] text-[#69736D]">
              Post-Quantum Custody
            </span>
          </div>
        </NavLink>

        {showCloseButton && (
          <button
            type="button"
            onClick={onCloseMobile}
            aria-label="Close navigation menu"
            className="rounded-md border border-[#E5E5DE] p-1.5 text-[#69736D] hover:bg-[#F0EFE9] hover:text-[#202824]"
          >
            <X aria-hidden="true" className="h-4 w-4" />
          </button>
        )}
      </div>

      {/* Role-Specific Navigation */}
      <nav aria-label="Primary" className="flex-1 overflow-y-auto px-3 py-5">
        <div>
          <p className="px-3 pb-2 text-[11px] font-semibold uppercase tracking-[0.08em] text-[#69736D]">
            {activeGroupLabel}
          </p>
          {renderNavList(activeItems, onNavigate)}
        </div>
      </nav>

      {/* Static Enclave Posture Footer (pinned bottom, no duplicate role control) */}
      <div className="shrink-0 border-t border-[#E5E5DE] bg-[#FFFFFF] px-4 py-3.5">
        <div className="flex items-center justify-between gap-2 text-xs">
          <span className="inline-flex items-center gap-1.5 font-medium text-[#202824]">
            <Lock aria-hidden="true" className="h-3.5 w-3.5 text-[#27845B]" />
            <span>Local Enclave</span>
          </span>
          <span className="font-mono text-[11px] text-[#69736D]">v0.1.0</span>
        </div>
        <p className="mt-1 font-mono text-[11px] text-[#929A94]">
          127.0.0.1 · PQC + 3-of-4 Quorum
        </p>
      </div>
    </div>
  );
}
