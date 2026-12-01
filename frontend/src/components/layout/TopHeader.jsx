import { Menu, RefreshCw, Shield } from "lucide-react";
import { StatusBadge } from "../common/StatusBadge.jsx";

const CONNECTION_LABELS = {
  connected: "API Connected",
  disconnected: "API Disconnected",
  checking: "Checking API",
};

/**
 * Top application bar displaying route context, offline badge, and live API state.
 */
export function TopHeader({
  pageTitle,
  connectionState,
  mode,
  onOpenMobileMenu,
  isMobileMenuOpen,
  onRefreshHealth,
}) {
  const statusLabel = CONNECTION_LABELS[connectionState] || "Checking API";

  return (
    <header className="sticky top-0 z-20 flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/90 bg-[#0c1220]/95 px-4 py-3.5 backdrop-blur sm:px-6">
      <div className="flex items-center gap-3">
        <button
          type="button"
          onClick={onOpenMobileMenu}
          aria-label="Open navigation menu"
          aria-expanded={isMobileMenuOpen}
          aria-controls="mobile-nav-drawer"
          className="inline-flex h-9 w-9 items-center justify-center rounded-lg border border-slate-800 bg-slate-900 text-slate-300 hover:border-slate-700 hover:text-slate-100 lg:hidden"
        >
          <Menu aria-hidden="true" className="h-5 w-5" />
        </button>

        <div>
          <p className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
            Verified Encrypted Records, Immutable Tracking &amp; Attribution
          </p>
          <p className="text-sm font-semibold text-slate-100">{pageTitle}</p>
        </div>
      </div>

      <div
        className="flex flex-wrap items-center gap-2.5"
        aria-live="polite"
      >
        <span className="inline-flex items-center gap-1.5 rounded-full border border-slate-700/80 bg-slate-900 px-2.5 py-1 font-mono text-xs text-slate-300">
          <Shield aria-hidden="true" className="h-3.5 w-3.5 text-sky-400" />
          <span>Mode: {mode || "offline"}</span>
        </span>

        <StatusBadge variant={connectionState} label={statusLabel} />

        <button
          type="button"
          onClick={onRefreshHealth}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-slate-600 hover:bg-slate-800"
        >
          <RefreshCw
            aria-hidden="true"
            className={`h-3.5 w-3.5 ${
              connectionState === "checking" ? "animate-spin text-sky-400" : ""
            }`}
          />
          <span>Check Health</span>
        </button>
      </div>
    </header>
  );
}
