import { Menu, RefreshCw, Shield } from "lucide-react";
import { StatusBadge } from "../common/StatusBadge.jsx";

const CONNECTION_LABELS = {
  connected: "Backend Online",
  disconnected: "Backend Offline",
  checking: "Probing Backend",
};

/**
 * Compact operational header displaying section context, local posture, and health polling.
 */
export function TopHeader({
  pageTitle,
  connectionState,
  mode,
  onOpenMobileMenu,
  isMobileMenuOpen,
  onRefreshHealth,
}) {
  const statusLabel = CONNECTION_LABELS[connectionState] || "Probing Backend";

  return (
    <header className="sticky top-0 z-20 flex flex-wrap items-center justify-between gap-3 border-b border-[#1c2638] bg-[#0b101b]/95 px-4 py-3 backdrop-blur sm:px-6">
      <div className="flex min-w-0 flex-1 items-center gap-3">
        <button
          type="button"
          onClick={onOpenMobileMenu}
          aria-label="Open navigation menu"
          aria-expanded={isMobileMenuOpen}
          aria-controls="mobile-nav-drawer"
          className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-[#1c2638] bg-[#101726] text-slate-300 hover:border-[#2b3b57] hover:text-slate-100 lg:hidden"
        >
          <Menu aria-hidden="true" className="h-5 w-5" />
        </button>

        <div className="min-w-0 flex-1">
          <p className="truncate font-mono text-[10px] font-medium uppercase tracking-[0.12em] text-[#93a3ba]">
            VERITAS · Post-Quantum Records &amp; Attribution
          </p>
          <p className="truncate text-sm font-semibold text-[#eef2f7]">{pageTitle}</p>
        </div>
      </div>

      <div
        className="flex flex-wrap items-center gap-2"
        aria-live="polite"
      >
        <span className="hidden items-center gap-1.5 rounded-md border border-[#1c2638] bg-[#101726] px-2.5 py-1 font-mono text-xs text-slate-300 sm:inline-flex">
          <Shield aria-hidden="true" className="h-3.5 w-3.5 text-sky-400" />
          <span>Mode: {mode || "offline"}</span>
        </span>

        <StatusBadge variant={connectionState} label={statusLabel} />

        <button
          type="button"
          onClick={onRefreshHealth}
          className="vt-action-btn inline-flex items-center gap-1.5 rounded-md border border-[#26344b] bg-[#101726] px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-[#394b69] hover:bg-[#162033]"
        >
          <RefreshCw
            aria-hidden="true"
            className={`h-3.5 w-3.5 ${
              connectionState === "checking" ? "animate-spin text-sky-400" : "text-sky-400"
            }`}
          />
          <span className="hidden sm:inline">Refresh Status</span>
          <span className="sm:hidden">Refresh</span>
        </button>
      </div>
    </header>
  );
}
