import { Bell, Lock, LogOut, Menu, PlusCircle, RefreshCw, ShieldCheck } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Link, useLocation } from "react-router";

const CONNECTION_LABELS = {
  connected: "Backend Online",
  disconnected: "Backend Offline",
  checking: "Checking Backend",
};

const CONNECTION_DOT = {
  connected: "bg-[#27845B]",
  disconnected: "bg-[#C34D4D]",
  checking: "bg-[#4779A8] animate-pulse",
};

/**
 * Sticky Light Editorial top bar with contextual breadcrumb, live connectivity pill,
 * enclave status popover, verified backend role indicator, sign-out control, and primary CTA.
 */
export function TopHeader({
  pageTitle,
  connectionState,
  mode,
  lastCheckedAt,
  onOpenMobileMenu,
  isMobileMenuOpen,
  onRefreshHealth,
  authUser = null,
  onSignOut = null,
}) {
  const location = useLocation();
  const isInvestigator = authUser?.role
    ? authUser.role === "investigator"
    : location.pathname.startsWith("/investigations");
  const isReportDetail = location.pathname.startsWith("/investigations/reports/");
  const roleLabel = isInvestigator ? "Investigator" : "Administrator";

  const [statusMenuOpen, setStatusMenuOpen] = useState(false);
  const statusRef = useRef(null);

  useEffect(() => {
    const handleOutsideClick = (event) => {
      if (statusRef.current && !statusRef.current.contains(event.target)) {
        setStatusMenuOpen(false);
      }
    };
    const handleEscape = (event) => {
      if (event.key === "Escape") {
        setStatusMenuOpen(false);
      }
    };
    document.addEventListener("mousedown", handleOutsideClick);
    document.addEventListener("keydown", handleEscape);
    return () => {
      document.removeEventListener("mousedown", handleOutsideClick);
      document.removeEventListener("keydown", handleEscape);
    };
  }, []);

  const statusLabel = CONNECTION_LABELS[connectionState] || "Checking Backend";
  const dotClass = CONNECTION_DOT[connectionState] || CONNECTION_DOT.checking;

  return (
    <header className="sticky top-0 z-20 flex min-h-[60px] shrink-0 flex-wrap items-center justify-between gap-3 border-b border-[#E5E5DE] bg-[#FFFFFF]/95 px-4 py-2.5 backdrop-blur-sm sm:px-8">
      {/* Left: Mobile Drawer Trigger + Context Breadcrumb */}
      <div className="flex min-w-[10rem] flex-1 items-center gap-3">
        <button
          type="button"
          onClick={onOpenMobileMenu}
          aria-label="Open navigation menu"
          aria-expanded={isMobileMenuOpen}
          aria-controls="mobile-nav-drawer"
          className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-[#E5E5DE] bg-[#FFFFFF] text-[#69736D] hover:bg-[#F0EFE9] hover:text-[#202824] lg:hidden"
        >
          <Menu aria-hidden="true" className="h-4.5 w-4.5" />
        </button>

        <nav aria-label="Context breadcrumb" className="flex min-w-0 items-center gap-2 text-[13px]">
          <Link
            to={isInvestigator ? "/investigations" : "/"}
            className="hidden text-[#69736D] transition-colors hover:text-[#202824] sm:inline"
          >
            {roleLabel}
          </Link>
          {isReportDetail && (
            <>
              <span aria-hidden="true" className="hidden font-mono text-xs text-[#929A94] sm:inline">
                /
              </span>
              <Link
                to="/investigations/history"
                className="hidden text-[#69736D] transition-colors hover:text-[#202824] sm:inline"
              >
                History
              </Link>
            </>
          )}
          <span aria-hidden="true" className="hidden font-mono text-xs text-[#929A94] sm:inline">
            /
          </span>
          <span className="truncate font-medium text-[#202824]">{pageTitle}</span>
        </nav>
      </div>

      {/* Right: Status Pill, Enclave Status Popover, Verified Session Role, Sign Out, Primary CTA */}
      <div className="flex flex-wrap items-center gap-2" aria-live="polite">
        <button
          type="button"
          onClick={onRefreshHealth}
          title="Refresh backend connectivity status"
          className="inline-flex items-center gap-1.5 rounded-md border border-[#E5E5DE] bg-[#F7F6F2] px-2.5 py-1 text-[11px] font-medium text-[#69736D] transition-colors hover:bg-[#F0EFE9] hover:text-[#202824]"
        >
          <span aria-hidden="true" className={`h-1.5 w-1.5 rounded-full ${dotClass}`} />
          <span>{statusLabel}</span>
        </button>

        <div ref={statusRef} className="relative">
          <button
            type="button"
            onClick={() => setStatusMenuOpen((v) => !v)}
            aria-label="System notifications and enclave status"
            aria-expanded={statusMenuOpen}
            className="relative inline-flex h-8 w-8 items-center justify-center rounded-md border border-[#E5E5DE] bg-[#FFFFFF] text-[#69736D] transition-colors hover:bg-[#F0EFE9] hover:text-[#202824]"
          >
            <Bell aria-hidden="true" className="h-4 w-4" />
            {connectionState === "disconnected" && (
              <span
                aria-hidden="true"
                className="absolute right-1.5 top-1.5 h-1.5 w-1.5 rounded-full bg-[#C34D4D]"
              />
            )}
          </button>

          {statusMenuOpen && (
            <div
              role="region"
              aria-label="System status details"
              className="absolute right-0 mt-2 w-72 rounded-lg border border-[#E5E5DE] bg-[#FFFFFF] p-3.5 shadow-lg"
            >
              <div className="flex items-center justify-between border-b border-[#E5E5DE] pb-2.5">
                <span className="text-xs font-semibold text-[#202824]">Enclave Status</span>
                <span className="font-mono text-[11px] text-[#69736D]">
                  mode: {mode || "offline"}
                </span>
              </div>
              <div className="mt-2.5 space-y-2 text-xs text-[#69736D]">
                <p>
                  {connectionState === "connected"
                    ? "FastAPI backend and SQLite storage are reachable on localhost."
                    : connectionState === "checking"
                      ? "Probing local VERITAS control plane..."
                      : "Local FastAPI backend is offline. Start services via ./scripts/start_all.sh."}
                </p>
                {lastCheckedAt && (
                  <p className="font-mono text-[11px] text-[#929A94] tabular-nums">
                    Last checked: {new Date(lastCheckedAt).toLocaleTimeString()}
                  </p>
                )}
              </div>
              <div className="mt-3 flex items-center justify-between gap-2 border-t border-[#E5E5DE] pt-2.5">
                {!isInvestigator ? (
                  <Link
                    to="/settings"
                    onClick={() => setStatusMenuOpen(false)}
                    className="text-[11px] font-medium text-[#347A6A] hover:text-[#286454]"
                  >
                    Open Settings →
                  </Link>
                ) : (
                  <span className="text-[11px] text-[#929A94]">Server-verified session</span>
                )}
                <button
                  type="button"
                  onClick={() => {
                    onRefreshHealth();
                    setStatusMenuOpen(false);
                  }}
                  className="vt-btn-secondary inline-flex items-center gap-1 px-2 py-1 text-[11px]"
                >
                  <RefreshCw aria-hidden="true" className="h-3 w-3" />
                  <span>Refresh</span>
                </button>
              </div>
            </div>
          )}
        </div>

        {/* Authenticated Server-Verified Role Indicator */}
        <div
          aria-label="Authenticated operator role"
          className="inline-flex h-8 items-center gap-1.5 rounded-md border border-[#347A6A]/25 bg-[#E8F1ED] px-2.5 text-xs font-medium text-[#202824]"
        >
          <ShieldCheck aria-hidden="true" className="h-3.5 w-3.5 text-[#347A6A]" />
          <span>{roleLabel}</span>
          {authUser?.username && (
            <span className="hidden font-mono text-[11px] text-[#69736D] sm:inline">
              · {authUser.username}
            </span>
          )}
        </div>

        {onSignOut && (
          <button
            type="button"
            onClick={onSignOut}
            aria-label="Sign out"
            title="Sign out and switch operator role"
            className="vt-btn-secondary inline-flex h-8 items-center gap-1.5 px-2.5 text-xs text-[#69736D] hover:text-[#202824]"
          >
            <LogOut aria-hidden="true" className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">Sign Out</span>
          </button>
        )}

        {isInvestigator ? (
          <Link
            to="/investigations/new"
            className="vt-btn-primary inline-flex h-8 items-center gap-1.5 px-3 text-xs"
          >
            <PlusCircle aria-hidden="true" className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">New Investigation</span>
            <span className="sm:hidden">Investigate</span>
          </Link>
        ) : (
          <Link
            to="/documents"
            className="vt-btn-primary inline-flex h-8 items-center gap-1.5 px-3 text-xs"
          >
            <Lock aria-hidden="true" className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">Encrypt Document</span>
            <span className="sm:hidden">Encrypt</span>
          </Link>
        )}
      </div>
    </header>
  );
}
