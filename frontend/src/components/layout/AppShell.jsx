import { useEffect, useRef, useState } from "react";
import { ToastProvider } from "../ui/ToastProvider.jsx";
import { Sidebar } from "./Sidebar.jsx";
import { TopHeader } from "./TopHeader.jsx";

/**
 * Fixed-viewport Light Editorial application shell on desktop:
 * - Left Sidebar (256px) and TopHeader remain pinned in place.
 * - Only #main-content scrolls vertically on desktop, preserving navigation and page context.
 * - Compact screens (< 1024px) use a native modal <dialog> drawer and sticky TopHeader.
 */
export function AppShell({
  pageTitle,
  connectionState,
  healthData,
  lastCheckedAt,
  onRefreshHealth,
  authUser = null,
  onSignOut = null,
  children,
}) {
  const [isDrawerOpen, setIsDrawerOpen] = useState(false);
  const dialogRef = useRef(null);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    if (isDrawerOpen && !dialog.open && typeof dialog.showModal === "function") {
      dialog.showModal();
    } else if (!isDrawerOpen && dialog.open && typeof dialog.close === "function") {
      dialog.close();
    }
  }, [isDrawerOpen]);

  const handleDialogClick = (event) => {
    if (event.target === dialogRef.current) {
      setIsDrawerOpen(false);
    }
  };

  return (
    <ToastProvider>
      <div className="min-h-screen bg-[#F7F6F2] text-[#202824] lg:grid lg:h-screen lg:grid-cols-[16rem_1fr] lg:overflow-hidden">
        <a href="#main-content" className="skip-link">
          Skip to main content
        </a>

        <aside className="hidden border-r border-[#E5E5DE] lg:block lg:h-screen lg:overflow-hidden">
          <Sidebar authUser={authUser} />
        </aside>

        <dialog
          id="mobile-nav-drawer"
          ref={dialogRef}
          aria-label="Primary navigation"
          onClose={() => setIsDrawerOpen(false)}
          onClick={handleDialogClick}
          className="mobile-nav-dialog border-r border-[#E5E5DE]"
        >
          <Sidebar
            authUser={authUser}
            showCloseButton
            onCloseMobile={() => setIsDrawerOpen(false)}
            onNavigate={() => setIsDrawerOpen(false)}
          />
        </dialog>

        <div className="flex min-w-0 flex-col lg:h-screen lg:overflow-hidden">
          <TopHeader
            pageTitle={pageTitle}
            connectionState={connectionState}
            mode={healthData?.mode}
            lastCheckedAt={lastCheckedAt}
            isMobileMenuOpen={isDrawerOpen}
            onOpenMobileMenu={() => setIsDrawerOpen(true)}
            onRefreshHealth={onRefreshHealth}
            authUser={authUser}
            onSignOut={onSignOut}
          />

          <main
            id="main-content"
            tabIndex={-1}
            className="flex-1 lg:overflow-y-auto"
          >
            <div className="mx-auto w-full max-w-6xl px-4 py-8 sm:px-6 lg:px-8">
              {children}
            </div>
          </main>
        </div>
      </div>
    </ToastProvider>
  );
}
