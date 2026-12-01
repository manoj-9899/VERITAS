import { useEffect, useRef, useState } from "react";
import { Sidebar } from "./Sidebar.jsx";
import { TopHeader } from "./TopHeader.jsx";

/**
 * Responsive application layout with persistent desktop sidebar and accessible
 * native modal <dialog> navigation drawer on mobile viewports.
 */
export function AppShell({
  pageTitle,
  connectionState,
  healthData,
  onRefreshHealth,
  children,
}) {
  const [isDrawerOpen, setIsDrawerOpen] = useState(false);
  const dialogRef = useRef(null);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    if (isDrawerOpen && !dialog.open) {
      dialog.showModal();
    } else if (!isDrawerOpen && dialog.open) {
      dialog.close();
    }
  }, [isDrawerOpen]);

  const handleDialogClick = (event) => {
    if (event.target === dialogRef.current) {
      setIsDrawerOpen(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#070b14] text-slate-100 lg:grid lg:grid-cols-[16.5rem_1fr]">
      <a href="#main-content" className="skip-link">
        Skip to main content
      </a>

      <aside className="hidden border-r border-slate-800/90 lg:sticky lg:top-0 lg:block lg:h-screen">
        <Sidebar />
      </aside>

      <dialog
        id="mobile-nav-drawer"
        ref={dialogRef}
        aria-label="Primary navigation"
        onClose={() => setIsDrawerOpen(false)}
        onClick={handleDialogClick}
        className="mobile-nav-dialog border-r border-slate-800"
      >
        <Sidebar
          showCloseButton
          onCloseMobile={() => setIsDrawerOpen(false)}
          onNavigate={() => setIsDrawerOpen(false)}
        />
      </dialog>

      <div className="flex min-w-0 flex-col">
        <TopHeader
          pageTitle={pageTitle}
          connectionState={connectionState}
          mode={healthData?.mode}
          isMobileMenuOpen={isDrawerOpen}
          onOpenMobileMenu={() => setIsDrawerOpen(true)}
          onRefreshHealth={onRefreshHealth}
        />

        <main
          id="main-content"
          tabIndex={-1}
          className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6 lg:px-8"
        >
          {children}
        </main>
      </div>
    </div>
  );
}
