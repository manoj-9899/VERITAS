import { AlertTriangle, Inbox, Loader2, RefreshCw } from "lucide-react";

export function LoadingState({ label = "Loading live telemetry..." }) {
  return (
    <div
      role="status"
      aria-live="polite"
      className="flex flex-col items-center justify-center gap-3 rounded-lg border border-[#E5E5DE] bg-[#FFFFFF] px-5 py-10 text-center"
    >
      <Loader2 aria-hidden="true" className="h-5 w-5 animate-spin text-[#347A6A]" />
      <p className="text-sm text-[#69736D]">{label}</p>
    </div>
  );
}

export function EmptyState({
  icon: Icon = Inbox,
  title,
  description,
  action = null,
}) {
  return (
    <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-[#E5E5DE] bg-[#F7F6F2] px-5 py-10 text-center">
      <div className="flex h-10 w-10 items-center justify-center rounded-md border border-[#347A6A]/20 bg-[#E8F1ED] text-[#347A6A]">
        <Icon aria-hidden="true" className="h-4.5 w-4.5" />
      </div>
      <h3 className="mt-3 text-sm font-medium text-[#202824]">{title}</h3>
      {description && (
        <p className="mx-auto mt-1.5 max-w-md text-xs leading-relaxed text-[#69736D]">
          {description}
        </p>
      )}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function ErrorBanner({ title = "Operation failed", message, onRetry = null }) {
  if (!message) return null;
  return (
    <div
      role="alert"
      className="flex flex-wrap items-start justify-between gap-3 rounded-lg border border-[#C34D4D]/25 bg-[#FCEAEA] p-4 text-sm text-[#202824]"
    >
      <div className="flex min-w-0 items-start gap-2.5">
        <AlertTriangle aria-hidden="true" className="mt-0.5 h-4.5 w-4.5 shrink-0 text-[#C34D4D]" />
        <div className="min-w-0">
          <p className="font-medium text-[#202824]">{title}</p>
          <p className="mt-0.5 break-words text-xs text-[#69736D]">{message}</p>
        </div>
      </div>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="vt-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"
        >
          <RefreshCw aria-hidden="true" className="h-3.5 w-3.5 text-[#C34D4D]" />
          <span>Retry</span>
        </button>
      )}
    </div>
  );
}
