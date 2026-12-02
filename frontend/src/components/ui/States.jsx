import { AlertTriangle, Inbox, Loader2, RefreshCw } from "lucide-react";

export function LoadingState({ label = "Loading live telemetry..." }) {
  return (
    <div
      role="status"
      aria-live="polite"
      className="flex flex-col items-center justify-center gap-3 rounded-lg border border-[#1c2638] bg-[#0b101b] px-5 py-10 text-center"
    >
      <Loader2 aria-hidden="true" className="h-6 w-6 animate-spin text-sky-400" />
      <p className="text-sm text-[#93a3ba]">{label}</p>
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
    <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-[#26344b] bg-[#080d17] px-5 py-10 text-center">
      <div className="flex h-11 w-11 items-center justify-center rounded-lg border border-[#1c2638] bg-[#101726] text-sky-400">
        <Icon aria-hidden="true" className="h-5 w-5" />
      </div>
      <h3 className="mt-3 text-sm font-semibold text-[#eef2f7]">{title}</h3>
      {description && (
        <p className="mx-auto mt-1.5 max-w-md text-xs leading-relaxed text-[#93a3ba]">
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
      className="flex flex-wrap items-start justify-between gap-3 rounded-lg border border-rose-500/35 bg-rose-500/10 p-4 text-sm text-rose-200"
    >
      <div className="flex min-w-0 items-start gap-2.5">
        <AlertTriangle aria-hidden="true" className="mt-0.5 h-4.5 w-4.5 shrink-0 text-rose-400" />
        <div className="min-w-0">
          <p className="font-semibold text-rose-100">{title}</p>
          <p className="mt-0.5 break-words text-xs text-rose-200/90">{message}</p>
        </div>
      </div>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="vt-action-btn inline-flex items-center gap-1.5 rounded-md border border-rose-500/40 bg-rose-950/60 px-3 py-1.5 text-xs font-medium text-rose-100 hover:bg-rose-900/60"
        >
          <RefreshCw aria-hidden="true" className="h-3.5 w-3.5" />
          <span>Retry</span>
        </button>
      )}
    </div>
  );
}
