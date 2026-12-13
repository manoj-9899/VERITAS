import { AlertTriangle, CheckCircle2, Info, X } from "lucide-react";
import { createContext, useCallback, useContext, useState } from "react";

const ToastContext = createContext({
  pushToast: () => {},
});

const TONE_CLASSES = {
  success: {
    box: "border-[#E5E5DE] border-l-[3px] border-l-[#27845B] bg-[#FFFFFF] text-[#202824]",
    Icon: CheckCircle2,
    iconClass: "text-[#27845B]",
  },
  error: {
    box: "border-[#E5E5DE] border-l-[3px] border-l-[#C34D4D] bg-[#FFFFFF] text-[#202824]",
    Icon: AlertTriangle,
    iconClass: "text-[#C34D4D]",
  },
  info: {
    box: "border-[#E5E5DE] border-l-[3px] border-l-[#4779A8] bg-[#FFFFFF] text-[#202824]",
    Icon: Info,
    iconClass: "text-[#4779A8]",
  },
};

export function ToastProvider({ children }) {
  const [toasts, setToasts] = useState([]);

  const dismiss = useCallback((id) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const pushToast = useCallback(
    ({ title, message = "", tone = "info", durationMs = 4500 }) => {
      const id = `${Date.now()}-${Math.random().toString(16).slice(2)}`;
      setToasts((prev) => [...prev.slice(-3), { id, title, message, tone }]);
      if (durationMs > 0) {
        setTimeout(() => dismiss(id), durationMs);
      }
    },
    [dismiss]
  );

  return (
    <ToastContext.Provider value={{ pushToast }}>
      {children}
      <div
        aria-live="polite"
        aria-label="Notifications"
        className="pointer-events-none fixed bottom-4 right-4 z-50 flex w-full max-w-sm flex-col gap-2 px-4 sm:px-0"
      >
        {toasts.map((toast) => {
          const style = TONE_CLASSES[toast.tone] || TONE_CLASSES.info;
          const Icon = style.Icon;
          return (
            <div
              key={toast.id}
              role="status"
              className={`pointer-events-auto flex items-start justify-between gap-3 rounded-lg border p-3.5 shadow-lg ${style.box}`}
            >
              <div className="flex min-w-0 items-start gap-2.5">
                <Icon aria-hidden="true" className={`mt-0.5 h-4 w-4 shrink-0 ${style.iconClass}`} />
                <div className="min-w-0">
                  <p className="text-xs font-semibold text-[#202824]">{toast.title}</p>
                  {toast.message && (
                    <p className="mt-0.5 break-words text-[11px] text-[#69736D]">{toast.message}</p>
                  )}
                </div>
              </div>
              <button
                type="button"
                onClick={() => dismiss(toast.id)}
                aria-label="Dismiss notification"
                className="rounded p-0.5 text-[#929A94] hover:text-[#202824]"
              >
                <X aria-hidden="true" className="h-3.5 w-3.5" />
              </button>
            </div>
          );
        })}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast() {
  return useContext(ToastContext);
}
