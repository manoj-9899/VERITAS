import { AlertTriangle, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";

/**
 * Accessible native modal <dialog> for confirming destructive or security-sensitive actions.
 */
export function ConfirmDialog({
  open,
  title,
  description,
  confirmLabel = "Confirm",
  cancelLabel = "Cancel",
  tone = "danger",
  reasonLabel = null,
  reasonPlaceholder = "",
  isSubmitting = false,
  onConfirm,
  onCancel,
}) {
  const dialogRef = useRef(null);
  const [reason, setReason] = useState("");

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (open) {
      setReason("");
      if (!dialog.open && typeof dialog.showModal === "function") {
        dialog.showModal();
      }
    } else if (dialog.open && typeof dialog.close === "function") {
      dialog.close();
    }
  }, [open]);

  if (!open) return null;

  const confirmClasses =
    tone === "danger"
      ? "border-rose-500/50 bg-rose-600 text-white hover:bg-rose-500"
      : "border-sky-500/50 bg-[#0284c7] text-white hover:bg-sky-500";

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby="confirm-dialog-title"
      onClose={onCancel}
      onClick={(event) => {
        if (event.target === dialogRef.current && !isSubmitting) onCancel();
      }}
      className="veritas-modal shadow-2xl"
    >
      <div className="p-5 sm:p-6">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-start gap-3">
            <div
              className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border ${
                tone === "danger"
                  ? "border-rose-500/35 bg-rose-500/10 text-rose-400"
                  : "border-sky-500/35 bg-sky-500/10 text-sky-400"
              }`}
            >
              <AlertTriangle aria-hidden="true" className="h-4.5 w-4.5" />
            </div>
            <div>
              <h2 id="confirm-dialog-title" className="text-base font-semibold text-[#eef2f7]">
                {title}
              </h2>
              <p className="mt-1 text-xs leading-relaxed text-[#93a3ba]">{description}</p>
            </div>
          </div>
          <button
            type="button"
            disabled={isSubmitting}
            onClick={onCancel}
            aria-label="Close confirmation dialog"
            className="rounded-md border border-[#1c2638] p-1.5 text-[#93a3ba] hover:border-[#2b3b57] hover:text-slate-100"
          >
            <X aria-hidden="true" className="h-4 w-4" />
          </button>
        </div>

        {reasonLabel && (
          <div className="mt-4">
            <label htmlFor="confirm-dialog-reason" className="block text-xs font-medium text-slate-300">
              {reasonLabel}
            </label>
            <input
              id="confirm-dialog-reason"
              type="text"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder={reasonPlaceholder}
              disabled={isSubmitting}
              className="mt-1.5 w-full rounded-md border border-[#26344b] bg-[#060911] px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500"
            />
          </div>
        )}

        <div className="mt-5 flex flex-wrap justify-end gap-2.5 border-t border-[#1c2638] pt-4">
          <button
            type="button"
            disabled={isSubmitting}
            onClick={onCancel}
            className="vt-action-btn rounded-md border border-[#26344b] bg-[#101726] px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-[#394b69] hover:bg-[#162033]"
          >
            {cancelLabel}
          </button>
          <button
            type="button"
            disabled={isSubmitting}
            onClick={() => onConfirm(reason)}
            className={`vt-action-btn rounded-md border px-3.5 py-2 text-xs font-semibold disabled:opacity-50 ${confirmClasses}`}
          >
            {isSubmitting ? "Processing..." : confirmLabel}
          </button>
        </div>
      </div>
    </dialog>
  );
}
