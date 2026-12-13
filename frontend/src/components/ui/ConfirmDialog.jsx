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
      ? "border-[#C34D4D] bg-[#C34D4D] text-[#FFFFFF] hover:bg-[#A93E3E]"
      : "border-[#347A6A] bg-[#347A6A] text-[#FFFFFF] hover:bg-[#286454]";

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby="confirm-dialog-title"
      onClose={onCancel}
      onClick={(event) => {
        if (event.target === dialogRef.current && !isSubmitting) onCancel();
      }}
      className="veritas-modal"
    >
      <div className="p-5 sm:p-6">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-start gap-3">
            <div
              className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-md border ${
                tone === "danger"
                  ? "border-[#C34D4D]/25 bg-[#FCEAEA] text-[#C34D4D]"
                  : "border-[#347A6A]/25 bg-[#E8F1ED] text-[#347A6A]"
              }`}
            >
              <AlertTriangle aria-hidden="true" className="h-4.5 w-4.5" />
            </div>
            <div>
              <h2 id="confirm-dialog-title" className="font-headline text-lg font-medium text-[#202824]">
                {title}
              </h2>
              <p className="mt-1 text-xs leading-relaxed text-[#69736D]">{description}</p>
            </div>
          </div>
          <button
            type="button"
            disabled={isSubmitting}
            onClick={onCancel}
            aria-label="Close confirmation dialog"
            className="rounded-md border border-[#E5E5DE] p-1.5 text-[#69736D] hover:bg-[#F0EFE9] hover:text-[#202824]"
          >
            <X aria-hidden="true" className="h-4 w-4" />
          </button>
        </div>

        {reasonLabel && (
          <div className="mt-4">
            <label htmlFor="confirm-dialog-reason" className="block text-xs font-medium text-[#202824]">
              {reasonLabel}
            </label>
            <input
              id="confirm-dialog-reason"
              type="text"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder={reasonPlaceholder}
              disabled={isSubmitting}
              className="vt-input mt-1.5 w-full px-3 py-2 text-xs"
            />
          </div>
        )}

        <div className="mt-5 flex flex-wrap justify-end gap-2.5 border-t border-[#E5E5DE] pt-4">
          <button
            type="button"
            disabled={isSubmitting}
            onClick={onCancel}
            className="vt-btn-secondary px-3.5 py-2 text-xs"
          >
            {cancelLabel}
          </button>
          <button
            type="button"
            disabled={isSubmitting}
            onClick={() => onConfirm(reason)}
            className={`vt-action-btn rounded-md border px-3.5 py-2 text-xs font-medium disabled:opacity-50 ${confirmClasses}`}
          >
            {isSubmitting ? "Processing..." : confirmLabel}
          </button>
        </div>
      </div>
    </dialog>
  );
}
