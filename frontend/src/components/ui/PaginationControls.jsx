/**
 * Shared pagination footer for directory and history tables.
 */
export function PaginationControls({
  page,
  totalPages,
  summaryText = null,
  onPrev,
  onNext,
  padded = false,
}) {
  if (totalPages <= 1 && !summaryText) return null;

  return (
    <div
      className={`flex flex-wrap items-center justify-between gap-3 border-t border-[#E5E5DE] text-xs text-[#69736D] ${
        padded ? "bg-[#FFFFFF] px-5 py-3" : "mt-4 pt-3"
      }`}
    >
      <span className="tabular-nums">
        {summaryText || `Page ${page} of ${totalPages}`}
      </span>
      {totalPages > 1 && (
        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={page <= 1}
            onClick={onPrev}
            className="vt-btn-secondary px-3 py-1 text-xs disabled:opacity-40"
          >
            Previous
          </button>
          <button
            type="button"
            disabled={page >= totalPages}
            onClick={onNext}
            className="vt-btn-secondary px-3 py-1 text-xs disabled:opacity-40"
          >
            Next
          </button>
        </div>
      )}
    </div>
  );
}
