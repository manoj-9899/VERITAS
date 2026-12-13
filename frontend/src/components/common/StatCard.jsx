const DOT_MAP = {
  sky: "bg-[#347A6A]",
  emerald: "bg-[#27845B]",
  amber: "bg-[#B7791F]",
  rose: "bg-[#C34D4D]",
  neutral: "bg-[#929A94]",
};

/**
 * Compact Light Editorial metric card with clear label, tabular numeral readout, and factual note.
 */
export function StatCard({
  title,
  value,
  note,
  milestone,
  icon: Icon,
  tone = "sky",
  showDot = false,
}) {
  const dotClass = DOT_MAP[tone] || DOT_MAP.sky;

  return (
    <article className="veritas-panel veritas-surface-border flex flex-col justify-between p-5">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-[11px] font-semibold uppercase tracking-[0.06em] text-[#69736D]">
            {title}
          </p>
          <p className="mt-3 truncate text-2xl font-semibold tracking-[-0.02em] text-[#202824] tabular-nums">
            {value}
          </p>
        </div>
        {Icon && (
          <div className="shrink-0 rounded-md border border-[#E5E5DE] bg-[#F7F6F2] p-2 text-[#347A6A]">
            <Icon aria-hidden="true" className="h-4 w-4" />
          </div>
        )}
      </div>

      <div className="mt-4 flex flex-wrap items-center justify-between gap-2 text-xs">
        <span className="inline-flex items-center gap-1.5 text-[#929A94]">
          {showDot && (
            <span aria-hidden="true" className={`h-1.5 w-1.5 shrink-0 rounded-full ${dotClass}`} />
          )}
          <span>{note}</span>
        </span>
        {milestone && (
          <span className="rounded border border-[#E5E5DE] bg-[#F7F6F2] px-2 py-0.5 font-mono text-[11px] text-[#69736D]">
            {milestone}
          </span>
        )}
      </div>
    </article>
  );
}
