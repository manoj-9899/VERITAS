const TONE_MAP = {
  sky: {
    bar: "border-t-sky-500/60",
    iconBox: "border-sky-500/25 bg-sky-500/10 text-sky-400",
  },
  emerald: {
    bar: "border-t-emerald-500/60",
    iconBox: "border-emerald-500/25 bg-emerald-500/10 text-emerald-400",
  },
  amber: {
    bar: "border-t-amber-500/60",
    iconBox: "border-amber-500/25 bg-amber-500/10 text-amber-400",
  },
  rose: {
    bar: "border-t-rose-500/60",
    iconBox: "border-rose-500/25 bg-rose-500/10 text-rose-400",
  },
  neutral: {
    bar: "border-t-[#2b3b57]",
    iconBox: "border-[#26344b] bg-[#101726] text-slate-300",
  },
};

/**
 * Calibrated instrument telemetry metric card with tabular numeric readout.
 */
export function StatCard({
  title,
  value,
  note,
  milestone,
  icon: Icon,
  tone = "sky",
}) {
  const palette = TONE_MAP[tone] || TONE_MAP.sky;

  return (
    <article
      className={`veritas-panel veritas-surface-border border-t-2 p-4 sm:p-5 transition-colors hover:border-[#2b3b57] ${palette.bar}`}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-[#93a3ba]">
            {title}
          </p>
          <p className="mt-2 truncate font-mono text-2xl font-semibold tracking-tight text-[#eef2f7] tabular-nums">
            {value}
          </p>
        </div>
        {Icon && (
          <div className={`shrink-0 rounded-lg border p-2.5 ${palette.iconBox}`}>
            <Icon aria-hidden="true" className="h-4.5 w-4.5" />
          </div>
        )}
      </div>
      <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-[#1c2638] pt-3 text-xs">
        <span className="text-[#93a3ba]">{note}</span>
        {milestone && (
          <span className="rounded border border-[#26344b] bg-[#101726] px-2 py-0.5 font-mono text-[11px] text-slate-300">
            {milestone}
          </span>
        )}
      </div>
    </article>
  );
}
