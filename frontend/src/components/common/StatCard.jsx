/**
 * Reusable metric summary card for the VERITAS overview grid.
 * Displays honest module readiness rather than fabricated statistics.
 */
export function StatCard({ title, value, note, milestone, icon: Icon }) {
  return (
    <article className="veritas-surface-border rounded-xl border border-slate-800 bg-[#0c1220] p-5 transition-colors hover:border-slate-700">
      <div className="flex items-start justify-between gap-3">
        <div>
          <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
            {title}
          </p>
          <p className="mt-2 font-mono text-2xl font-semibold text-slate-100">
            {value}
          </p>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-900/90 p-2.5 text-sky-400">
          <Icon aria-hidden="true" className="h-5 w-5" />
        </div>
      </div>
      <div className="mt-4 flex items-center justify-between gap-2 border-t border-slate-800/80 pt-3 text-xs">
        <span className="text-slate-400">{note}</span>
        <span className="rounded border border-slate-700/80 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-slate-300">
          {milestone}
        </span>
      </div>
    </article>
  );
}
