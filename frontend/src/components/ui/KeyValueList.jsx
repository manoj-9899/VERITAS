/**
 * Shared key-value metadata row matching VERITAS Light Editorial vertical cadence.
 */
export function KeyValueRow({ label, children, labelWidthClass = "sm:grid-cols-[12rem_1fr]" }) {
  return (
    <div className={`grid gap-1 border-b border-[#E5E5DE] py-2.5 last:border-b-0 ${labelWidthClass} sm:items-start sm:gap-4`}>
      <dt className="text-xs font-medium text-[#69736D]">{label}</dt>
      <dd className="min-w-0 text-xs text-[#202824]">{children}</dd>
    </div>
  );
}
