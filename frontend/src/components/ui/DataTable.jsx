/**
 * Shared Light Editorial table wrapper providing consistent horizontal overflow,
 * subtle secondary header surfaces, and clean hairline row dividers.
 */
export function DataTable({
  columns = [],
  minWidthClass = "min-w-full",
  children,
}) {
  return (
    <div className="overflow-x-auto">
      <table className={`w-full ${minWidthClass} border-collapse text-left text-xs`}>
        <thead>
          <tr className="border-b border-[#E5E5DE] bg-[#F0EFE9] text-[11px] font-semibold uppercase tracking-[0.06em] text-[#69736D]">
            {columns.map((col) => (
              <th
                key={col.key}
                className={`px-5 py-2.5 ${col.align === "right" ? "text-right" : ""} ${col.className || ""}`}
              >
                {col.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-[#E5E5DE] bg-[#FFFFFF]">{children}</tbody>
      </table>
    </div>
  );
}
