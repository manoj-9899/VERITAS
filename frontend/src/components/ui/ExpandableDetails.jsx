import { ChevronDown } from "lucide-react";

/**
 * Collapsible disclosure panel for full cryptographic digests and raw technical fields,
 * keeping primary screens calm and legible until full inspection is needed.
 */
export function ExpandableDetails({ title = "Technical Details", children }) {
  return (
    <details className="group rounded-lg border border-[#1c2638] bg-[#080d17]">
      <summary className="flex cursor-pointer list-none items-center justify-between gap-2 px-3.5 py-2.5 text-xs font-medium text-slate-300 transition-colors hover:text-sky-300">
        <span>{title}</span>
        <ChevronDown
          aria-hidden="true"
          className="h-4 w-4 text-[#93a3ba] transition-transform duration-150 group-open:rotate-180"
        />
      </summary>
      <div className="border-t border-[#1c2638] p-3.5">{children}</div>
    </details>
  );
}
