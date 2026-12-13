import { ChevronDown } from "lucide-react";

/**
 * Collapsible disclosure panel for full cryptographic digests and raw technical fields,
 * keeping primary screens calm and legible until full inspection is needed.
 */
export function ExpandableDetails({ title = "Technical Details", children }) {
  return (
    <details className="group rounded-md border border-[#E5E5DE] bg-[#F7F6F2]">
      <summary className="flex cursor-pointer list-none items-center justify-between gap-2 px-3.5 py-2.5 text-xs font-medium text-[#202824] transition-colors hover:text-[#347A6A]">
        <span>{title}</span>
        <ChevronDown
          aria-hidden="true"
          className="h-4 w-4 text-[#69736D] transition-transform duration-150 group-open:rotate-180"
        />
      </summary>
      <div className="border-t border-[#E5E5DE] bg-[#FFFFFF] p-3.5">{children}</div>
    </details>
  );
}
