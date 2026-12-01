import { Check, Copy } from "lucide-react";
import { useState } from "react";

/**
 * Displays a long cryptographic hash or UUID with clean wrapping and copy-to-clipboard feedback.
 */
export function CopyableHash({ value, label = "identifier", emptyText = "—", className = "" }) {
  const [copied, setCopied] = useState(false);

  if (!value) {
    return <span className={`font-mono text-xs text-slate-500 ${className}`}>{emptyText}</span>;
  }

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard API may be unavailable in non-secure contexts
    }
  };

  return (
    <div className={`flex flex-wrap items-center gap-2 min-w-0 ${className}`}>
      <code className="min-w-0 break-all rounded bg-slate-950/90 px-2 py-1 font-mono text-xs text-slate-200 border border-slate-800">
        {value}
      </code>
      <button
        type="button"
        onClick={handleCopy}
        aria-label={`Copy ${label}`}
        className="inline-flex shrink-0 items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] font-medium text-slate-300 transition-colors hover:border-sky-500/40 hover:text-sky-300"
      >
        {copied ? (
          <>
            <Check aria-hidden="true" className="h-3 w-3 text-emerald-400" />
            <span className="text-emerald-300">Copied</span>
          </>
        ) : (
          <>
            <Copy aria-hidden="true" className="h-3 w-3" />
            <span>Copy</span>
          </>
        )}
      </button>
    </div>
  );
}
