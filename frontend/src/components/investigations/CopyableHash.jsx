import { Check, Copy } from "lucide-react";
import { useState } from "react";

/**
 * Displays a long cryptographic hash or UUID with clean wrapping and copy-to-clipboard feedback.
 */
export function CopyableHash({ value, label = "identifier", emptyText = "—", className = "" }) {
  const [copied, setCopied] = useState(false);

  if (!value) {
    return <span className={`font-mono text-xs text-[#929A94] ${className}`}>{emptyText}</span>;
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
    <div className={`flex min-w-0 flex-wrap items-center gap-2 ${className}`}>
      <code className="min-w-0 break-all rounded border border-[#E5E5DE] bg-[#F7F6F2] px-2 py-1 font-mono text-xs text-[#202824]">
        {value}
      </code>
      <button
        type="button"
        onClick={handleCopy}
        aria-label={`Copy ${label}`}
        className="vt-btn-secondary inline-flex shrink-0 items-center gap-1 px-2 py-1 text-[11px] font-medium text-[#69736D] hover:border-[#347A6A]/40 hover:text-[#347A6A]"
      >
        {copied ? (
          <>
            <Check aria-hidden="true" className="h-3 w-3 text-[#27845B]" />
            <span className="text-[#27845B]">Copied</span>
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
