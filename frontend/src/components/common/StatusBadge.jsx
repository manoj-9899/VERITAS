import { CheckCircle2, Clock, Loader2, WifiOff } from "lucide-react";

const VARIANT_STYLES = {
  connected: {
    classes: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
    Icon: CheckCircle2,
  },
  disconnected: {
    classes: "border-rose-500/30 bg-rose-500/10 text-rose-300",
    Icon: WifiOff,
  },
  checking: {
    classes: "border-sky-500/30 bg-sky-500/10 text-sky-300",
    Icon: Loader2,
    spin: true,
  },
  neutral: {
    classes: "border-slate-700 bg-slate-800/70 text-slate-300",
    Icon: Clock,
  },
  active: {
    classes: "border-sky-500/30 bg-sky-500/10 text-sky-300",
    Icon: CheckCircle2,
  },
};

/**
 * Accessible status pill that always pairs an icon with explicit text.
 */
export function StatusBadge({ variant = "neutral", label, className = "" }) {
  const style = VARIANT_STYLES[variant] || VARIANT_STYLES.neutral;
  const Icon = style.Icon;

  return (
    <span
      className={`veritas-surface-border inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium tracking-wide ${style.classes} ${className}`}
    >
      <Icon
        aria-hidden="true"
        className={`h-3.5 w-3.5 shrink-0 ${style.spin ? "animate-spin" : ""}`}
      />
      <span>{label}</span>
    </span>
  );
}
