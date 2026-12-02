import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Loader2,
  ShieldAlert,
  WifiOff,
} from "lucide-react";

const VARIANT_STYLES = {
  connected: {
    classes: "border-emerald-500/35 bg-emerald-500/10 text-emerald-300",
    Icon: CheckCircle2,
    liveDot: true,
  },
  verified: {
    classes: "border-emerald-500/35 bg-emerald-500/10 text-emerald-300",
    Icon: CheckCircle2,
  },
  active: {
    classes: "border-sky-500/35 bg-sky-500/10 text-sky-300",
    Icon: CheckCircle2,
  },
  warning: {
    classes: "border-amber-500/35 bg-amber-500/10 text-amber-300",
    Icon: AlertTriangle,
  },
  pending: {
    classes: "border-amber-500/35 bg-amber-500/10 text-amber-300",
    Icon: Clock,
  },
  error: {
    classes: "border-rose-500/35 bg-rose-500/10 text-rose-300",
    Icon: ShieldAlert,
  },
  revoked: {
    classes: "border-rose-500/35 bg-rose-500/10 text-rose-300",
    Icon: ShieldAlert,
  },
  disconnected: {
    classes: "border-rose-500/35 bg-rose-500/10 text-rose-300",
    Icon: WifiOff,
  },
  checking: {
    classes: "border-sky-500/35 bg-sky-500/10 text-sky-300",
    Icon: Loader2,
    spin: true,
  },
  neutral: {
    classes: "border-[#26344b] bg-[#101726] text-slate-300",
    Icon: Clock,
  },
};

/**
 * Accessible status pill that pairs clear semantic color with iconography and explicit text.
 */
export function StatusBadge({ variant = "neutral", label, className = "" }) {
  const style = VARIANT_STYLES[variant] || VARIANT_STYLES.neutral;
  const Icon = style.Icon;

  return (
    <span
      className={`veritas-surface-border inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-medium tracking-wide ${style.classes} ${className}`}
    >
      {style.liveDot ? (
        <span
          aria-hidden="true"
          className="vt-live-dot h-2 w-2 shrink-0 rounded-full bg-emerald-400"
        />
      ) : (
        <Icon
          aria-hidden="true"
          className={`h-3.5 w-3.5 shrink-0 ${style.spin ? "animate-spin" : ""}`}
        />
      )}
      <span>{label}</span>
    </span>
  );
}
