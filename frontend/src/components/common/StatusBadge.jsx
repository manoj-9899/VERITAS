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
    classes: "border-[#27845B]/25 bg-[#EAF5EF] text-[#27845B]",
    Icon: CheckCircle2,
    liveDot: true,
    dotClass: "bg-[#27845B]",
  },
  verified: {
    classes: "border-[#27845B]/25 bg-[#EAF5EF] text-[#27845B]",
    Icon: CheckCircle2,
  },
  active: {
    classes: "border-[#4779A8]/25 bg-[#EDF3F9] text-[#4779A8]",
    Icon: CheckCircle2,
  },
  warning: {
    classes: "border-[#B7791F]/25 bg-[#FDF6E7] text-[#B7791F]",
    Icon: AlertTriangle,
  },
  pending: {
    classes: "border-[#B7791F]/25 bg-[#FDF6E7] text-[#B7791F]",
    Icon: Clock,
  },
  error: {
    classes: "border-[#C34D4D]/25 bg-[#FCEAEA] text-[#C34D4D]",
    Icon: ShieldAlert,
  },
  revoked: {
    classes: "border-[#C34D4D]/25 bg-[#FCEAEA] text-[#C34D4D]",
    Icon: ShieldAlert,
  },
  disconnected: {
    classes: "border-[#C34D4D]/25 bg-[#FCEAEA] text-[#C34D4D]",
    Icon: WifiOff,
  },
  checking: {
    classes: "border-[#4779A8]/25 bg-[#EDF3F9] text-[#4779A8]",
    Icon: Loader2,
    spin: true,
  },
  neutral: {
    classes: "border-[#E5E5DE] bg-[#F0EFE9] text-[#69736D]",
    Icon: Clock,
  },
};

/**
 * Restrained semantic status pill pairing Light Editorial tints with subtle icon or dot indicators.
 */
export function StatusBadge({ variant = "neutral", label, className = "" }) {
  const style = VARIANT_STYLES[variant] || VARIANT_STYLES.neutral;
  const Icon = style.Icon;

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-[11px] font-medium tracking-wide ${style.classes} ${className}`}
    >
      {style.liveDot ? (
        <span
          aria-hidden="true"
          className={`vt-live-dot h-1.5 w-1.5 shrink-0 rounded-full ${style.dotClass}`}
        />
      ) : (
        <Icon
          aria-hidden="true"
          className={`h-3 w-3 shrink-0 ${style.spin ? "animate-spin" : ""}`}
        />
      )}
      <span>{label}</span>
    </span>
  );
}
