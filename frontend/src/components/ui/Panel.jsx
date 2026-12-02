/**
 * Reusable calibrated panel container with crisp header and optional actions.
 */
export function Panel({
  title,
  subtitle = null,
  icon: Icon = null,
  badge = null,
  actions = null,
  headingId = undefined,
  className = "",
  children,
}) {
  return (
    <section
      aria-labelledby={headingId}
      className={`veritas-panel veritas-surface-border overflow-hidden ${className}`}
    >
      {(title || actions || badge) && (
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#1c2638] bg-[#0e1524] px-5 py-3.5">
          <div className="flex min-w-0 items-center gap-2.5">
            {Icon && <Icon aria-hidden="true" className="h-4.5 w-4.5 shrink-0 text-sky-400" />}
            <div className="min-w-0">
              {title && (
                <h2
                  id={headingId}
                  className="text-[15px] font-semibold tracking-[-0.01em] text-[#eef2f7]"
                >
                  {title}
                </h2>
              )}
              {subtitle && (
                <p className="mt-0.5 text-xs text-[#93a3ba]">{subtitle}</p>
              )}
            </div>
          </div>

          {(badge || actions) && (
            <div className="flex flex-wrap items-center gap-2">
              {badge}
              {actions}
            </div>
          )}
        </div>
      )}

      <div className="p-5">{children}</div>
    </section>
  );
}
