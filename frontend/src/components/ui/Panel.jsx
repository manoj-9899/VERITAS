/**
 * Reusable elevated surface container with crisp hairline border and editorial header.
 */
export function Panel({
  title,
  subtitle = null,
  icon: Icon = null,
  badge = null,
  actions = null,
  headingId = undefined,
  className = "",
  noPadding = false,
  children,
}) {
  return (
    <section
      aria-labelledby={headingId}
      className={`veritas-panel veritas-surface-border overflow-hidden ${className}`}
    >
      {(title || actions || badge) && (
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E5E5DE] bg-[#FFFFFF] px-5 py-4">
          <div className="flex min-w-0 items-center gap-2.5">
            {Icon && (
              <Icon aria-hidden="true" className="h-4.5 w-4.5 shrink-0 text-[#347A6A]" />
            )}
            <div className="min-w-0">
              {title && (
                <h2
                  id={headingId}
                  className="font-headline text-[18px] font-medium leading-snug tracking-[-0.015em] text-[#202824]"
                >
                  {title}
                </h2>
              )}
              {subtitle && (
                <p className="mt-0.5 text-xs text-[#69736D]">{subtitle}</p>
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

      <div className={noPadding ? "" : "p-5"}>{children}</div>
    </section>
  );
}
