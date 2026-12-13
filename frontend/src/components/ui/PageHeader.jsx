/**
 * Consistent editorial header with Newsreader <h1>, concise 1-line description,
 * and right-aligned contextual actions. Breadcrumbs live in TopHeader to avoid duplication.
 */
export function PageHeader({
  title,
  description,
  actions = null,
}) {
  return (
    <header className="flex flex-col gap-4 md:flex-row md:items-end md:justify-between">
      <div className="min-w-0 flex-1 space-y-1.5">
        <h1 className="font-headline text-[1.875rem] font-medium leading-tight tracking-[-0.02em] text-[#202824]">
          {title}
        </h1>
        {description && (
          <p className="max-w-3xl break-words text-sm leading-relaxed text-[#69736D]">
            {description}
          </p>
        )}
      </div>

      {actions && (
        <div className="flex shrink-0 flex-wrap items-center gap-2.5">{actions}</div>
      )}
    </header>
  );
}
