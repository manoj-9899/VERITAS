import { ChevronRight } from "lucide-react";
import { Link } from "react-router";

/**
 * Consistent responsive header with breadcrumb context, semantic <h1>, and action slot.
 */
export function PageHeader({
  title,
  description,
  breadcrumbs = [],
  actions = null,
}) {
  return (
    <div className="flex flex-col gap-4 border-b border-[#1c2638] pb-5 md:flex-row md:items-end md:justify-between">
      <div className="min-w-0 flex-1">
        {breadcrumbs.length > 0 && (
          <nav aria-label="Breadcrumb" className="mb-2 flex flex-wrap items-center gap-1.5 text-xs text-[#93a3ba]">
            {breadcrumbs.map((crumb, idx) => (
              <span key={`${crumb.label}-${idx}`} className="inline-flex items-center gap-1.5">
                {idx > 0 && <ChevronRight aria-hidden="true" className="h-3.5 w-3.5 text-slate-600" />}
                {crumb.to ? (
                  <Link
                    to={crumb.to}
                    className="rounded px-1 py-0.5 text-[#93a3ba] transition-colors hover:text-sky-300"
                  >
                    {crumb.label}
                  </Link>
                ) : (
                  <span className="text-slate-300">{crumb.label}</span>
                )}
              </span>
            ))}
          </nav>
        )}

        <h1 className="text-[clamp(1.375rem,1.8vw,1.625rem)] font-semibold tracking-[-0.02em] text-[#eef2f7]">
          {title}
        </h1>
        {description && (
          <p className="mt-1.5 max-w-3xl break-words text-sm leading-relaxed text-[#93a3ba]">
            {description}
          </p>
        )}
      </div>

      {actions && (
        <div className="flex shrink-0 flex-wrap items-center gap-2.5">{actions}</div>
      )}
    </div>
  );
}
