import { Filter, Search } from "lucide-react";

/**
 * Shared search input + optional select filter bar for directories and audit tables.
 */
export function SearchFilterBar({
  searchId,
  searchValue,
  searchPlaceholder = "Search...",
  searchLabel = "Search records",
  onSearchChange,
  onSubmit = null,
  filterId = null,
  filterValue = "",
  filterLabel = "Filter status",
  filterOptions = [],
  onFilterChange = null,
  submitLabel = "Search",
  className = "",
}) {
  const Wrapper = onSubmit ? "form" : "div";

  return (
    <Wrapper
      onSubmit={onSubmit || undefined}
      className={`flex flex-wrap items-center gap-2.5 border-b border-[#E5E5DE] bg-[#FFFFFF] px-5 py-3.5 ${className}`}
    >
      <div className="relative min-w-[14rem] flex-1">
        <Search
          aria-hidden="true"
          className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#929A94]"
        />
        <label htmlFor={searchId} className="sr-only">
          {searchLabel}
        </label>
        <input
          id={searchId}
          type="search"
          value={searchValue}
          onChange={(e) => onSearchChange(e.target.value)}
          placeholder={searchPlaceholder}
          className="vt-input w-full py-2 pl-8 pr-3 text-xs"
        />
      </div>

      {filterOptions.length > 0 && onFilterChange && (
        <div className="flex items-center gap-2 rounded-md border border-[#E5E5DE] bg-[#FFFFFF] px-2.5 py-1.5 focus-within:border-[#347A6A]">
          <Filter aria-hidden="true" className="h-3.5 w-3.5 text-[#69736D]" />
          <label htmlFor={filterId || `${searchId}-filter`} className="sr-only">
            {filterLabel}
          </label>
          <select
            id={filterId || `${searchId}-filter`}
            value={filterValue}
            onChange={(e) => onFilterChange(e.target.value)}
            className="bg-transparent text-xs text-[#202824] focus:outline-none"
          >
            {filterOptions.map((opt) => (
              <option key={opt.value} value={opt.value} className="bg-[#FFFFFF] text-[#202824]">
                {opt.label}
              </option>
            ))}
          </select>
        </div>
      )}

      {onSubmit && (
        <button
          type="submit"
          className="vt-btn-secondary px-3 py-2 text-xs"
        >
          {submitLabel}
        </button>
      )}
    </Wrapper>
  );
}
