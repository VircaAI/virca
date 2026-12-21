// SPDX-License-Identifier: AGPL-3.0-only

import { ChevronLeft, ChevronRight, ChevronsLeft, ChevronsRight } from "lucide-react";
import { Button } from "./Button";
import { Select } from "./Input";

/** One table footer row: page size on the left, first/prev/next/last pager on the right. */
export function PagerFooter({
  page,
  pages,
  total,
  unit,
  pageSize,
  sizes,
  onPageSize,
  onPage,
}: {
  page: number;
  pages: number;
  total: number;
  unit: string;
  pageSize: number;
  sizes: readonly number[];
  onPageSize: (n: number) => void;
  onPage: (page: number) => void;
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--border-default)] px-3 py-2 text-xs">
      <label className="flex shrink-0 items-center gap-2 whitespace-nowrap">
        <span>Rows per page</span>
        <Select aria-label="Rows per page" value={String(pageSize)} onChange={(e) => onPageSize(Number(e.target.value))} className="w-20">
          {sizes.map((n) => (
            <option key={n} value={n}>
              {n}
            </option>
          ))}
        </Select>
      </label>
      <div className="flex items-center gap-1 whitespace-nowrap">
        <Button size="sm" variant="ghost" aria-label="First page" disabled={page === 0} onClick={() => onPage(0)}>
          <ChevronsLeft className="h-3.5 w-3.5" />
        </Button>
        <Button size="sm" variant="ghost" aria-label="Previous page" disabled={page === 0} onClick={() => onPage(page - 1)}>
          <ChevronLeft className="h-3.5 w-3.5" />
        </Button>
        <span data-testid="page-info">
          Page {page + 1} of {pages} · {total} {unit}
        </span>
        <Button size="sm" variant="ghost" aria-label="Next page" disabled={page + 1 >= pages} onClick={() => onPage(page + 1)}>
          <ChevronRight className="h-3.5 w-3.5" />
        </Button>
        <Button size="sm" variant="ghost" aria-label="Last page" disabled={page + 1 >= pages} onClick={() => onPage(pages - 1)}>
          <ChevronsRight className="h-3.5 w-3.5" />
        </Button>
      </div>
    </div>
  );
}
