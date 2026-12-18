// SPDX-License-Identifier: AGPL-3.0-only

import { Fragment } from "react";
import { Button } from "../../components/ui/Button";
export function NumberPager({
  page,
  pages,
  total,
  onChange,
}: {
  page: number;
  pages: number;
  total?: number;
  onChange: (page: number) => void;
}) {
  const last = pages - 1;
  const nums = [
    ...new Set([0, page - 2, page - 1, page, page + 1, page + 2, last].filter((n) => n >= 0 && n <= last)),
  ].sort((a, b) => a - b);
  return (
    <div className="flex flex-wrap gap-1 items-center text-xs text-[var(--ink-2)]">
      {total ? <span className="mr-2">{total.toLocaleString()} in all</span> : null}
      {pages > 1 && (
        <>
          <Button size="sm" title="Previous page" disabled={page === 0} onClick={() => onChange(page - 1)}>
            {"<<"}
          </Button>
          {nums.map((n, i) => (
            <Fragment key={n}>
              {n - nums[i - 1] > 1 && <span>…</span>}
              <Button
                size="sm"
                variant={n === page ? "primary" : "secondary"}
                aria-current={n === page ? "page" : undefined}
                onClick={() => onChange(n)}
              >
                {n + 1}
              </Button>
            </Fragment>
          ))}
          <Button size="sm" title="Next page" disabled={page >= last} onClick={() => onChange(page + 1)}>
            {">>"}
          </Button>
        </>
      )}
    </div>
  );
}
