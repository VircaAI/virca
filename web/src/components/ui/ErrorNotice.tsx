// SPDX-License-Identifier: AGPL-3.0-only

import { CircleAlert } from "lucide-react";
import type { ReactNode } from "react";
import { cn } from "../../lib/format";
import { Button } from "./Button";

export function ErrorNotice({ children, onRetry, className }: {
  children: ReactNode;
  onRetry?: () => void;
  className?: string;
}) {
  return (
    <div
      role="alert"
      className={cn(
        "flex flex-wrap items-center gap-2 rounded-[var(--r-md)] border border-[var(--major-line)] bg-[var(--major-surface)] px-3 py-2 text-xs text-[var(--major-ink)]",
        className,
      )}
    >
      <div className="flex min-w-0 flex-1 items-start gap-2">
        <CircleAlert aria-hidden="true" className="mt-px size-4 shrink-0" />
        <span className="[overflow-wrap:anywhere]">{children}</span>
      </div>
      {onRetry && <Button size="sm" onClick={onRetry}>Retry</Button>}
    </div>
  );
}
