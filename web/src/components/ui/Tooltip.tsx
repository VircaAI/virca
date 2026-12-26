// SPDX-License-Identifier: AGPL-3.0-only

import type { ReactNode } from "react";
import { cn } from "../../lib/format";

/**
 * A small visible label for an icon control, shown on hover and on keyboard focus after a short
 * delay (the native title tooltip is slow and never shows on focus). The control keeps its own
 * aria-label; the tooltip is decorative (aria-hidden) so screen readers do not read it twice.
 */
export function Tooltip({ label, side = "top", children, className }: { label: string; side?: "top" | "right"; children: ReactNode; className?: string }) {
  return (
    <span className={cn("group/tt relative inline-flex", className)}>
      {children}
      <span
        role="tooltip"
        aria-hidden="true"
        className={cn(
          "pointer-events-none absolute z-50 w-max max-w-[18rem] whitespace-normal rounded-[var(--r-sm,4px)] border border-[var(--line-default)] bg-[var(--ink-1)] px-1.5 py-0.5 text-[11px] font-medium text-[var(--bg-canvas)] shadow-sm",
          "opacity-0 transition-opacity duration-100 delay-0",
          "group-hover/tt:opacity-100 group-hover/tt:delay-150 group-focus-within/tt:opacity-100 group-focus-within/tt:delay-150",
          side === "top" ? "bottom-full left-1/2 mb-1 -translate-x-1/2" : "left-full top-1/2 ml-1 -translate-y-1/2",
        )}
      >
        {label}
      </span>
    </span>
  );
}
