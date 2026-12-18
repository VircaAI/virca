// SPDX-License-Identifier: AGPL-3.0-only

import type { HTMLAttributes, ReactNode } from "react";
import { cn } from "../../lib/format";

export function Card({ className, children, style, ...rest }: HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={cn(
        "rounded-[var(--r-xl)] border border-[var(--card-border)] bg-[var(--bg-surface)]",
        className,
      )}
      style={{ boxShadow: "var(--card-shadow)", ...style }}
      {...rest}
    >
      {children}
    </div>
  );
}

export function CardHeader({ className, children }: { className?: string; children: ReactNode }) {
  return (
    <div
      className={cn(
        "virca-card-header flex items-center justify-between gap-3 border-b border-[var(--line-subtle)] px-5 py-3",
        className,
      )}
    >
      {children}
    </div>
  );
}

export function CardTitle({ className, children, ...rest }: HTMLAttributes<HTMLHeadingElement>) {
  return (
    <h2 {...rest} className={cn("text-[length:var(--fs-head)] tracking-[-0.015em] font-semibold text-[var(--ink-1)]", className)}>
      {children}
    </h2>
  );
}

export function CardBody({ className, children }: { className?: string; children: ReactNode }) {
  return <div className={cn("virca-card-body", className)}>{children}</div>;
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description?: string;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center rounded-[var(--r-xl)] border border-dashed border-[var(--line-default)] bg-[var(--bg-surface)] px-6 py-10 text-center">
      <p className="text-[length:var(--fs-title)] font-medium text-[var(--ink-1)] m-0">{title}</p>
      {description && <p className="mt-1 text-xs text-[var(--ink-3)] max-w-md m-0">{description}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function Skeleton({ className }: { className?: string }) {
  return <div className={cn("animate-pulse rounded-[var(--r-md)] bg-[var(--bg-surface-2)]", className)} />;
}
