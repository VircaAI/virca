// SPDX-License-Identifier: AGPL-3.0-only

import type { ReactNode } from "react";
import { SeverityBadge, type VircaSeverity } from "../icons/SeverityGlyph";
import styles from "./ConstrainedPrimitives.module.css";

type ForbiddenStyleEscape = { className?: never; style?: never };
type Tone = "ok" | "warn" | "major" | "accent";

export type SurfaceSectionProps = ForbiddenStyleEscape & {
  title?: ReactNode;
  subtitle?: ReactNode;
  badge?: ReactNode;
  action?: ReactNode;
  divider?: boolean;
  tone?: "default" | "warn" | "major";
  testId?: string;
  children: ReactNode;
};

export function SurfaceSection({
  title, subtitle, badge, action, divider = true, tone = "default", testId, children,
}: SurfaceSectionProps) {
  return (
    <section className={styles.section} data-tone={tone} data-divider={divider} data-testid={testId}>
      {[title, subtitle, badge, action].some((part) => part != null) && (
        <header className={styles.header}>
          <div>
            <div className={styles.heading}>{title}{badge}</div>
            {subtitle != null && <div className={styles.subtitle}>{subtitle}</div>}
          </div>
          {action}
        </header>
      )}
      {children}
    </section>
  );
}

export interface MetricStripItem {
  label: string;
  value: ReactNode;
  detail?: ReactNode;
  tone?: "default" | Tone;
  onClick?: () => void;
  testId?: string;
}

export type MetricStripProps = ForbiddenStyleEscape & {
  items: readonly MetricStripItem[];
  columns?: 2 | 3 | 4;
  size?: "compact" | "kpi";
  testId?: string;
};

export function MetricStrip({ items, columns, size = "kpi", testId }: MetricStripProps) {
  return (
    <div className={styles.strip} data-columns={columns ?? Math.min(items.length, 4)}
      data-size={size} data-testid={testId}>
      {items.map(({ label, value, detail, tone, onClick, testId }) => {
        const content = (
          <>
            <span className={styles.meta}>{label}</span>
            <span className={styles.value} data-tone={tone}>{value}</span>
            {detail != null && <span className={styles.meta}>{detail}</span>}
          </>
        );
        return onClick ? (
          <button key={label} type="button" className={styles.cell} data-testid={testId} onClick={onClick}>
            {content}
          </button>
        ) : (
          <div key={label} className={styles.cell} data-testid={testId}>{content}</div>
        );
      })}
    </div>
  );
}

export type StatusTagProps = ForbiddenStyleEscape & {
  label?: string;
  compact?: boolean;
  testId?: string;
  children?: ReactNode;
} & (
  | { severity?: undefined; tone?: Tone | "neutral" }
  | { severity: VircaSeverity; tone?: never }
);

export function StatusTag({ severity, tone, label, compact, testId, children }: StatusTagProps) {
  if (severity !== undefined) {
    const text = typeof children === "string" || typeof children === "number";
    return (
      <span className={styles.pill} data-testid={testId}>
        <SeverityBadge severity={severity} compact={compact} label={label ?? (text ? String(children) : undefined)} />
        {!text && children}
      </span>
    );
  }
  return (
    <span className={styles.tag} data-tone={tone ?? "neutral"} data-testid={testId}>
      <span className={styles.dot} aria-hidden="true" />
      {children ?? label}
    </span>
  );
}

export type DisclosurePanelProps = ForbiddenStyleEscape & {
  title: ReactNode;
  summaryMeta?: ReactNode;
  defaultOpen?: boolean;
  testId?: string;
  children: ReactNode;
};

export function DisclosurePanel({ title, summaryMeta, defaultOpen, testId, children }: DisclosurePanelProps) {
  return (
    <details className={styles.panel} open={defaultOpen} data-testid={testId}>
      <summary>
        {title}
        {summaryMeta != null && <span className={styles.meta}>{summaryMeta}</span>}
      </summary>
      <div className={styles.content}>{children}</div>
    </details>
  );
}
