// SPDX-License-Identifier: AGPL-3.0-only

import type { SVGProps } from "react";
import styles from "./SeverityGlyph.module.css";

export type VircaSeverity = "normal" | "minor" | "read" | "low" | "warning" | "medium" | "write" | "change" | "major" | "high" | "critical" | "destructive";

export function normalizeSeverity(raw?: string | null): "normal" | "warning" | "major" | "critical" {
  const s = (raw || "normal").toLowerCase();
  if (s === "critical" || s === "destructive") return "critical";
  if (s === "major" || s === "high") return "major";
  if (s === "warning" || s === "medium" || s === "write" || s === "change") return "warning";
  return "normal";
}

export function isHighRiskSeverity(severity?: string | null): boolean {
  const n = normalizeSeverity(severity);
  return n === "major" || n === "critical";
}

export interface SeverityGlyphProps extends Omit<SVGProps<SVGSVGElement>, "width" | "height"> {
  severity?: string | null;
  size?: number;
}

/**
 * O4 Redundant Coding Glyph (DS3 / WCAG 1.4.1):
 * - warning: outlined triangle (line grammar)
 * - major / critical: filled octagon (fill grammar)
 */
export function SeverityGlyph({ severity, size = 13, className, ...props }: SeverityGlyphProps) {
  const highRisk = isHighRiskSeverity(severity);

  if (highRisk) {
    return (
      <svg
        xmlns="http://www.w3.org/2000/svg"
        viewBox="0 0 14 14"
        width={size}
        height={size}
        aria-hidden="true"
        className={className}
        data-glyph="octagon-filled"
        {...props}
      >
        <path
          fillRule="evenodd"
          fill="currentColor"
          d="M4.5 1h5L13 4.5v5L9.5 13h-5L1 9.5v-5ZM6.25 3.6h1.5v4.3h-1.5ZM6.25 9.1h1.5v1.5h-1.5Z"
        />
      </svg>
    );
  }

  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 14 14"
      width={size}
      height={size}
      aria-hidden="true"
      className={className}
      data-glyph="triangle-outlined"
      {...props}
    >
      <path
        d="M7 1.9 12.6 11.9H1.4Z"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.35"
        strokeLinejoin="round"
      />
      <path
        d="M7 5.6v3"
        stroke="currentColor"
        strokeWidth="1.35"
        strokeLinecap="round"
      />
      <circle cx="7" cy="10.2" r="0.75" fill="currentColor" />
    </svg>
  );
}

export interface SeverityBadgeProps {
  severity?: string | null;
  compact?: boolean;
  label?: string;
  className?: string;
}

export function SeverityBadge({ severity, compact = false, label, className }: SeverityBadgeProps) {
  const norm = normalizeSeverity(severity);
  const display = label ?? (severity ? severity.toLowerCase() : "normal");

  if (norm === "normal") {
    return (
      <span
        className={[styles.badge, styles.normal, compact ? styles.compact : "", className ?? ""]
          .filter(Boolean)
          .join(" ")}
        data-severity={norm}
      >
        {display}
      </span>
    );
  }

  const toneClass = norm === "critical" ? styles.critical : norm === "major" ? styles.major : styles.warning;
  const highRisk = isHighRiskSeverity(norm);

  return (
    <span
      className={[styles.badge, toneClass, compact ? styles.compact : "", className ?? ""]
        .filter(Boolean)
        .join(" ")}
      data-severity={norm}
      data-variant={highRisk ? "filled" : "outlined"}
    >
      <SeverityGlyph severity={norm} size={compact ? 11 : 12} />
      {display}
    </span>
  );
}
