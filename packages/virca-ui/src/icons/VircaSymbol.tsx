// SPDX-License-Identifier: AGPL-3.0-only

import type { SVGProps } from "react";
import styles from "./VircaSymbol.module.css";

export type VircaSymbolSize = "sm" | "md" | "lg" | "xl";

const SYMBOL_SIZES: Record<VircaSymbolSize, number> = {
  sm: 20,
  md: 24,
  lg: 28,
  xl: 48,
};

export interface VircaSymbolProps extends Omit<SVGProps<SVGSVGElement>, "width" | "height"> {
  size?: VircaSymbolSize;
}

/**
 * Official standalone VIRCA geometric brand mark (no square box).
 * Inherits color via currentColor (default: var(--accent)).
 */
export function VircaSymbol({ size = "md", className, ...props }: VircaSymbolProps) {
  const width = SYMBOL_SIZES[size];
  const height = Math.round((width * 81) / 88);

  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 88 81"
      width={width}
      height={height}
      fill="currentColor"
      aria-hidden="true"
      className={className}
      {...props}
    >
      <path d="M71.4495 0.00830948C83.7663 0.00830996 91.4643 13.3417 85.3059 24.0084L57.5932 72.0084C51.531 82.5083 36.5179 82.6724 30.1759 72.5008L29.8803 72.0084L35.0765 69.0084C38.9255 75.675 48.548 75.675 52.3969 69.0083L80.1097 21.0083C83.9587 14.3416 79.1475 6.00846 71.4496 6.00843L16.0239 6.00836C8.3259 6.00836 3.51464 14.3416 7.36358 21.0083L2.16743 24.0083C-3.9909 13.3416 3.70707 0.00828161 16.0238 0.00823975L71.4495 0.00830948ZM35.0765 69.0084L29.8803 72.0084L2.16743 24.0083L7.36358 21.0083L35.0765 69.0084Z" />
      <path d="M71.4412 0C83.758 5.92653e-08 91.456 13.3334 85.2976 24.0001L72.5929 46.0046C66.5307 56.5046 51.5175 56.6689 45.1756 46.497L44.8801 46.0046L50.0762 43.0046C53.9252 49.6712 63.5477 49.6711 67.3967 43.0045L80.1014 21C83.9504 14.3333 79.1392 6.00015 71.4413 6.00012L46.0319 5.99964C38.3341 5.99984 33.5232 14.3338 37.3721 21.0004L32.176 24.0004L31.8973 23.4982C26.3486 13.088 33.6682 0.409517 45.458 0.00946375L46.0324 0.000365505L71.4412 0ZM50.0762 43.0046L44.8801 46.0046L32.176 24.0004L37.3721 21.0004L50.0762 43.0046Z" />
      <path d="M81.3111 16.0827C81.3111 10.836 77.0578 6.5827 71.8111 6.5827C66.5644 6.5827 62.3111 10.836 62.3111 16.0827C62.3111 21.3294 66.5644 25.5827 71.8111 25.5827V31.5827C63.2507 31.5827 56.3111 24.6431 56.3111 16.0827C56.3111 7.52229 63.2507 0.582703 71.8111 0.582703C80.3715 0.582703 87.3111 7.52229 87.3111 16.0827C87.3111 24.6431 80.3715 31.5827 71.8111 31.5827V25.5827C77.0578 25.5827 81.3111 21.3294 81.3111 16.0827Z" />
    </svg>
  );
}

export interface VircaBrandProps {
  wordmark?: string;
  version?: string;
  size?: VircaSymbolSize;
  className?: string;
}

export function VircaBrand({
  wordmark = "VIRCA",
  version,
  size = "md",
  className,
}: VircaBrandProps) {
  return (
    <div
      className={className ? `${styles.brand} ${className}` : styles.brand}
      data-testid="virca-brand"
    >
      <span className={styles.slot} data-testid="virca-brand-slot">
        <VircaSymbol size={size} data-testid="virca-symbol" />
      </span>
      <span className={styles.wordmark} data-testid="virca-wordmark">
        {wordmark}
      </span>
      {version && <span className={styles.version}>{version}</span>}
    </div>
  );
}
