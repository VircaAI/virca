// SPDX-License-Identifier: AGPL-3.0-only

import { defineTheme, type DefinedTheme } from "@astryxdesign/core/theme";

export const VIRCA_FONT_SANS =
  '"Inter Variable", Inter, "Pretendard", "Apple SD Gothic Neo", system-ui, -apple-system, "Segoe UI", sans-serif';
export const VIRCA_FONT_MONO =
  'ui-monospace, "SF Mono", SFMono-Regular, Menlo, Consolas, monospace';

/**
 * Official Astryx theme for VIRCA (the vserv Web UI).
 * Every [light, dark] tuple compiles to CSS light-dark(light, dark).
 */
export const vircaTheme: DefinedTheme = defineTheme({
  name: "virca",
  tokens: {
    "--color-accent": ["#7C3AED", "#A78BFA"],
    "--color-accent-muted": ["#F5F3FF", "rgba(124, 58, 237, 0.16)"],
    "--color-on-accent": ["#FFFFFF", "#2E1065"],
    "--color-text-accent": ["#7C3AED", "#A78BFA"],
    "--color-icon-accent": ["#7C3AED", "#A78BFA"],

    "--color-background-body": ["#FAFAFA", "#09090B"],
    "--color-background-surface": ["#FFFFFF", "#18181B"],
    "--color-background-card": ["#FFFFFF", "#18181B"],
    "--color-background-muted": ["#F4F4F5", "#27272A"],
    "--color-background-popover": ["#FFFFFF", "#18181B"],
    "--color-background-inverted": ["#09090B", "#F4F4F5"],
    "--color-overlay-hover": ["rgba(9, 9, 11, 0.06)", "rgba(255, 255, 255, 0.04)"],

    "--color-text-primary": ["#09090B", "#F4F4F5"],
    "--color-text-secondary": ["#3F3F46", "#D4D4D8"],
    "--color-text-gray": ["#52525B", "#A1A1AA"],
    "--color-icon-gray": ["#52525B", "#A1A1AA"],
    "--color-text-disabled": ["#737373", "#737373"],
    "--color-icon-disabled": ["#737373", "#737373"],
    "--color-icon-primary": ["#09090B", "#F4F4F5"],
    "--color-icon-secondary": ["#3F3F46", "#D4D4D8"],

    "--color-border": ["#E4E4E7", "#3F3F46"],
    "--color-border-emphasized": ["#D4D4D8", "#52525B"],
    "--color-border-control": ["#D4D4D8", "#52525B"],

    "--color-warning": ["#F59E0B", "#F59E0B"],
    "--color-warning-muted": ["#FFFBEB", "rgba(245, 158, 11, 0.12)"],
    "--color-on-warning": ["#92400E", "#FDE68A"],
    "--color-text-yellow": ["#B45309", "#FBBF24"],

    // Astryx destructive buttons use the solid CTA pair in both modes.
    "--color-error": ["#DC2626", "#DC2626"],
    "--color-error-muted": ["#FEF2F2", "#1F1012"],
    "--color-on-error": ["#FFFFFF", "#FFFFFF"],
    "--color-text-red": ["#B91C1C", "#F87171"],

    "--color-text-error": ["#B91C1C", "#F87171"],
    "--color-text-warning": ["#B45309", "#FBBF24"],
    "--color-text-orange": ["#C2410C", "#FB923C"],
    "--color-text-info": ["#1D4ED8", "#60A5FA"],
    "--color-text-success": ["#15803D", "#22C55E"],
    "--color-info-muted": ["#EFF6FF", "rgba(59, 130, 246, 0.14)"],
    "--color-on-info-muted": ["#1D4ED8", "#60A5FA"],
    "--color-success-muted": ["#ECFDF5", "rgba(34, 197, 94, 0.14)"],
    "--color-on-success-muted": ["#15803D", "#22C55E"],
    "--color-on-warning-muted": ["#B45309", "#FBBF24"],
    "--color-on-error-muted": ["#B91C1C", "#F87171"],
    "--color-success": ["#15803D", "#22C55E"],

    "--radius-inner": "4px",
    "--radius-element": "6px",
    "--radius-container": "8px",

    "--font-family-body": VIRCA_FONT_SANS,
    "--font-family-heading": VIRCA_FONT_SANS,
    "--font-family-code": VIRCA_FONT_MONO,

    "--ease-standard": "cubic-bezier(0.2, 0, 0, 1)",
    "--duration-fast": "160ms",
  },
});
