// SPDX-License-Identifier: AGPL-3.0-only

import { VircaButton } from "@virca/ui/components";
import { Children, isValidElement, type ButtonHTMLAttributes, type ReactNode } from "react";
import { cn } from "../../lib/format";

export type ButtonVariant = "primary" | "secondary" | "danger" | "danger-solid" | "warn" | "ghost";
export type ButtonSize = "sm" | "md";

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  "data-testid"?: string;
  children: ReactNode;
}

const VARIANT_CLASSES: Record<ButtonVariant, string> = {
  primary:
    "bg-[var(--accent)] text-[var(--accent-fg)] border-[var(--accent)] not-disabled:hover:bg-[var(--accent-hover)] not-disabled:hover:border-[var(--accent-hover)] shadow-[0_1px_1px_rgba(0,0,0,0.06)]",
  secondary:
    "bg-[var(--bg-surface)] text-[var(--ink-1)] border-[var(--line-strong)] not-disabled:hover:bg-[var(--bg-hover)] shadow-[var(--card-shadow)]",
  danger:
    "bg-[var(--major-surface)] text-[var(--major-ink)] border-[var(--major-line)] not-disabled:hover:opacity-90",
  "danger-solid":
    "bg-[var(--major-cta-bg)] text-[var(--major-cta-ink)] border-[var(--major-cta-bg)] not-disabled:hover:opacity-90",
  warn: "bg-[var(--warn-cta-bg)] text-[var(--warn-cta-ink)] border-[var(--warn-cta-line)] not-disabled:hover:opacity-90",
  ghost:
    "bg-transparent text-[var(--ink-2)] border-transparent not-disabled:hover:bg-[var(--bg-hover)] not-disabled:hover:text-[var(--ink-1)]",
};

const SIZE_CLASSES: Record<ButtonSize, string> = {
  sm: "h-[var(--control-h-sm)] px-2.5 text-xs rounded-[var(--r-md)]",
  md: "h-[var(--control-h)] px-3 text-[length:var(--fs-base)] rounded-[var(--r-md)]",
};

export function buttonClassName(variant: ButtonVariant, size: ButtonSize = "md", className?: string) {
  return cn(
    "inline-flex items-center justify-center gap-1.5 border font-medium transition-colors duration-150 cursor-pointer disabled:cursor-not-allowed disabled:text-[var(--ink-disabled)] disabled:shadow-none whitespace-nowrap",
    VARIANT_CLASSES[variant],
    variant !== "ghost" && variant !== "secondary" && "disabled:bg-[var(--bg-disabled)] disabled:border-transparent",
    SIZE_CLASSES[size],
    className,
  );
}

function buttonText(children: ReactNode): string {
  return Children.toArray(children).map((child) => {
    if (typeof child === "string" || typeof child === "number") return String(child);
    return isValidElement<{ children?: ReactNode }>(child) ? buttonText(child.props.children) : "";
  }).join("");
}

export function Button({
  type = "button", className, style, children, "data-testid": testId, ...props
}: ButtonProps) {
  const text = buttonText(children).trim();
  const label = props["aria-label"]?.trim() || text || props.title || "";
  const fullWidth = className === "w-full";
  const button = (
    <VircaButton {...props} type={type} label={label} testId={testId}
      width={fullWidth ? "100%" : undefined}
      icon={!text ? children : undefined} isIconOnly={!text}>
      {text && children !== label
        ? <span className="inline-flex items-center gap-1">{children}</span>
        : undefined}
    </VircaButton>
  );
  return (className && !fullWidth) || style
    ? <span className={className} style={style}>{button}</span>
    : button;
}
