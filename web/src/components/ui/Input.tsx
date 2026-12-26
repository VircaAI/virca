// SPDX-License-Identifier: AGPL-3.0-only

import type { InputHTMLAttributes, Ref, LabelHTMLAttributes, SelectHTMLAttributes, TextareaHTMLAttributes } from "react";
import { cn } from "../../lib/format";
import { AiOffHint, isAiOff } from "../ai/AiOffHint";

// Value-first controls use Astryx. Native fields retain event and form semantics.
export { VircaTextInput } from "@virca/ui/components";

const FIELD_BASE =
  "rounded-[var(--r-md)] border border-[var(--line-strong)] bg-[var(--bg-surface)] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:outline-none focus:border-[var(--accent)] focus:ring-2 focus:ring-[var(--accent-soft)] disabled:bg-[var(--bg-disabled)] disabled:text-[var(--ink-disabled)] disabled:shadow-none";

/** Full width unless the caller sets its own width (w-*, min-w-*, max-w-*, flex-*, basis-*). */
function width(className?: string): string | false {
  return !/(^|\s)(w-|min-w-|max-w-|flex-|basis-)/.test(className ?? "") && "w-full";
}

export function Label({ className, ...rest }: LabelHTMLAttributes<HTMLLabelElement>) {
  return (
    <label
      className={cn("block text-xs font-medium text-[var(--text-secondary)] mb-1", className)}
      {...rest}
    />
  );
}

export function Input({ className, ...rest }: InputHTMLAttributes<HTMLInputElement>) {
  return <input className={cn(FIELD_BASE, width(className), "virca-control", className)} {...rest} />;
}

export function Textarea({ className, ...rest }: TextareaHTMLAttributes<HTMLTextAreaElement> & { ref?: Ref<HTMLTextAreaElement> }) {
  return <textarea className={cn(FIELD_BASE, width(className), "px-3 py-2 text-[length:var(--fs-base)]", className)} {...rest} />;
}

export function Select({ className, ...rest }: SelectHTMLAttributes<HTMLSelectElement>) {
  return <select className={cn(FIELD_BASE, width(className), "virca-control", className)} {...rest} />;
}

export function FieldError({ message }: { message?: string | null }) {
  if (!message) return null;
  return (
    <p role="alert" className="mt-1 text-xs font-medium text-[var(--major-ink)]">
      {isAiOff(message) ? <AiOffHint /> : message}
    </p>
  );
}
