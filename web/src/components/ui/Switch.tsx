// SPDX-License-Identifier: AGPL-3.0-only

/** An On/Off toggle for enable flags. */
export function Switch({ checked, onChange, disabled, label }: {
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
  /** Accessible name, e.g. "local enabled". */
  label: string;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className="inline-flex items-center gap-1.5 text-xs disabled:cursor-not-allowed disabled:opacity-60 cursor-pointer"
    >
      <span
        className={`relative inline-block h-4 w-7 rounded-full transition-colors ${checked ? "bg-[var(--accent)]" : "bg-[var(--border-strong,#c4c4cc)]"}`}
      >
        <span
          className={`absolute top-0.5 h-3 w-3 rounded-full bg-white shadow transition-[left] ${checked ? "left-3.5" : "left-0.5"}`}
        />
      </span>
      <span className={checked ? "text-[var(--text-primary)]" : "text-[var(--text-muted)]"}>{checked ? "On" : "Off"}</span>
    </button>
  );
}
