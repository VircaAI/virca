// SPDX-License-Identifier: AGPL-3.0-only

import { pilotHref, PILOT_WINDOW } from "../../lib/pilot";

export interface DailyBudgetStatus {
  used_tokens: number;
  used_cost_usd: number;
  daily_max_tokens: number;
  daily_max_cost_usd: number;
  remaining_tokens: number | null;
  remaining_cost_usd: number | null;
  tokens_exhausted: boolean;
  cost_exhausted: boolean;
  exhausted: boolean;
  reset_at: string;
  timezone: string;
}

const usd = (value: number) => "$" + value.toLocaleString("en-US", {
  minimumFractionDigits: 2, maximumFractionDigits: 6,
});

export function DailyBudget({ budget: b, remaining = false, canConfigure }: {
  budget?: DailyBudgetStatus;
  remaining?: boolean;
  canConfigure: boolean;
}) {
  if (!b || (remaining && !b.daily_max_tokens && !b.daily_max_cost_usd)) return null;
  const values: string[] = [];
  if (remaining) {
    if (b.remaining_tokens !== null) values.push(b.remaining_tokens.toLocaleString() + " tokens");
    if (b.remaining_cost_usd !== null) values.push("est. " + usd(b.remaining_cost_usd));
  } else {
    values.push(b.used_tokens.toLocaleString() + (b.daily_max_tokens ? " / " + b.daily_max_tokens.toLocaleString() : "") + " tokens");
    values.push("est. " + usd(b.used_cost_usd) + (b.daily_max_cost_usd ? " / " + usd(b.daily_max_cost_usd) : ""));
  }
  const reason = b.tokens_exhausted && b.cost_exhausted ? "token and cost" : b.tokens_exhausted ? "token" : "cost";
  return (
    <div className="mt-1 text-xs text-[var(--text-secondary)]" aria-live="polite">
      {b.exhausted && (
        <strong className="text-[var(--warn-ink)]">Daily {reason} budget exhausted. </strong>
      )}
      {remaining ? "Remaining today" : "Today"} · {values.join(" · ")} · resets {b.reset_at} {b.timezone}
      {b.exhausted && canConfigure && (
        <a className="ml-2 text-[var(--accent)] underline" href={pilotHref("#settings")} target={PILOT_WINDOW}>Review AI limits</a>
      )}
    </div>
  );
}
