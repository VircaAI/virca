// SPDX-License-Identifier: AGPL-3.0-only

import { LogOut, Moon, Sun } from "lucide-react";
import { useEffect, useState } from "react";
import type { MeResponse } from "../../api/types";
import { NotificationBell } from "../../features/notifications/NotificationBell";
import { readStoredTheme, subscribeTheme, toggleTheme, type Theme } from "../../lib/theme";
import { Button } from "../ui/Button";

export function Topbar({
  me,
  pillarLabel,
  title,
  activeHosts,
  totalHosts,
  onLogout,
}: {
  me?: MeResponse;
  pillarLabel?: string;
  title: string;
  activeHosts?: number;
  totalHosts?: number;
  onLogout: () => Promise<void>;
}) {
  const [theme, setTheme] = useState<Theme>(() => readStoredTheme());

  useEffect(() => subscribeTheme(setTheme), []);

  return (
    <header className="virca-topbar h-[var(--bar-h,48px)] shrink-0 border-b border-[var(--line-default)] bg-[var(--shell-chrome-bg)] px-6 flex items-center justify-between gap-4">
      <div className="flex items-center gap-1.5 min-w-0 text-[length:var(--fs-base)]">
        {pillarLabel && (
          <>
            <span className="text-[var(--ink-3)]">{pillarLabel}</span>
            <span className="text-[var(--ink-3)]">/</span>
          </>
        )}
        <h1 className="text-[length:var(--fs-title)] font-semibold text-[var(--ink-1)] truncate m-0">{title}</h1>
      </div>

      <div className="flex items-center gap-2">
        {typeof totalHosts === "number" && (
          <span
            data-testid="topbar-health-pill"
            className="hidden sm:inline-flex items-center gap-1.5 rounded-full border border-[var(--ok-border)] bg-[var(--ok-soft)] px-2.5 h-6 text-[11px] font-semibold text-[var(--ok)] whitespace-nowrap"
          >
            vserv healthy · {activeHosts ?? 0}/{totalHosts} hosts
          </span>
        )}

        {me && <NotificationBell me={me} />}

        <button
          type="button"
          aria-label={theme === "dark" ? "Switch to Light color theme" : "Switch to Dark color theme"}
          data-testid="theme-toggle"
          onClick={() => setTheme((prev) => toggleTheme(prev))}
          className="inline-flex h-[var(--control-h-sm)] items-center gap-1.5 rounded-[var(--r-md)] border border-[var(--line-default)] bg-[var(--bg-surface)] px-2.5 text-xs font-medium text-[var(--ink-2)] hover:text-[var(--ink-1)] cursor-pointer"
        >
          {theme === "dark" ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
          <span>{theme === "dark" ? "Light" : "Dark"}</span>
        </button>

        <Button variant="ghost" size="sm" onClick={() => void onLogout()} aria-label="Sign out">
          <LogOut className="h-3.5 w-3.5" />
          <span className="hidden md:inline">Sign out</span>
        </Button>
      </div>
    </header>
  );
}
