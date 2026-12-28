// SPDX-License-Identifier: AGPL-3.0-only

import type { ComponentType, MouseEvent } from "react";
import { cn } from "../../lib/format";
import { Tooltip } from "../ui/Tooltip";

export interface FooterLink {
  key: string;
  /** Accessible name and tooltip text. */
  label: string;
  href: string;
  icon: ComponentType<{ className?: string }>;
  target?: string;
  active?: boolean;
  onClick?: (e: MouseEvent<HTMLAnchorElement>) => void;
  testId?: string;
  view?: string;
}

const ICON = "inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-[var(--r-md)] no-underline outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent)]";

/**
 * The sidebar footer of the VIRCA and VPILOT consoles: the account (small avatar, name and role on
 * one line) and small icon links with visible tooltips, on one row.
 */
export function SidebarFooter({
  username,
  role,
  onAccount,
  accountActive,
  links,
}: {
  username: string;
  role: string;
  onAccount?: () => void;
  accountActive?: boolean;
  links: FooterLink[];
}) {
  const who = (
    <>
      <span className="h-5 w-5 rounded-full border border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent-ink)] inline-flex items-center justify-center text-[10px] font-bold shrink-0">
        {username.slice(0, 1).toUpperCase()}
      </span>
      <span className="min-w-0 truncate text-xs leading-tight">
        <span className="font-semibold text-[var(--ink-1)]">{username}</span>
        <span className="text-[var(--ink-3)]"> · {role}</span>
      </span>
    </>
  );
  const whoClass = "flex-1 min-w-0 flex items-center gap-1.5 rounded-[var(--r-md)] px-1 py-0.5 text-left";
  return (
    <div className="shrink-0 border-t border-[var(--line-default)] px-2 py-1.5 flex items-center gap-0.5" data-testid="sidebar-footer">
      {onAccount ? (
        <button
          type="button"
          data-testid="account-button"
          onClick={onAccount}
          aria-current={accountActive ? "page" : undefined}
          aria-label={`Account: ${username} (${role})`}
          className={cn(whoClass, "cursor-pointer", accountActive ? "bg-[var(--shell-chrome-active)]" : "hover:bg-[var(--shell-chrome-hover)]")}
        >
          {who}
        </button>
      ) : (
        <div className={whoClass} data-testid="account-button" aria-label={`Signed in as ${username} (${role})`}>
          {who}
        </div>
      )}
      {links.map((l) => (
        <Tooltip key={l.key} label={l.label}>
          <a
            href={l.href}
            target={l.target}
            rel={l.target ? "noopener" : undefined}
            data-testid={l.testId}
            data-view={l.view}
            aria-label={l.label}
            aria-current={l.active ? "page" : undefined}
            onClick={l.onClick}
            className={cn(
              ICON,
              l.active
                ? "bg-[var(--shell-chrome-active)] text-[var(--accent-ink)]"
                : "text-[var(--ink-3)] hover:bg-[var(--shell-chrome-hover)] hover:text-[var(--ink-1)]",
            )}
          >
            <l.icon className="h-3.5 w-3.5" />
          </a>
        </Tooltip>
      ))}
    </div>
  );
}
