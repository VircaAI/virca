// SPDX-License-Identifier: AGPL-3.0-only

import type { LucideIcon } from "lucide-react";
import { cn } from "../../lib/format";
import { navigate } from "../../router/hashRouter";

interface SubNavGroup {
  group: string;
  items: readonly { key: string; label: string; icon?: LucideIcon }[];
}

export function SubNav({ label, base, groups, current, groupAttr }: {
  label: string;
  base: string;
  groups: readonly SubNavGroup[];
  current: string;
  groupAttr?: `data-${string}`;
}) {
  return (
    <nav aria-label={label} className="virca-stack">
      {groups.map(({ group, items }) => (
        <div key={group} {...(groupAttr && { [groupAttr]: group })}>
          <div className="px-2.5 py-1 text-[10.5px] font-semibold uppercase tracking-[0.06em] text-[var(--ink-3)]">
            {group}
          </div>
          <div className="flex flex-col gap-[var(--gap-caption)]">
            {items.map(({ key, label, icon: Icon }) => (
              <button
                key={key}
                type="button"
                aria-current={key === current ? "page" : undefined}
                onClick={() => navigate(`${base}/${key}`)}
                className={cn(
                  "flex items-center gap-2 rounded-[var(--r-md)] px-2.5 py-2 text-left text-sm leading-snug font-medium transition-colors cursor-pointer",
                  key === current
                    ? "bg-[var(--accent-soft)] text-[var(--accent-ink)]"
                    : "text-[var(--ink-2)] hover:bg-[var(--bg-hover)] hover:text-[var(--ink-1)]",
                )}
              >
                {Icon && <Icon className="h-3.5 w-3.5 shrink-0" />}
                <span>{label}</span>
              </button>
            ))}
          </div>
        </div>
      ))}
    </nav>
  );
}
