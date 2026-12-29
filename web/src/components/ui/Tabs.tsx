// SPDX-License-Identifier: AGPL-3.0-only

import { VircaTabs } from "@virca/ui/components";
import { createContext, useContext, useId, type ReactNode } from "react";

export interface TabItem {
  value: string;
  label: string;
  badge?: number | string;
}

export function Tabs({
  value,
  onValueChange,
  items,
  children,
  className,
}: {
  value: string;
  onValueChange: (v: string) => void;
  items: TabItem[];
  children: ReactNode;
  className?: string;
}) {
  const id = useId();
  const tabs = items.map((item) => ({
    ...item, badge: item.badge || undefined, panelId: `${id}-${item.value}`,
  }));
  return (
    <div className={className}>
      <VircaTabs role="tablist" value={value} onChange={onValueChange} items={tabs} />
      {/* Runs and Incidents mount only the selected panel. Keep every aria-controls target valid. */}
      {tabs.map((tab) => tab.value !== value && (
        <div key={tab.value} role="tabpanel" hidden id={tab.panelId} aria-label={tab.label} />
      ))}
      <TabContext.Provider value={{ id, value, items }}>{children}</TabContext.Provider>
    </div>
  );
}

const TabContext = createContext<{ id: string; value: string; items: TabItem[] } | null>(null);

/**
 * The selected tab's panel. Panels hold their own controls, so the panel is not a tab stop and
 * draws no focus ring of its own (tabIndex -1: focusable from code only); the tab buttons keep theirs.
 */
export function TabContent({ value, className, children }: {
  value: string;
  className?: string;
  children: ReactNode;
}) {
  const tabs = useContext(TabContext);
  if (!tabs) throw new Error("TabContent requires a Tabs parent.");
  if (tabs.value !== value) return null;
  return (
    <div role="tabpanel" id={`${tabs.id}-${value}`} tabIndex={-1}
      aria-label={tabs.items.find((item) => item.value === value)?.label}
      className={className ? `outline-none ${className}` : "outline-none"}>
      {children}
    </div>
  );
}
