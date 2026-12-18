// SPDX-License-Identifier: AGPL-3.0-only

import { Dialog } from "@astryxdesign/core/Dialog";
import { VircaTextInput } from "../ui/Input";
import { useQuery } from "@tanstack/react-query";
import { ArrowRight, Search } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { hostsQueryOptions } from "../../api/queries";
import type { MeResponse } from "../../api/types";
import { getVisiblePillars, getVisibleSettingsPages } from "../../contracts";
import { navigate } from "../../router/hashRouter";

interface JumpItem {
  id: string;
  group: string;
  label: string;
  sub?: string;
  hash: string;
}

export function CommandPalette({
  open,
  onOpenChange,
  me,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  me: MeResponse;
}) {
  const [query, setQuery] = useState("");
  const [activeIdx, setActiveIdx] = useState(0);
  const results = useRef<HTMLDivElement>(null);
  const canView = me.permissions.includes("view");

  const hostsQ = useQuery({
    ...hostsQueryOptions,
    enabled: open && canView,
    staleTime: 15_000,
  });

  useEffect(() => {
    if (open) {
      setQuery("");
      setActiveIdx(0);
    }
  }, [open]);

  const items = useMemo<JumpItem[]>(() => {
    const out: JumpItem[] = [];
    for (const pillar of getVisiblePillars(me.permissions)) {
      for (const item of pillar.items) {
        out.push({
          id: `view:${item.view}`,
          group: pillar.label || "General",
          label: item.label,
          sub: `#${item.view}`,
          hash: `#${item.view}`,
        });
      }
    }
    for (const grp of getVisibleSettingsPages(me.permissions)) {
      for (const sp of grp.items) {
        out.push({
          id: `settings:${sp.key}`,
          group: `Settings · ${grp.group}`,
          label: sp.label,
          sub: `#settings/${sp.key}`,
          hash: `#settings/${sp.key}`,
        });
      }
    }
    out.push(
      { id: "util:account", group: "Utility", label: "Account", sub: "#account", hash: "#account" },
      { id: "util:help", group: "Utility", label: "Help & Getting Started", sub: "#help/start", hash: "#help/start" },
      { id: "util:about", group: "Utility", label: "About & Licenses", sub: "#about", hash: "#about" },
    );
    for (const h of hostsQ.data ?? []) {
      out.push({
        id: `host:${h.virca_id}`,
        group: "Hosts",
        label: h.hostname || h.virca_id,
        sub: [h.action_group, h.os_type].filter(Boolean).join(" · "),
        hash: `#hosts/inspect/${encodeURIComponent(h.virca_id)}`,
      });
    }
    const q = query.trim().toLowerCase();
    if (!q) return out.slice(0, 14);
    return out
      .filter((x) => `${x.label} ${x.group} ${x.sub || ""}`.toLowerCase().includes(q))
      .slice(0, 14);
  }, [me.permissions, hostsQ.data, query]);

  const safeIdx = Math.min(activeIdx, Math.max(0, items.length - 1));

  function pick(item: JumpItem) {
    onOpenChange(false);
    navigate(item.hash);
  }

  if (!open) return null;
  return (
    <Dialog isOpen={open} onOpenChange={onOpenChange} aria-label="Quick jump"
      width="min(92vw, 32rem)" position={{ top: "16vh", start: "max(4vw, 50vw - 16rem)" }} padding={0}>
      <div className="flex items-center gap-2 border-b border-[var(--line-default)] p-3">
        <VircaTextInput label="Quick jump" isLabelHidden hasAutoFocus width="100%"
          startIcon={<Search className="size-4" />} value={query}
          onChange={(value) => {
            setQuery(value);
            setActiveIdx(0);
          }}
          onKeyDown={(e) => {
            if (e.nativeEvent.isComposing || !items.length) return;
            if (e.key === "ArrowDown" || e.key === "ArrowUp") {
              e.preventDefault();
              const next = Math.max(0, Math.min(items.length - 1, safeIdx + (e.key === "ArrowDown" ? 1 : -1)));
              setActiveIdx(next);
              results.current?.children[next]?.scrollIntoView?.({ block: "nearest" });
            } else if (e.key === "Enter") {
              e.preventDefault();
              pick(items[safeIdx]);
            }
          }}
          placeholder="Jump to host, book, view, or setting..."
        />
        <kbd className="rounded border border-[var(--line-default)] px-1 text-xs text-[var(--ink-3)]">ESC</kbd>
      </div>
      <div ref={results} className="max-h-80 overflow-y-auto py-2">
        {items.length === 0 ? (
          <p className="py-8 text-center text-xs text-[var(--ink-3)] m-0">No matching destinations.</p>
        ) : (
          items.map((item, idx) => (
            <button
              key={item.id}
              type="button"
              onMouseMove={() => setActiveIdx(idx)}
              onClick={() => pick(item)}
              className="w-full flex items-center justify-between gap-3 px-4 py-2 text-left text-xs cursor-pointer"
              style={{
                backgroundColor: idx === safeIdx ? "var(--accent-soft)" : "transparent",
                color: idx === safeIdx ? "var(--accent-ink)" : "var(--ink-1)",
              }}
            >
              <span className="min-w-0 truncate">
                <span className="font-medium">{item.label}</span>
                {item.sub && <span className="ml-2 font-mono text-[11px] text-[var(--ink-3)]">{item.sub}</span>}
              </span>
              <span className="flex items-center gap-2 text-[11px] text-[var(--ink-3)] shrink-0">
                <span>{item.group}</span>
                <ArrowRight className="h-3 w-3" />
              </span>
            </button>
          ))
        )}
      </div>
    </Dialog>
  );
}
