// SPDX-License-Identifier: AGPL-3.0-only

import { useState } from "react";
import { Button } from "../../components/ui/Button";
import { Input, Label, Select } from "../../components/ui/Input";
import type { HostSummary } from "./RunScriptDialog";

export function hostParams(source: string) {
  const params = new Map<string, boolean>();
  for (const [, name, type] of source.matchAll(/@param\s*=\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*:\s*(hosts|host)\b/g))
    params.set(name, type === "host");
  return Array.from(params, ([name, one]) => ({ name, one }));
}

export function HostParamPicker({
  name,
  one,
  hosts,
  picked,
  onChange,
  condition,
  onCondition,
}: {
  name: string;
  one: boolean;
  hosts: HostSummary[];
  picked: string[];
  onChange: (ids: string[]) => void;
  condition: string;
  onCondition: (value: string) => void;
}) {
  const [group, setGroup] = useState("");
  const [tag, setTag] = useState("");
  const [search, setSearch] = useState("");
  const groups = [...new Set(hosts.map((h) => h.action_group).filter(Boolean))].sort();
  const tags = [...new Set(hosts.flatMap((h) => h.tags ?? []))].sort();
  const shown = hosts.filter(
    (h) =>
      (!group || group === h.action_group) &&
      (!tag || h.tags?.includes(tag)) &&
      h.hostname.toLowerCase().includes(search.trim().toLowerCase()),
  );
  return (
    <fieldset className="min-w-0 rounded-lg border border-[var(--line-default)] p-3 text-xs space-y-2">
      <legend className="font-semibold px-1">
        {name}{" "}
        {name !== (one ? "host" : "hosts") && (
          <span className="font-normal text-[var(--ink-2)]">{one ? "one host" : "hosts"}</span>
        )}
      </legend>
      <div className="flex flex-wrap gap-2">
        <div>
          <Select aria-label="Group" value={group} onChange={(e) => setGroup(e.target.value)}>
            <option value="">All groups</option>
            {groups.map((g) => (
              <option key={g}>{g}</option>
            ))}
          </Select>
        </div>
        <div>
          <Select aria-label="Tag" value={tag} onChange={(e) => setTag(e.target.value)}>
            <option value="">All tags</option>
            {tags.map((t) => (
              <option key={t}>{t}</option>
            ))}
          </Select>
        </div>
        <div className="min-w-32 flex-1">
          <Input
            aria-label="Search hostname"
            placeholder="Search hostname"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
        {!one && (
          <Button onClick={() => onChange([...new Set([...picked, ...shown.map((h) => h.virca_id)])])}>
            Select shown
          </Button>
        )}
      </div>
      <div className="max-h-40 overflow-auto">
        {hosts.length === 0 && "No accepted hosts."}
        {shown.map((h) => (
          <label className="flex items-center gap-2 cursor-pointer py-1" key={h.virca_id}>
            <input
              name={`hp_${name}`}
              type={one ? "radio" : "checkbox"}
              value={h.virca_id}
              checked={picked.includes(h.virca_id)}
              onChange={(e) =>
                onChange(
                  one
                    ? [h.virca_id]
                    : e.target.checked
                      ? [...picked, h.virca_id]
                      : picked.filter((id) => id !== h.virca_id),
                )
              }
            />
            <b>{h.hostname}</b>{" "}
            <span className="text-[var(--ink-2)]">
              {[h.action_group, ...(h.tags ?? []), !h.connected ? "offline" : ""].filter(Boolean).join(" · ")}
            </span>
            <code className="ml-auto">{h.virca_id.slice(0, 8)}</code>
          </label>
        ))}
      </div>
      <div className="text-[var(--ink-2)]">
        {picked.length} selected · {shown.length} shown
      </div>
      {!one && (
        <div>
          <Label htmlFor={`cond-${name}`}>Or a condition, fixed to hosts when you run</Label>
          <Input
            id={`cond-${name}`}
            placeholder="group:web&tag:prod"
            value={condition}
            onChange={(e) => onCondition(e.target.value)}
          />
        </div>
      )}
    </fieldset>
  );
}
