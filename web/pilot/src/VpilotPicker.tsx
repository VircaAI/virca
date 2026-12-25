// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery } from "@tanstack/react-query";
import { Select } from "../../src/components/ui/Input";
import { cn } from "../../src/lib/format";
import { nodeHref, nodeIndex, vservGet } from "./vserv";

/** One registered VPILOT as VSERV lists it for the picker (`/pilot/_nodes`, no secrets). */
export interface PickerNode {
  /** The n in `/pilot/<n>/`; null when the VPILOT is disabled or left out of the pool. */
  index: number | null;
  name: string;
  addr: string;
  enabled: boolean;
  reachable: boolean | null;
  sticky?: number;
}

function label(n: PickerNode): string {
  const state = !n.enabled ? " (disabled)" : n.index === null ? " (not in use)" : n.reachable === false ? " (unreachable)" : "";
  return `${n.name} · ${n.addr}${state}`;
}

/**
 * Switches the console between the registered VPILOTs: another one opens at `/pilot/<n>/` with the
 * same screen (hash route). Hidden when there is only one VPILOT.
 */
export function VpilotPicker() {
  const q = useQuery({
    queryKey: ["vserv", "pilot-picker"],
    queryFn: () => vservGet<{ nodes: PickerNode[] }>("/pilot/_nodes"),
    refetchInterval: 30_000,
  });
  const nodes = q.data?.nodes ?? [];
  if (nodes.length <= 1) return null;
  const here = nodeIndex();
  const current = nodes.find((n) => n.index === here);
  return (
    <span className="inline-flex items-center gap-1.5">
      <span
        aria-hidden
        data-testid="picker-dot"
        className={cn(
          "h-2 w-2 rounded-full",
          current?.reachable ? "bg-[var(--ok)]" : current?.reachable === false ? "bg-[var(--major-ink)]" : "bg-[var(--ink-3)]",
        )}
      />
      <Select
        aria-label="VPILOT"
        value={String(here)}
        onChange={(e) => window.location.assign(nodeHref(Number(e.target.value)) + window.location.hash)}
        className="h-[var(--control-h-sm)] w-auto max-w-[22rem] text-xs"
      >
        {nodes.map((n) => (
          <option key={n.name} value={n.index === null ? `off-${n.name}` : String(n.index)} disabled={n.index === null}>
            {label(n)}
          </option>
        ))}
      </Select>
    </span>
  );
}
