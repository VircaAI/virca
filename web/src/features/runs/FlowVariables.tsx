// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "../../api/client";
import { FieldError } from "../../components/ui/Input";
import { when } from "../../lib/format";

interface Snapshots {
  snapshots: { n: number; step: string; time_ms: number; call_index: number }[];
  selected: { n: number; vars: unknown } | null;
}
export function FlowVariables({ base, active }: { base: string; active: boolean }) {
  const [expanded, setExpanded] = useState(false);
  const [n, select] = useState<number | null>(null);
  const { data, error, isLoading } = useQuery({
    queryKey: ["flow-vars", base, n, active],
    queryFn: () => api.get<Snapshots>(base + "/vars" + (n === null ? "" : `?n=${n}`)),
    enabled: expanded,
    refetchInterval: active ? 1500 : false,
  });
  return (
    <div className="space-y-2 py-3">
      <button
        type="button"
        aria-expanded={expanded}
        className="cursor-pointer section-title"
        onClick={() => {
          setExpanded(!expanded);
          select(null);
        }}
      >
        <span aria-hidden>{expanded ? "▾" : "▸"} </span>Variables
      </button>{" "}
      <span className="text-xs text-[var(--ink-2)]">snapshots at each step end and before each book wait</span>
      {expanded && (
        <>
          <FieldError message={error?.message} />
          {isLoading && "Loading…"}
          {data &&
            (data.snapshots.length ? (
              <>
                <div className="overflow-x-auto">
                  <table className="virca-table">
                    <thead>
                      <tr>
                        <th>Step</th>
                        <th>Call</th>
                        <th>Time</th>
                      </tr>
                    </thead>
                    <tbody>
                      {[...data.snapshots]
                        .sort((a, b) => b.n - a.n)
                        .map((s) => (
                          <tr
                            key={s.n}
                            className={
                              s.n === n ? "cursor-pointer font-semibold bg-[var(--accent-soft)]" : "cursor-pointer"
                            }
                            onClick={() => select(s.n)}
                          >
                            <td>
                              <button className="cursor-pointer text-[var(--accent)]" aria-pressed={s.n === n}>
                                {s.step || "(outside a step)"}
                              </button>
                            </td>
                            <td>{s.call_index}</td>
                            <td>{when(s.time_ms)}</td>
                          </tr>
                        ))}
                    </tbody>
                  </table>
                </div>
                {data.selected ? (
                  <pre className="text-xs overflow-auto">{JSON.stringify(data.selected.vars, null, 2)}</pre>
                ) : (
                  "Pick a snapshot to see its variables."
                )}
              </>
            ) : (
              "No snapshots yet."
            ))}
        </>
      )}
    </div>
  );
}
