// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "../../api/client";
import { PageLayout } from "../../components/layout/PageLayout";
import { Button } from "../../components/ui/Button";
import { FieldError, Input } from "../../components/ui/Input";
import { LogKind, lineClass, type LogLine } from "../action-logs/LogKind";
import { NumberPager } from "./NumberPager";
interface LogPage {
  page: number;
  pages: number;
  size: number;
  lines_total: number;
  page_lines: number;
  lines: LogLine[];
}
function bytes(n: number) {
  return n >= 1048576 ? `${(n / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`;
}
export function RunLogPage({ base, active }: { base: string; active: boolean }) {
  const client = useQueryClient();
  const key = ["log-pin", base];
  const [pin, setPin] = useState<number | null>(() => client.getQueryData<number>(key) ?? null);
  const [expanded, setExpanded] = useState(() => client.getQueryData<boolean>(["run-log-open"]) ?? true);
  function select(page: number | null) {
    client.setQueryData(key, page);
    setPin(page);
  }
  const url = base + "/log";
  const { data, error } = useQuery({
    queryKey: ["run-log", url, pin, active],
    queryFn: () => api.get<LogPage>(url + "/page" + (pin == null ? "" : "?page=" + pin)),
    refetchInterval: active ? 1500 : false,
  });
  const lines = data?.lines.filter((l) => l.kind !== "report") ?? [];
  return (
    <PageLayout archetype="fluid">
      <details
        className="pt-3"
        open={expanded}
        onToggle={(e) => {
          setExpanded(e.currentTarget.open);
          client.setQueryData(["run-log-open"], e.currentTarget.open);
        }}
      >
        <summary className="cursor-pointer section-title">
          Action log <span className="font-normal text-xs text-[var(--ink-2)]">steps and log() lines, for debugging</span>
        </summary>
        <div className="mt-3 space-y-3 text-xs">
          <FieldError message={error?.message} />
          <div className="flex flex-wrap gap-2 text-[var(--ink-2)]">
            {data ? (
              <span>
                Page {data.page + 1} of {data.pages} · {data.lines_total.toLocaleString()} lines ({bytes(data.size)}),{" "}
                {data.page_lines.toLocaleString()} per page
                {pin == null && " · newest"}
              </span>
            ) : (
              !error && "Loading…"
            )}
            <a href={url} download className="text-[var(--accent)] hover:underline">
              Download full log
            </a>
          </div>
          {data && (
            <>
              <div className="flex flex-wrap items-center gap-2">
                <NumberPager page={data.page} pages={data.pages} onChange={select} />
                {data.pages > 1 && (
                  <label className="flex gap-2 items-center">
                    Go to{" "}
                    <Input
                      key={data.page}
                      type="number"
                      className="w-20"
                      defaultValue={data.page + 1}
                      min={1}
                      max={data.pages}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") e.currentTarget.blur();
                      }}
                      onBlur={(e) => {
                        const page = Math.min(data.pages, Math.max(1, Math.floor(Number(e.target.value) || 1)));
                        if (e.target.value !== String(data.page + 1)) select(page - 1);
                        e.target.value = String(page);
                      }}
                    />
                  </label>
                )}
                {pin !== null && (
                  <Button size="sm" onClick={() => select(null)}>
                    Newest
                  </Button>
                )}
              </div>
              <div className="overflow-x-auto">
                <table className="virca-table run-logs">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Step</th>
                      <th>Kind</th>
                      <th>Text</th>
                    </tr>
                  </thead>
                  <tbody>
                    {lines.map((line, i) => (
                      <tr key={i} data-line={lineClass(line)}>
                        <td>{line.time_ms ? new Date(line.time_ms).toLocaleTimeString() : ""}</td>
                        <td>{line.step}</td>
                        <td>
                          <LogKind line={line} />
                        </td>
                        <td>{line.text}</td>
                      </tr>
                    ))}
                    {!lines.length && (
                      <tr>
                        <td colSpan={4}>Empty.</td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </div>
      </details>
    </PageLayout>
  );
}
