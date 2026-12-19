// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { RotateCcw } from "lucide-react";
import { useEffect, useState } from "react";
import { api } from "../../../api/client";
import type { MeResponse } from "../../../api/types";
import { Button } from "../../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, Skeleton } from "../../../components/ui/Card";
import { FieldError, Input } from "../../../components/ui/Input";
import { useToast } from "../../../components/ui/Toast";

interface LogLimits {
  max_line_bytes: number;
  lines_per_hour: number;
  bytes_per_hour: number;
  reports_per_hour: number;
  report_bytes_per_hour: number;
}

interface LogLimitsResponse {
  limits: LogLimits;
  defaults: LogLimits;
  can_edit: boolean;
}

const ROWS: ReadonlyArray<readonly [keyof LogLimits, string, number, number]> = [
  ["max_line_bytes", "Line length (bytes)", 256, 65536],
  ["lines_per_hour", "log() lines per hour", 100, 1000000],
  ["bytes_per_hour", "log() bytes per hour", 65536, 268435456],
  ["reports_per_hour", "report() calls per hour", 10, 100000],
  ["report_bytes_per_hour", "report() bytes per hour", 16384, 67108864],
];

export function LimitsPage(_props: { me: MeResponse }) {
  const qc = useQueryClient();
  const toast = useToast();

  const [values, setValues] = useState<LogLimits>({
    max_line_bytes: 4096,
    lines_per_hour: 10000,
    bytes_per_hour: 5242880,
    reports_per_hour: 1000,
    report_bytes_per_hour: 1048576,
  });
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const limitsQ = useQuery({
    queryKey: ["governance", "settings", "log-limits"],
    queryFn: () => api.get<LogLimitsResponse>("/api/settings/log-limits"),
  });

  useEffect(() => {
    if (limitsQ.data?.limits) {
      setValues({ ...limitsQ.data.limits });
    }
  }, [limitsQ.data]);

  async function handleSave() {
    setBusy(true);
    setErr(null);
    try {
      const body = Object.fromEntries(ROWS.map(([key]) => [key, values[key]]));
      const response = await api.put<{ limits: LogLimits }>("/api/settings/log-limits", body);
      setValues(response.limits);
      toast.push("Action log limits saved.", "ok");
      void qc.invalidateQueries({ queryKey: ["governance", "settings", "log-limits"] });
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Failed to save log limits");
    } finally {
      setBusy(false);
    }
  }

  if (limitsQ.isLoading) {
    return (
      <Card>
        <CardBody className="space-y-2">
          Loading…
          <Skeleton className="h-8 w-full" />
          <Skeleton className="h-8 w-full" />
          <Skeleton className="h-8 w-full" />
        </CardBody>
      </Card>
    );
  }

  if (limitsQ.isError || !limitsQ.data) {
    return (
      <Card>
        <CardBody>
          <FieldError
            message={limitsQ.error instanceof Error ? limitsQ.error.message : "Failed to load action log limits."}
          />
        </CardBody>
      </Card>
    );
  }

  const { defaults, can_edit } = limitsQ.data;

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Action log limits</CardTitle>
          <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
            One-hour windows per run cap <code className="font-mono">log()</code> and{" "}
            <code className="font-mono">report()</code> so a runaway loop cannot flood disks or the UI. The agent and
            server drop excess entries, record one note and let the run continue.
          </p>
        </div>
      </CardHeader>
      <CardBody>
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault();
            if (can_edit) void handleSave();
          }}
        >
          <div className="overflow-x-auto rounded-lg border border-[var(--border-default)]">
            <table className="virca-table">
              <thead>
                <tr>
                  <th>Limit</th>
                  <th>Value</th>
                  <th>Default</th>
                </tr>
              </thead>
              <tbody>
                {ROWS.map(([key, label, min, max]) => (
                  <tr key={key}>
                    <td className="text-xs font-medium text-[var(--text-primary)]">{label}</td>
                    <td>
                      <Input
                        type="number"
                        required
                        min={min}
                        max={max}
                        aria-label={label}
                        disabled={!can_edit}
                        value={values[key]}
                        onChange={(e) => setValues((prev) => ({ ...prev, [key]: Number(e.target.value) }))}
                        className="w-40 font-mono text-xs"
                      />
                    </td>
                    <td className="text-xs text-[var(--text-muted)] font-mono">{defaults[key].toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <FieldError message={err} />

          {can_edit && (
            <div className="flex items-center justify-between gap-2">
              <Button size="sm" variant="secondary" onClick={() => setValues({ ...defaults })} disabled={busy}>
                <RotateCcw className="h-3.5 w-3.5" />
                Reset to defaults
              </Button>
              <Button variant="primary" size="sm" type="submit" disabled={busy}>
                {busy ? "Saving..." : "Save"}
              </Button>
            </div>
          )}
        </form>
      </CardBody>
    </Card>
  );
}
