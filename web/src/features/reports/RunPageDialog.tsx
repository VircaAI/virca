// SPDX-License-Identifier: AGPL-3.0-only

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Play } from "lucide-react";
import { useEffect, useState } from "react";
import { hostsQueryOptions } from "../../api/queries";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Dialog } from "../../components/ui/Dialog";
import { FieldError, Input, Label, Select } from "../../components/ui/Input";
import { useToast } from "../../components/ui/Toast";
import { navigate } from "../../router/hashRouter";
import { HostParamPicker } from "../automation/HostParamPicker";
import { pagesApi, type PageParam, type PageRecord } from "./api";

type FormValues = Record<string, string>;

function initialValue(p: PageParam): string {
  if (p.default !== undefined && p.default !== null) return String(p.default);
  if (p.type === "bool") return "false";
  if (p.type === "enum" && p.options?.length && p.required) return p.options[0]!;
  return "";
}

export function initialValues(params: PageParam[], previous?: Record<string, unknown>): FormValues {
  const out: FormValues = {};
  for (const p of params) {
    const prev = previous?.[p.name];
    out[p.name] = prev !== undefined && prev !== null ? String(prev) : initialValue(p);
  }
  return out;
}

const DURATION = /^\d+(?:\.\d+)?(ms|s|m|h|d|w)$/;

/** Turn form strings into typed params; empty optional values are left out so template defaults apply. */
export function buildParams(params: PageParam[], values: FormValues): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const p of params) {
    const raw = (values[p.name] ?? "").trim();
    const label = p.label || p.name;
    if (p.type === "bool") {
      out[p.name] = raw === "true";
      continue;
    }
    if (!raw) {
      if (p.required) throw new Error(`${label} is required.`);
      continue;
    }
    if (p.type === "number") {
      const n = Number(raw);
      if (!Number.isFinite(n)) throw new Error(`${label} must be a number.`);
      if (p.min != null && n < p.min) throw new Error(`${label} must be at least ${p.min}.`);
      if (p.max != null && n > p.max) throw new Error(`${label} must be at most ${p.max}.`);
      out[p.name] = n;
    } else if (p.type === "duration") {
      if (!DURATION.test(raw)) throw new Error(`${label} must be a duration like 30m, 24h or 7d.`);
      out[p.name] = raw;
    } else if (p.type === "enum" && p.options?.length && !p.options.includes(raw)) {
      throw new Error(`${label} must be one of ${p.options.join(", ")}.`);
    } else {
      out[p.name] = raw;
    }
  }
  return out;
}

export function RunPageDialog({
  page,
  open,
  onOpenChange,
  previous,
}: {
  page: Pick<PageRecord, "name" | "title" | "params">;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** Values from an earlier run, used by "Run again". */
  previous?: Record<string, unknown>;
}) {
  const toast = useToast();
  const qc = useQueryClient();
  const params = page.params ?? [];
  const [values, setValues] = useState<FormValues>({});
  const [error, setError] = useState<string | null>(null);
  const needsHosts = params.some((p) => p.type === "host");

  const hostsQuery = useQuery({
    ...hostsQueryOptions,
    enabled: open && needsHosts,
  });
  const hosts = (hostsQuery.data ?? []).filter((h) => h.state === "accepted");

  useEffect(() => {
    if (!open) return;
    setValues(initialValues(params, previous));
    setError(null);
  }, [open, page.name]);

  const runMut = useMutation({
    mutationFn: () => pagesApi.run(page.name, buildParams(params, values)),
    onSuccess: (res) => {
      void qc.invalidateQueries({ queryKey: ["page-runs"] });
      toast.push(`Started report ${page.title || page.name}.`, "ok");
      onOpenChange(false);
      navigate(`#pages/run/${encodeURIComponent(res.pg_exid)}`);
    },
    onError: (err) => setError(err instanceof Error ? err.message : "Run failed."),
  });

  const set = (name: string, value: string) => setValues((prev) => ({ ...prev, [name]: value }));

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      busy={runMut.isPending}
      title={`Run ${page.title || page.name}`}
      description="Reports only read data. The result is visible to everyone with the view permission."
      maxWidth="max-w-2xl"
      footer={
        <>
          <Button variant="secondary" onClick={() => onOpenChange(false)} disabled={runMut.isPending}>
            Cancel
          </Button>
          <Button variant="primary" type="submit" form="run-page-form" disabled={runMut.isPending}>
            <Play className="h-3.5 w-3.5" />
            {runMut.isPending ? "Starting..." : "Run"}
          </Button>
        </>
      }
    >
      <form
        id="run-page-form"
        className="space-y-3"
        onSubmit={(e) => {
          e.preventDefault();
          setError(null);
          runMut.mutate();
        }}
      >
        {params.length === 0 && <p className="text-xs text-[var(--ink-2)] m-0">This report has no parameters.</p>}
        {params.map((p) => {
          const id = `page-param-${p.name}`;
          const value = values[p.name] ?? "";
          const head = (
            <div className="flex items-center gap-2">
              <Label htmlFor={id} className="mb-0">
                <span className="font-mono font-semibold text-[var(--ink-1)]">{p.name}</span>
                {p.label ? ` — ${p.label}` : ""}
              </Label>
              <Badge tone="neutral">{p.type}</Badge>
              {p.required && <Badge tone="warn">required</Badge>}
            </div>
          );
          if (p.type === "host") {
            return (
              <div key={p.name} className="space-y-1">
                {head}
                <FieldError message={hostsQuery.error?.message} />
                {hostsQuery.isLoading ? (
                  <div className="text-xs">Loading…</div>
                ) : (
                  <HostParamPicker
                    name={p.name}
                    one
                    hosts={hosts}
                    picked={value ? [value] : []}
                    onChange={(ids) => set(p.name, ids[0] ?? "")}
                    condition=""
                    onCondition={() => undefined}
                  />
                )}
              </div>
            );
          }
          return (
            <div key={p.name} className="space-y-1">
              {head}
              {p.type === "bool" ? (
                <label className="flex items-center gap-2 text-xs cursor-pointer">
                  <input
                    id={id}
                    type="checkbox"
                    checked={value === "true"}
                    onChange={(e) => set(p.name, e.target.checked ? "true" : "false")}
                  />
                  {p.label || p.name}
                </label>
              ) : p.type === "enum" ? (
                <Select id={id} value={value} onChange={(e) => set(p.name, e.target.value)}>
                  {!p.required && <option value="">(default)</option>}
                  {(p.options ?? []).map((o) => (
                    <option key={o} value={o}>
                      {o}
                    </option>
                  ))}
                </Select>
              ) : p.type === "number" ? (
                <Input
                  id={id}
                  type="number"
                  min={p.min ?? undefined}
                  max={p.max ?? undefined}
                  value={value}
                  onChange={(e) => set(p.name, e.target.value)}
                  placeholder={[p.min != null ? `min ${p.min}` : "", p.max != null ? `max ${p.max}` : ""].filter(Boolean).join(" · ")}
                />
              ) : (
                <Input
                  id={id}
                  value={value}
                  onChange={(e) => set(p.name, e.target.value)}
                  placeholder={p.type === "duration" ? "e.g. 24h, 7d" : ""}
                />
              )}
            </div>
          );
        })}
        <FieldError message={error} />
      </form>
    </Dialog>
  );
}
