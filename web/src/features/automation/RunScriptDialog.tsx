// SPDX-License-Identifier: AGPL-3.0-only

import { useMutation, useQuery } from "@tanstack/react-query";
import { Play } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { api } from "../../api/client";
import { actionGroupsQueryOptions, hostsQueryOptions } from "../../api/queries";
import type { FlowRunStarted, GroupRunStarted, PendingApproval, StartResult } from "../../api/types";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Dialog } from "../../components/ui/Dialog";
import { FieldError, Input, Label, Select, Textarea } from "../../components/ui/Input";
import { useToast } from "../../components/ui/Toast";
import { HostParamPicker, hostParams } from "./HostParamPicker";
import { navigate } from "../../router/hashRouter";

export interface ParsedParamSpec {
  name: string;
  type: string;
  defaultValue?: string;
  required: boolean;
  min?: number;
  max?: number;
  label?: string;
  choices: string[];
}

export interface HostSummary {
  virca_id: string;
  hostname: string;
  action_group: string;
  os_type: string;
  os_arch?: string;
  state: string;
  tags?: string[];
  active?: boolean;
  connected?: boolean;
}

/** What a run request answers: it waits for approval, or it started on one host, on the hosts
 * of a group, or as a flow. */
type RunResponse = PendingApproval | StartResult | GroupRunStarted | FlowRunStarted;

function skipLeadingWsAndLineComments(src: string): string {
  let s = src;
  while (true) {
    s = s.replace(/^[ \t\r\n]+/, "");
    if (s.startsWith("//")) {
      const nl = s.indexOf("\n");
      if (nl < 0) return "";
      s = s.slice(nl + 1);
    } else {
      return s;
    }
  }
}

function splitTop(spec: string): string[] {
  const out: string[] = [];
  let cur = "";
  let quoted = false;
  let depth = 0;
  for (let i = 0; i < spec.length; i += 1) {
    const ch = spec[i];
    if (ch === '"') {
      quoted = !quoted;
      cur += ch;
    } else if (!quoted && ch === "(") {
      depth += 1;
      cur += ch;
    } else if (!quoted && ch === ")") {
      depth -= 1;
      cur += ch;
    } else if (!quoted && depth === 0 && ch === ",") {
      out.push(cur.trim());
      cur = "";
    } else {
      cur += ch;
    }
  }
  out.push(cur.trim());
  return out;
}

function unquote(s: string): string {
  if (s.startsWith('"') && s.endsWith('"') && s.length >= 2) {
    return s.slice(1, -1);
  }
  return s;
}

/**
 * Parse `@param` directives from leading `/** ... * /` doc comments of an ActionBook or ActionFlow.
 * Matches backend syntax in `crates/actionbook/src/header.rs`.
 */
/** The running runs a `flow_busy` refusal names ("... running: run 1767... by kim since ..."). */
export function busyRuns(error: string | null): string[] {
  if (!error || !error.startsWith("flow_busy")) return [];
  return Array.from(error.matchAll(/\brun (\d+) by /g), (m) => m[1]!);
}

export function parseParamSpecs(source: string): ParsedParamSpec[] {
  const specs: ParsedParamSpec[] = [];
  let rest = skipLeadingWsAndLineComments(source || "");

  while (rest.startsWith("/**")) {
    if (rest.startsWith("/**/")) {
      rest = skipLeadingWsAndLineComments(rest.slice(4));
      continue;
    }
    const relEnd = rest.indexOf("*/", 3);
    if (relEnd < 0) break;
    const block = rest.slice(3, relEnd);
    for (const rawLine of block.split("\n")) {
      const cleaned = rawLine.trim().replace(/^\*/, "").trim();
      if (!cleaned.startsWith("@")) continue;
      const eq = cleaned.indexOf("=");
      if (eq < 0) continue;
      const key = cleaned.slice(1, eq).trim();
      if (key !== "param") continue;
      const value = cleaned.slice(eq + 1).trim();
      const parsed = parseSingleParam(value);
      if (parsed) {
        const existingIdx = specs.findIndex((p) => p.name === parsed.name);
        if (existingIdx >= 0) specs[existingIdx] = parsed;
        else specs.push(parsed);
      }
    }
    rest = skipLeadingWsAndLineComments(rest.slice(relEnd + 2));
  }
  return specs;
}

function parseSingleParam(spec: string): ParsedParamSpec | null {
  const parts = splitTop(spec);
  if (parts.length === 0 || !parts[0]) return null;
  const head = parts[0];
  const colonIdx = head.indexOf(":");
  const name = (colonIdx >= 0 ? head.slice(0, colonIdx) : head).trim();
  if (!name) return null;

  const rest = colonIdx >= 0 ? head.slice(colonIdx + 1).trim() : "";
  const eqIdx = rest.indexOf("=");
  const rawType = (eqIdx >= 0 ? rest.slice(0, eqIdx) : rest).trim();
  const defaultValue = eqIdx >= 0 ? unquote(rest.slice(eqIdx + 1).trim()) : undefined;

  let choices: string[] = [];
  let type = rawType || "string";
  if (rawType.startsWith("enum(") && rawType.endsWith(")")) {
    choices = rawType
      .slice(5, -1)
      .split("|")
      .map((c) => c.trim())
      .filter(Boolean);
    type = "enum";
  }

  let required = false;
  let min: number | undefined;
  let max: number | undefined;
  let label: string | undefined;

  for (const part of parts.slice(1)) {
    if (part === "required") {
      required = true;
    } else if (part === "optional") {
      required = false;
    } else if (part.startsWith("min ")) {
      const n = Number(part.slice(4).trim());
      if (Number.isFinite(n)) min = n;
    } else if (part.startsWith("max ")) {
      const n = Number(part.slice(4).trim());
      if (Number.isFinite(n)) max = n;
    } else if (part.startsWith('"') && part.endsWith('"')) {
      label = unquote(part);
    }
  }

  return {
    name,
    type,
    defaultValue,
    required,
    min,
    max,
    label,
    choices,
  };
}

export function parseExtraParams(text: string): Record<string, string> {
  const out: Record<string, string> = Object.create(null);
  for (const rawLine of String(text || "").split("\n")) {
    const line = rawLine.trim();
    if (!line) continue;
    const idx = line.indexOf("=");
    if (idx < 0) out[line] = "";
    else out[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
  }
  return out;
}

export interface RunScriptDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  kind: "book" | "flow";
  name: string;
  source: string;
}

export function RunScriptDialog({ open, onOpenChange, kind, name, source }: RunScriptDialogProps) {
  const toast = useToast();
  const pickers = useMemo(() => (kind === "flow" ? hostParams(source) : []), [source, kind]);
  const specs = useMemo(
    () => parseParamSpecs(source).filter((p) => !pickers.some((x) => x.name === p.name)),
    [source, pickers],
  );
  const [group, setGroup] = useState("");
  const [all, setAll] = useState(true);
  const [targets, setTargets] = useState<string[]>([]);
  const [paramValues, setParamValues] = useState<Record<string, string>>({});
  const [hostsParamPicked, setHostsParamPicked] = useState(new Map<string, string[]>());
  const [hostsParamCondition, setHostsParamCondition] = useState(new Map<string, string>());
  const [extraParamsText, setExtraParamsText] = useState("");
  const [purpose, setPurpose] = useState("");
  const [error, setError] = useState<string | null>(null);

  const hostsQuery = useQuery({
    ...hostsQueryOptions,
    enabled: open && kind === "flow",
  });
  const groupsQuery = useQuery({
    ...actionGroupsQueryOptions,
    enabled: open && kind === "book",
  });
  const groups = groupsQuery.data?.groups.filter((g) => g.hosts.length) ?? [];
  const selected = group ? groups.find((g) => g.name === group) : groups[0];
  const acceptedHosts = (hostsQuery.data ?? []).filter((h) => h.state === "accepted");

  // Reset form when dialog opens or script changes
  useEffect(() => {
    if (!open) return;
    const init: Record<string, string> = {};
    for (const p of specs) {
      if (p.defaultValue !== undefined) {
        init[p.name] = p.defaultValue;
      } else if (p.type === "bool") {
        init[p.name] = "false";
      } else if (p.type === "enum" && p.choices.length > 0) {
        init[p.name] = p.choices[0];
      } else {
        init[p.name] = "";
      }
    }
    setParamValues(init);
    setHostsParamPicked(new Map());
    setHostsParamCondition(new Map());
    setExtraParamsText("");
    setPurpose("");
    setGroup("");
    setAll(true);
    setTargets([]);
    setError(null);
  }, [open, name, specs]);

  const runMut = useMutation({
    mutationFn: async () => {
      const merged = parseExtraParams(extraParamsText);

      for (const p of specs) {
        const value = paramValues[p.name]?.trim();
        if (value && !Object.hasOwn(merged, p.name)) merged[p.name] = value;
        if (p.required && !merged[p.name]) throw new Error(`Parameter "${p.name}" is required.`);
      }
      for (const { name, one } of pickers) {
        const picked = hostsParamPicked.get(name) ?? [];
        const conditions = one
          ? []
          : (hostsParamCondition.get(name) ?? "")
              .split(",")
              .map((c) => c.trim())
              .filter(Boolean);
        const combined = [...picked, ...conditions].join(",");
        if (combined) merged[name] = combined;
      }

      if (kind === "book") {
        if (!selected?.name) throw new Error("Pick an action group.");
        const ids = selected.hosts.filter((h) => targets.includes(h.id)).map((h) => h.id);
        if (!all && !ids.length) throw new Error("Pick at least one host, or All hosts.");
        return api.post<RunResponse>("/api/executions", {
          group: selected.name,
          targets: all ? "all" : ids.join(","),
          book: name,
          params: merged,
          purpose: purpose.trim(),
        });
      }
      return api.post<RunResponse>(`/api/flows/${encodeURIComponent(name)}/run`, {
        params: merged,
        purpose: purpose.trim(),
      });
    },
    onSuccess: (res) => {
      if ("approval_id" in res) {
        toast.push("Run submitted for approval.", "info");
        onOpenChange(false);
        navigate(`#approvals/${encodeURIComponent(res.approval_id)}`);
        return;
      }

      if ("fw_exid" in res) {
        toast.push(`Started workflow ${name}.`, "ok");
        onOpenChange(false);
        navigate(`#runs/flow/${encodeURIComponent(res.fw_exid)}`);
        return;
      }

      if ("runs" in res) {
        const sent = res.runs.filter((r) => r.sent);
        if (sent.length === 0) {
          setError(
            res.runs
              .map((r) => `${r.hostname || r.host_id || "host"}: ${r.err_code} ${r.err_msg}`.trim())
              .join("; ") || "Execution was not sent to any host.",
          );
          return;
        }
        toast.push(`Started book ${name} on ${sent.length} host${sent.length === 1 ? "" : "s"}.`, "ok");
        onOpenChange(false);
        navigate(sent.length === 1 ? `#runs/exec/${encodeURIComponent(sent[0].br_exid)}` : "#runs");
        return;
      }

      if ("br_exid" in res) {
        if (!res.sent) {
          setError(`${res.err_code ? `${res.err_code}: ` : ""}${res.err_msg || "Execution was not sent."}`);
          return;
        }
        toast.push(`Started book ${name}.`, "ok");
        onOpenChange(false);
        navigate(`#runs/exec/${encodeURIComponent(res.br_exid)}`);
        return;
      }

      setError("Unexpected run response from server.");
    },
    onError: (err) => {
      setError(err instanceof Error ? err.message : "Run failed.");
    },
  });

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    runMut.mutate();
  };

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      busy={runMut.isPending}
      title={`Run ${name}`}
      description={
        kind === "book"
          ? "Pick an action group and supply parameters. Runs above your level for the targets go to Approvals."
          : "Supply workflow parameters. Flows above your level for their hosts go to Approvals."
      }
      maxWidth="max-w-2xl"
      footer={
        <>
          <Button variant="secondary" onClick={() => onOpenChange(false)} disabled={runMut.isPending}>
            Cancel
          </Button>
          <Button
            variant="primary"
            type="submit"
            form="run-script-form"
            disabled={runMut.isPending || (kind === "book" && !groups.length)}
          >
            <Play className="h-3.5 w-3.5" />
            {runMut.isPending ? "Starting..." : "Run"}
          </Button>
        </>
      }
    >
      <form id="run-script-form" onSubmit={handleSubmit} className="space-y-4">
        {kind === "book" ? (
          <div className="space-y-2 text-xs">
            <FieldError message={groupsQuery.error?.message} />
            {groupsQuery.isLoading ? (
              "Loading…"
            ) : !groups.length ? (
              !groupsQuery.error && "No action group has accepted hosts yet."
            ) : (
              <>
                <Label htmlFor="run-group">Action group</Label>
                <Select
                  id="run-group"
                  value={selected?.name ?? ""}
                  onChange={(e) => {
                    setGroup(e.target.value);
                    setTargets([]);
                  }}
                >
                  {groups.map((g) => (
                    <option key={g.name} value={g.name}>
                      {g.name} · {g.os}
                      {g.description ? " · " + g.description.split("\n")[0].slice(0, 60) : ""} ({g.hosts.length})
                    </option>
                  ))}
                </Select>
                <label className="flex gap-2 items-center font-medium">
                  <input
                    type="checkbox"
                    checked={all}
                    onChange={(e) => {
                      setAll(e.target.checked);
                      setTargets([]);
                    }}
                  />
                  All hosts in the group
                </label>
                {!all && (
                  <div className="max-h-40 overflow-auto">
                    {selected?.hosts.map((h) => (
                      <label key={h.id} className="flex items-center gap-2 py-1">
                        <input
                          type="checkbox"
                          checked={targets.includes(h.id)}
                          onChange={(e) =>
                            setTargets(e.target.checked ? [...targets, h.id] : targets.filter((id) => id !== h.id))
                          }
                        />
                        <b>{h.hostname}</b> {h.tags?.join(", ")}
                        {!h.connected && " · offline"}
                      </label>
                    ))}
                  </div>
                )}
              </>
            )}
          </div>
        ) : (
          <>
            <FieldError message={hostsQuery.error?.message} />
            {hostsQuery.isLoading
              ? "Loading…"
              : pickers.map((p) => (
                  <HostParamPicker
                    key={p.name}
                    {...p}
                    hosts={acceptedHosts}
                    picked={hostsParamPicked.get(p.name) ?? []}
                    onChange={(ids) => setHostsParamPicked((prev) => new Map(prev).set(p.name, ids))}
                    condition={hostsParamCondition.get(p.name) ?? ""}
                    onCondition={(value) => setHostsParamCondition((prev) => new Map(prev).set(p.name, value))}
                  />
                ))}
          </>
        )}

        {/* Auto-generated @param inputs */}
        {specs.length > 0 && (
          <div className="space-y-3" data-testid="parsed-param-inputs">
            <div className="text-xs font-semibold uppercase tracking-wide text-[var(--text-muted)]">Parameters</div>
            {specs.map((p) => {
              const fieldId = `param-${p.name}`;
              return (
                <div key={p.name} className="space-y-1">
                  <div className="flex items-center gap-2">
                    <Label htmlFor={fieldId} className="mb-0">
                      <span className="font-mono font-semibold text-[var(--text-primary)]">{p.name}</span>
                      {p.label ? ` — ${p.label}` : ""}
                    </Label>
                    <Badge tone="neutral">{p.type}</Badge>
                    {p.required && <Badge tone="warn">required</Badge>}
                  </div>

                  {p.type === "enum" ? (
                    <Select
                      id={fieldId}
                      value={paramValues[p.name] ?? ""}
                      onChange={(e) => setParamValues((prev) => ({ ...prev, [p.name]: e.target.value }))}
                    >
                      {!p.required && <option value="">(default)</option>}
                      {p.choices.map((c) => (
                        <option key={c} value={c}>
                          {c}
                        </option>
                      ))}
                    </Select>
                  ) : p.type === "bool" ? (
                    <Select
                      id={fieldId}
                      value={paramValues[p.name] ?? "false"}
                      onChange={(e) => setParamValues((prev) => ({ ...prev, [p.name]: e.target.value }))}
                    >
                      <option value="false">false</option>
                      <option value="true">true</option>
                    </Select>
                  ) : p.type === "number" ? (
                    <Input
                      id={fieldId}
                      type="number"
                      min={p.min}
                      max={p.max}
                      value={paramValues[p.name] ?? ""}
                      onChange={(e) => setParamValues((prev) => ({ ...prev, [p.name]: e.target.value }))}
                      placeholder={p.defaultValue ?? (p.min !== undefined ? `min ${p.min}` : "0")}
                    />
                  ) : (
                    <Input
                      id={fieldId}
                      type="text"
                      value={paramValues[p.name] ?? ""}
                      onChange={(e) => setParamValues((prev) => ({ ...prev, [p.name]: e.target.value }))}
                      placeholder={p.defaultValue ?? p.label ?? ""}
                    />
                  )}
                </div>
              );
            })}
          </div>
        )}

        <div>
          <Label htmlFor="run-extra-params">
            {pickers.length > 0 ? "Other params (key=value per line)" : "Params (key=value per line)"}
          </Label>
          <Textarea
            id="run-extra-params"
            rows={2}
            value={extraParamsText}
            onChange={(e) => setExtraParamsText(e.target.value)}
            placeholder="key=value"
          />
        </div>

        <div>
          <Label htmlFor="run-purpose">Purpose</Label>
          <Textarea
            id="run-purpose"
            rows={2}
            value={purpose}
            onChange={(e) => setPurpose(e.target.value)}
            placeholder="Why this run, and what it should change. Approvers read this."
          />
        </div>

        <FieldError message={error} />
        {busyRuns(error).length > 0 && (
          <p className="m-0 text-xs" data-testid="busy-runs">
            {busyRuns(error).map((id, i) => (
              <span key={id}>
                {i > 0 && " · "}
                <a href={`#runs/flow/${id}`} className="text-[var(--accent)]">View running run {id}</a>
              </span>
            ))}
          </p>
        )}
      </form>
    </Dialog>
  );
}
