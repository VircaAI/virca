// SPDX-License-Identifier: AGPL-3.0-only

import { Bell } from "lucide-react";
import { Badge, SeverityPill } from "../../components/ui/Badge";
export interface LogLine {
  kind: string;
  level?: string;
  text?: string;
  time_ms?: number;
  step?: string | null;
  data?: unknown;
}
const severity = new Map([
  ["info", "minor"],
  ["warn", "warning"],
  ["fatal", "critical"],
]);
export function lineClass({ kind, level, text }: LogLine) {
  const value = kind === "log" ? level : kind;
  if (value === "runtime") return "problem";
  if (kind === "step_end") return level === "failed" ? "problem" : "ok";
  if (kind === "step") return text?.startsWith("failed") ? "problem" : text?.startsWith("ok") ? "ok" : "";
  if (kind === "outcome") return level === "completed" ? "ok" : "problem";
  return severity.has(value ?? "") ? "alert" : "";
}
export function LogKind({ line }: { line: LogLine }) {
  const { kind, level } = line;
  const value = kind === "log" ? level : kind;
  const category = lineClass(line);
  if (category === "alert")
    return (
      <span
        className="inline-flex gap-1 items-center"
        title={`${value}(): the first of each level per run is sent to incidents as an event; the run goes on`}
      >
        <Bell size={14} />
        <SeverityPill severity={severity.get(value!)} />
        <code>{value}</code>
      </span>
    );
  if (value === "runtime")
    return (
      <span title="Interpreter message: unknown function, missing import, a function that failed">
        <Badge tone="danger">runtime</Badge>
      </span>
    );
  if (category)
    return (
      <Badge tone={category === "ok" ? "ok" : "danger"}>
        {kind === "outcome" ? `run ${level}` : category === "ok" ? "step ok" : "step failed"}
      </Badge>
    );
  return <code>{level && level !== kind ? `${kind} ${level}` : kind}</code>;
}
