// SPDX-License-Identifier: AGPL-3.0-only

import { ArrowUp, Trash2 } from "lucide-react";
import { Fragment } from "react";
import { Badge } from "../../../components/ui/Badge";
import { Button } from "../../../components/ui/Button";
import { Input, Select } from "../../../components/ui/Input";

import type { GroupPolicy as Policy, Lines as LinesConfig, Rule } from "../../../api/types";

export type { LinesConfig, Rule };
interface Options {
  levels: string[];
  roles: string[];
  editable: boolean;
}

export function stepLabel(step: string) {
  return step === "next" ? "next approver" : step.startsWith("role:") ? "first with " + step.slice(5) : step;
}
function freeRule(): Rule {
  return { steps: ["none"], max_severity: "major" };
}
function up<T>(items: T[], index: number) {
  const copy = [...items];
  [copy[index - 1], copy[index]] = [copy[index], copy[index - 1]];
  return copy;
}
function replace<T>(items: T[], index: number, value: T) {
  return items.map((item, i) => (i === index ? value : item));
}
export function cleanLines(lines: LinesConfig, groups: string[] | undefined, levels: string[]): LinesConfig {
  const used = new Set<string>();
  function checkSteps(steps: string[]) {
    if (!steps.length || steps.length > 6 || steps.includes("none")) throw new Error("Choose 1–6 approval steps.");
    return [...steps];
  }
  function rules(items: Rule[], policy = false) {
    if (items.length > 20 || (policy && !items.length))
      throw new Error("Each policy needs 1–20 rules. Common rules are limited to 20.");
    return items.map((r) => {
      const free = policy && r.steps.length === 1 && r.steps[0] === "none";
      if (free && (!r.max_severity || !levels.slice(0, levels.indexOf("major") + 1).includes(r.max_severity)))
        throw new Error("Start right away requires a maximum severity up to major.");
      return {
        ...(r.familiarity ? { familiarity: r.familiarity } : {}),
        ...(!free && r.min_severity ? { min_severity: r.min_severity } : {}),
        ...(r.max_severity ? { max_severity: r.max_severity } : {}),
        steps: free ? ["none"] : checkSteps(r.steps),
      };
    });
  }
  const policies = lines.group_policies ?? [];
  if (policies.length > 20) throw new Error("Choose at most 20 group policies.");
  return {
    group_policies: policies.map((p) => {
      if (!p.groups.length) throw new Error("Choose at least one action group for each policy.");
      for (const g of p.groups) {
        if (used.has(g) || (groups && !groups.includes(g)))
          throw new Error(`Choose an existing group only once. Check ${g}.`);
        used.add(g);
      }
      return { name: p.name || "", groups: [...p.groups], rules: rules(p.rules, true) };
    }),
    rules: rules(lines.rules),
    default_steps: checkSteps(lines.default_steps),
  };
}

function Steps({
  steps,
  options,
  onChange,
}: {
  steps: string[];
  options: Options;
  onChange: (steps: string[]) => void;
}) {
  return (
    <div className="line-chips">
      {steps.map((step, i) => (
        <Fragment key={i}>
          {i > 0 && "→"}
          <Badge className="min-h-[var(--control-h-sm)]">
            {stepLabel(step)}
            {options.editable && steps.length > 1 && (
              <button aria-label="Remove step" onClick={() => onChange(steps.filter((_, j) => j !== i))}>
                ×
              </button>
            )}
          </Badge>
        </Fragment>
      ))}
      {options.editable && steps.length < 6 && (
        <Select aria-label="Add a step" value="" onChange={(e) => onChange([...steps, e.target.value])}>
          <option value="" disabled>
            + step
          </option>
          {["next", ...options.roles.map((r) => "role:" + r)].map((s) => (
            <option key={s} value={s}>
              {stepLabel(s)}
            </option>
          ))}
        </Select>
      )}
    </div>
  );
}
function MoveRemove({
  index,
  policy = false,
  onUp,
  onRemove,
}: {
  index: number;
  policy?: boolean;
  onUp: () => void;
  onRemove: () => void;
}) {
  return (
    <span className="inline-flex">
      <Button
        size="sm"
        variant="ghost"
        aria-label={policy ? "Move policy up" : "Move up"}
        disabled={!index}
        onClick={onUp}
      >
        <ArrowUp size={14} />
      </Button>
      <Button size="sm" variant="ghost" aria-label={policy ? "Remove policy" : "Remove rule"} onClick={onRemove}>
        <Trash2 size={14} />
      </Button>
    </span>
  );
}
function Rules({
  items,
  policy = false,
  options,
  onChange,
}: {
  items: Rule[];
  policy?: boolean;
  options: Options;
  onChange: (items: Rule[]) => void;
}) {
  const { levels, editable } = options;
  const freeLevels = levels.slice(0, levels.indexOf("major") + 1);
  return (
    <div className="space-y-2">
      <div className="overflow-x-auto">
        <table className="virca-table policy-rules">
          <thead>
            <tr>
              <th>#</th>
              <th>Familiarity</th>
              <th>Severity</th>
              {policy && <th>Result</th>}
              <th>Approval line</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {!items.length && (
              <tr>
                <td colSpan={policy ? 6 : 5}>
                  {policy ? "No rules yet." : "No rules: every request gets the default line."}
                </td>
              </tr>
            )}
            {items.map((rule, i) => {
              const free = policy && rule.steps[0] === "none";
              const change = (patch: Partial<Rule>) => onChange(replace(items, i, { ...rule, ...patch }));
              return (
                <tr key={i}>
                  <td>{i + 1}</td>
                  <td>
                    <Select
                      aria-label="Familiarity"
                      disabled={!editable}
                      value={rule.familiarity ?? ""}
                      onChange={(e) => change({ familiarity: e.target.value })}
                    >
                      <option value="">any</option>
                      <option value="new_target">new target</option>
                      <option value="familiar">familiar</option>
                    </Select>
                  </td>
                  <td>
                    {free ? (
                      "up to "
                    ) : (
                      <>
                        <Select
                          disabled={!editable}
                          aria-label="Minimum severity"
                          value={rule.min_severity ?? ""}
                          onChange={(e) => change({ min_severity: e.target.value })}
                        >
                          <option value="">any</option>
                          {levels.map((l) => (
                            <option key={l}>{l}</option>
                          ))}
                        </Select>{" "}
                        ~{" "}
                      </>
                    )}
                    <Select
                      disabled={!editable}
                      aria-label="Maximum severity"
                      value={rule.max_severity ?? ""}
                      onChange={(e) => change({ max_severity: e.target.value })}
                    >
                      {!free && <option value="">any</option>}
                      {(free ? freeLevels : levels).map((l) => (
                        <option key={l}>{l}</option>
                      ))}
                    </Select>
                  </td>
                  {policy && (
                    <td>
                      <Select
                        aria-label="Result"
                        disabled={!editable}
                        value={free ? "free" : "approve"}
                        onChange={(e) =>
                          change(
                            e.target.value === "free"
                              ? {
                                  ...freeRule(),
                                  min_severity: undefined,
                                  max_severity: freeLevels.includes(rule.max_severity ?? "")
                                    ? rule.max_severity
                                    : "major",
                                }
                              : { steps: ["next"] },
                          )
                        }
                      >
                        <option value="approve">Approval needed</option>
                        <option value="free">Start right away</option>
                      </Select>
                    </td>
                  )}
                  <td className="w-full">
                    {free ? (
                      <div className="line-chips text-[var(--ok)]">
                        <Badge tone="ok">no approval</Badge>starts at once
                      </div>
                    ) : (
                      <Steps steps={rule.steps} options={options} onChange={(steps) => change({ steps })} />
                    )}
                  </td>
                  <td>
                    {editable && (
                      <MoveRemove
                        index={i}
                        onUp={() => onChange(up(items, i))}
                        onRemove={() => onChange(items.filter((_, j) => i !== j))}
                      />
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {editable && (
        <Button
          size="sm"
          disabled={items.length >= 20}
          onClick={() => onChange([...items, policy ? freeRule() : { steps: ["next"] }])}
        >
          Add rule
        </Button>
      )}
    </div>
  );
}
export function PolicyRules({
  lines,
  groups,
  options,
  onChange,
}: {
  lines: LinesConfig;
  groups: string[];
  options: Options;
  onChange: (lines: LinesConfig) => void;
}) {
  const policies = lines.group_policies ?? [];
  const used = new Set(policies.flatMap((p) => p.groups));
  const changePolicies = (group_policies: Policy[]) => onChange({ ...lines, group_policies });
  return (
    <div className="policy-editor space-y-4 text-xs">
      <div className="flex flex-wrap gap-3 items-center">
        <h3 className="font-semibold">Group policies</h3>
        {options.editable && (
          <Button
            size="sm"
            disabled={policies.length >= 20}
            onClick={() => changePolicies([...policies, { name: "", groups: [], rules: [freeRule()] }])}
          >
            Add group policy
          </Button>
        )}
      </div>
      {!policies.length && <p>No group policies: every run uses the common rules.</p>}
      {policies.map((policy, i) => {
        const change = (patch: Partial<Policy>) => changePolicies(replace(policies, i, { ...policy, ...patch }));
        return (
          <section key={i} className="space-y-2 rounded-lg p-3 border border-[var(--line-default)]">
            <div className="flex items-center flex-wrap gap-2">
              <div className="w-60">
                <Input
                  disabled={!options.editable}
                  aria-label="Policy name"
                  placeholder="Name, e.g. development servers"
                  value={policy.name ?? ""}
                  onChange={(e) => change({ name: e.target.value })}
                />
              </div>
              Action groups
              {!policy.groups.length && <Badge tone="danger">choose at least one</Badge>}
              {policy.groups.map((g) => (
                <Badge key={g} tone="accent">
                  {g}
                  {options.editable && (
                    <button
                      aria-label={`Remove ${g}`}
                      onClick={() => change({ groups: policy.groups.filter((x) => x !== g) })}
                    >
                      ×
                    </button>
                  )}
                </Badge>
              ))}
              {options.editable && (
                <>
                  <div>
                    <Select
                      aria-label="Add an action group"
                      value=""
                      onChange={(e) => change({ groups: [...policy.groups, e.target.value] })}
                    >
                      <option disabled value="">
                        + group
                      </option>
                      {groups
                        .filter((g) => !used.has(g))
                        .map((g) => (
                          <option key={g}>{g}</option>
                        ))}
                    </Select>
                  </div>
                  <div className="ml-auto">
                    <MoveRemove
                      policy
                      index={i}
                      onUp={() => changePolicies(up(policies, i))}
                      onRemove={() => changePolicies(policies.filter((_, j) => j !== i))}
                    />
                  </div>
                </>
              )}
            </div>
            <Rules policy options={options} items={policy.rules} onChange={(rules) => change({ rules })} />
          </section>
        );
      })}
      <h3 className="font-semibold">Common rules</h3>
      <Rules options={options} items={lines.rules} onChange={(rules) => onChange({ ...lines, rules })} />
      <h3 className="font-semibold">Default line (no rule matched)</h3>
      <Steps
        steps={lines.default_steps}
        options={options}
        onChange={(default_steps) => onChange({ ...lines, default_steps })}
      />
    </div>
  );
}
