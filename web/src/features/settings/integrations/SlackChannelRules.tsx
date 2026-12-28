// SPDX-License-Identifier: AGPL-3.0-only

import { useId, useRef, useState } from "react";
import { CHANNEL_EVENTS, type ChannelRule, type Channel } from "../../../api/chat";
import { Button } from "../../../components/ui/Button";
import { Card, CardHeader, CardBody, CardTitle } from "../../../components/ui/Card";
import { Input, Label, Select, FieldError } from "../../../components/ui/Input";
import { SEVS, splitRoles } from "../../users/ApproverDialog";
import { SlackChannelPicker } from "./SlackChannelPicker";

function draft(r: ChannelRule) {
  return {
    channel: r.channel,
    name: r.name || "",
    events: r.events,
    groups: r.groups?.join(", ") || "",
    tags: r.tags?.join(", ") || "",
    roles: r.roles?.join(", ") || "",
    min_severity: r.min_severity || "",
    decide_max: r.decide_max || "",
    notify_only: !!r.notify_only,
  };
}
type Draft = ReturnType<typeof draft>;
function RuleEditor({
  rule,
  channels,
  events,
  change,
  remove,
}: {
  rule: Draft;
  channels: Channel[];
  events: string[];
  change: (patch: Partial<Draft>) => void;
  remove: () => void;
}) {
  const id = useId();
  return (
    <div className="space-y-3 rounded-lg border border-[var(--line-default)] p-3">
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-[1fr_1.6fr_1fr_1fr]">
        <SlackChannelPicker
          channels={channels}
          value={rule.channel}
          searchable
          onChange={(channel, match) =>
            change({
              channel,
              ...(match && (!rule.name.trim() || rule.name.trim().startsWith("#")) ? { name: "#" + match.name } : {}),
            })
          }
        />
        <div>
          <Label htmlFor={id + "name"}>Name (note)</Label>
          <Input
            id={id + "name"}
            placeholder="#ops-db"
            value={rule.name}
            onChange={(e) => change({ name: e.target.value })}
          />
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <strong>Sends</strong>
        {events.map((event) => (
          <label key={event} className="flex items-center gap-1">
            <input
              type="checkbox"
              checked={rule.events.includes(event)}
              onChange={(e) =>
                change({ events: e.target.checked ? [...rule.events, event] : rule.events.filter((v) => v !== event) })
              }
            />
            {event}
          </label>
        ))}
        <Button className="ml-auto" size="sm" variant="danger" onClick={remove}>
          Remove
        </Button>
      </div>
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
        {(
          [
            ["groups", "Groups (any)"],
            ["tags", "Host tags (any)"],
            ["roles", "Who decides here"],
          ] as const
        ).map(([field, label]) => (
          <div key={field}>
            <Label htmlFor={id + field}>{label}</Label>
            <Input
              id={id + field}
              value={rule[field]}
              placeholder={field === "roles" ? "anyone allowed" : "any"}
              list={field === "roles" ? "slack-roles" : undefined}
              onChange={(e) => change({ [field]: e.target.value })}
            />
          </div>
        ))}
        {(
          [
            ["min_severity", "Severity at least"],
            ["decide_max", "Decide in Slack up to"],
          ] as const
        ).map(([field, label]) => (
          <div key={field}>
            <Label htmlFor={id + field}>{label}</Label>
            <Select id={id + field} value={rule[field]} onChange={(e) => change({ [field]: e.target.value })}>
              <option value="">any</option>
              {SEVS.map((level) => (
                <option key={level}>{level}</option>
              ))}
            </Select>
          </div>
        ))}
        <label className="flex items-center gap-2 self-end pb-2">
          <input
            type="checkbox"
            checked={rule.notify_only}
            onChange={(e) => change({ notify_only: e.target.checked })}
          />
          Notify only (hide buttons)
        </label>
      </div>
    </div>
  );
}

export function SlackChannelRules({
  channels,
  rules,
  events,
  roles,
  onSave,
  busy,
}: {
  channels: Channel[];
  rules: ChannelRule[];
  events: string[];
  roles: string[];
  onSave: (value: ChannelRule[]) => Promise<void>;
  busy: boolean;
}) {
  const [rows, setRows] = useState(() => rules.map((rule, key) => ({ key, rule: draft(rule) })));
  const nextKey = useRef(rules.length);
  const [error, setError] = useState("");
  async function save() {
    setError("");
    try {
      const clean = rows.map(({ rule: r }, i) => {
        const channel = r.channel.trim();
        if (!/^[A-Za-z0-9]+$/.test(channel))
          throw new Error("Rule " + (i + 1) + " needs a Slack channel ID such as C0123ABCD.");
        if (!r.events.length || r.events.some((e) => !CHANNEL_EVENTS.includes(e)))
          throw new Error(channel + " needs at least one known event.");
        const selected = splitRoles(r.roles);
        const invalid = roles.length && selected.find((role) => !roles.includes(role));
        if (invalid) throw new Error("Unknown role " + invalid);
        return {
          ...r,
          channel,
          name: r.name.trim() || undefined,
          groups: splitRoles(r.groups),
          tags: splitRoles(r.tags),
          roles: selected,
          min_severity: r.min_severity || undefined,
          decide_max: r.decide_max || undefined,
        };
      });
      await onSave(clean);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not save rules");
    }
  }
  return (
    <Card>
      <CardHeader>
        <CardTitle>Step 3 · Channel rules</CardTitle>
      </CardHeader>
      <CardBody>
        <fieldset disabled={busy} className="space-y-3">
          <p>
            Channel limits can only narrow existing privileges. Separate groups, tags and roles with commas. Route other
            messages through{" "}
            <a className="text-[var(--accent-ink)] underline" href="#settings/notifications">
              Notifications
            </a>
            .
          </p>
          <datalist id="slack-roles">
            {roles.map((name) => (
              <option key={name} value={name} />
            ))}
          </datalist>
          {!rows.length && <p>No channels yet.</p>}
          {rows.map(({ key, rule }, i) => (
            <RuleEditor
              key={key}
              rule={rule}
              channels={channels}
              events={events}
              change={(patch) => setRows(rows.map((v, j) => (i === j ? { key, rule: { ...rule, ...patch } } : v)))}
              remove={() => setRows(rows.filter((_, j) => i !== j))}
            />
          ))}
          <FieldError message={error} />
          <div className="flex justify-between gap-3">
            <Button
              disabled={rows.length >= 50}
              onClick={() =>
                setRows([
                  ...rows,
                  {
                    key: nextKey.current++,
                    rule: draft({
                      channel: "",
                      events: ["approvals"],
                      groups: [],
                      tags: [],
                      roles: [],
                      notify_only: false,
                    }),
                  },
                ])
              }
            >
              Add channel
            </Button>
            <Button variant="primary" onClick={save}>
              Save rules
            </Button>
          </div>
        </fieldset>
      </CardBody>
    </Card>
  );
}
