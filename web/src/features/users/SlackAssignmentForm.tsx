// SPDX-License-Identifier: AGPL-3.0-only

import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { refreshMapping, useChatLink, useDirectory, type LinkRequest, type Member } from "../../api/chat";
import { api } from "../../api/client";
import type { UserRecord } from "../../api/types";
import { Button } from "../../components/ui/Button";
import { Input, Label, Select, FieldError } from "../../components/ui/Input";
import { useToast } from "../../components/ui/Toast";
import { ago } from "../../lib/format";
import { TEMP_CHOICES, type RoleDef } from "./ApproverDialog";
import type { Assignment } from "./InviteBanner";

const passwordChoices = [
  ["invite", "Send 1-time invite link via Slack DM (Recommended)"],
  ["random", "Generate random initial password (copy once)"],
  ["manual", "Set initial password manually"],
] as const;
const defaults = ["operator", "supervisor"];
function memberName(m: Member) {
  return m.display_name || m.real_name || m.name || m.id;
}

export function SlackAssignmentForm({
  users,
  roles,
  requests,
  selected,
  onResult,
}: {
  users: UserRecord[];
  roles: RoleDef[];
  requests: LinkRequest[];
  selected?: LinkRequest;
  onResult: (result: Assignment | null) => void;
}) {
  const client = useQueryClient();
  const toast = useToast();
  const form = useRef<HTMLFormElement>(null);
  const chatLink = useChatLink();
  const configured = !!chatLink.data?.configured;
  const directory = useDirectory("members", configured);
  const [search, setSearch] = useState("");
  const [id, setId] = useState("");
  const [assigned, setAssigned] = useState(false);
  const [create, setCreate] = useState(false);
  const [existing, setExisting] = useState("");
  const [username, setUsername] = useState("");
  const [chosen, setChosen] = useState(defaults);
  const [method, setMethod] = useState("invite");
  const [password, setPassword] = useState("");
  const [hours, setHours] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const active = users.filter((u) => !u.disabled);
  const members = (directory.data?.members ?? []).filter((m) => !m.is_bot);
  const slack_user = id.trim();
  const filtered = members.filter((m) =>
    [m.id, m.name, m.real_name, m.display_name, m.email].join(" ").toLowerCase().includes(search.trim().toLowerCase()),
  );
  const member = members.find((m) => m.id === slack_user);
  const request = requests.find((r) => r.slack_user === slack_user);
  const name = member ? memberName(member) : "";
  const display_name = assigned ? request?.display_name || name : name || request?.display_name;
  const slack_email = assigned ? request?.slack_email || member?.email : member?.email || request?.slack_email;
  useEffect(() => {
    if (!selected) return;
    setAssigned(true);
    setId(selected.slack_user);
    setSearch("");
    setError("");
    setPassword("");
    form.current?.scrollIntoView?.({ behavior: "smooth", block: "nearest" });
    form.current?.querySelector<HTMLElement>("[data-account]")?.focus({ preventScroll: true });
  }, [selected]);
  function choose(value: string) {
    setAssigned(false);
    setId(value);
    setError("");
  }
  async function submit() {
    const user = create ? username.trim() : existing;
    if (!slack_user) return setError("Slack user ID is required");
    if (/\s/.test(slack_user) || new TextEncoder().encode(slack_user).length > 64)
      return setError("Use a Slack user ID up to 64 bytes without spaces.");
    if (!user) return setError(create ? "Username is required" : "Select a VIRCA user");
    if (create && (!/^[A-Za-z0-9._-]{1,64}$/.test(user) || user === "system"))
      return setError("Use 1–64 letters, digits, dots, underscores or hyphens. The name system is reserved.");
    if (create && method === "manual" && !password) return setError("Password is required");
    setBusy(true);
    setError("");
    onResult(null);
    try {
      const result = await api.post<Assignment>("/api/chat/links", {
        slack_user,
        username: user,
        create_user: create,
        team_id: request?.team_id || undefined,
        display_name: display_name || undefined,
        slack_email: slack_email || undefined,
        ...(create
          ? {
              role: (chosen.length ? chosen : defaults).join(","),
              expires_hours: hours,
              ...(method === "invite"
                ? { send_invite: true }
                : method === "random"
                  ? { random_password: true }
                  : { password }),
            }
          : {}),
      });
      if (result.generated_password || result.invite_path || result.invite_url) onResult(result);
      else toast.push("Slack account linked.", "ok");
      setPassword("");
      setUsername("");
      setExisting("");
      choose("");
      setSearch("");
      setCreate(false);
      setChosen(defaults);
      setHours(0);
      setMethod("invite");
      await refreshMapping(client);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not link account");
    } finally {
      setBusy(false);
    }
  }
  return (
    <form
      ref={form}
      onSubmit={(e) => {
        e.preventDefault();
        void submit();
      }}
    >
      <fieldset disabled={busy} className="space-y-3">
        <h3 className="section-title">Assign Slack member to VIRCA user</h3>
        <div className="grid items-end gap-3 md:grid-cols-2 xl:grid-cols-[1fr_1.6fr_1fr_auto]">
          <div>
            <Label htmlFor="sl-find">Find member</Label>
            <Input
              id="sl-find"
              autoComplete="off"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Name, ID or email"
            />
          </div>
          <div className="min-w-0">
            <Label htmlFor="sl-member">Slack member</Label>
            <Select id="sl-member" value={slack_user} onChange={(e) => choose(e.target.value)}>
              <option value="">-- pick Slack member or enter ID --</option>
              {slack_user && !filtered.some((m) => m.id === slack_user) && (
                <option value={slack_user}>{slack_user}</option>
              )}
              {filtered.map((m) => (
                <option value={m.id} key={m.id}>
                  @{memberName(m)} ({m.id}){m.email && " · " + m.email}
                </option>
              ))}
            </Select>
          </div>
          <div>
            <Label htmlFor="sl-id">Slack user ID</Label>
            <Input
              id="sl-id"
              autoComplete="off"
              value={id}
              onChange={(e) => choose(e.target.value)}
              placeholder="U0123ABCD"
            />
          </div>
          <Button
            onClick={() => {
              if (!configured || chatLink.isError) void chatLink.refetch();
              if (configured) directory.refresh();
            }}
            disabled={directory.loading || chatLink.isFetching}
          >
            Refresh directory
          </Button>
        </div>
        <p>
          {chatLink.isFetching || directory.loading
            ? "Loading Slack directory…"
            : chatLink.isError
              ? "Could not check the Slack connection (" +
                chatLink.error.message +
                ") — refresh to retry, or enter Slack user ID manually."
              : !configured
                ? "Slack directory unavailable — enter Slack user ID manually."
                : directory.error
                  ? "Directory unavailable (" + directory.error + ") — enter Slack user ID manually."
                  : members.length +
                    " member" +
                    (members.length === 1 ? "" : "s") +
                    (directory.data?.fetched_ms ? " · " + ago(directory.data.fetched_ms) : "")}
        </p>
        {(display_name || slack_email) && (
          <p>Selected member: {[display_name, slack_email].filter(Boolean).join(" · ")}</p>
        )}
        <div className="grid md:grid-cols-2 gap-3">
          <div>
            <Label htmlFor="sl-action">Action</Label>
            <Select
              id="sl-action"
              value={create ? "create" : "existing"}
              onChange={(e) => {
                setCreate(e.target.value === "create");
                setPassword("");
                setError("");
              }}
            >
              <option value="existing">Link existing VIRCA user</option>
              <option value="create">Create new VIRCA user and link</option>
            </Select>
          </div>
          {create ? (
            <div>
              <Label htmlFor="sl-username">Username</Label>
              <Input
                id="sl-username"
                data-account
                autoComplete="off"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
              />
            </div>
          ) : (
            <div>
              <Label htmlFor="sl-existing">VIRCA user</Label>
              <Select id="sl-existing" data-account value={existing} onChange={(e) => setExisting(e.target.value)}>
                <option value="">{active.length ? "-- select user --" : "-- no active users --"}</option>
                {active.map((u) => (
                  <option key={u.username} value={u.username}>
                    {u.username} ({u.role})
                  </option>
                ))}
              </Select>
            </div>
          )}
        </div>
        {create && (
          <div className="space-y-3 rounded-lg p-3 border border-[var(--line-default)]">
            <fieldset>
              <legend className="font-semibold mb-2">Roles</legend>
              <div className="flex flex-wrap gap-3">
                {(roles.length ? roles.map((r) => r.name) : defaults).map((name) => (
                  <label className="flex gap-1 items-center" key={name}>
                    <input
                      type="checkbox"
                      checked={chosen.includes(name)}
                      onChange={(e) =>
                        setChosen(e.target.checked ? [...chosen, name] : chosen.filter((r) => r !== name))
                      }
                    />
                    {name}
                  </label>
                ))}
              </div>
            </fieldset>
            <div className="max-w-xs">
              <Label htmlFor="sl-hours">Temporary</Label>
              <Select id="sl-hours" value={hours} onChange={(e) => setHours(Number(e.target.value))}>
                {TEMP_CHOICES.map(([v, l]) => (
                  <option key={v} value={v}>
                    {l}
                  </option>
                ))}
              </Select>
            </div>
            <fieldset className="space-y-2">
              <legend className="font-semibold">Web password setup</legend>
              {passwordChoices.map(([value, label]) => (
                <label key={value} className="flex gap-2 items-center">
                  <input
                    type="radio"
                    name="web-password"
                    checked={method === value}
                    onChange={() => {
                      setMethod(value);
                      setPassword("");
                    }}
                  />
                  {label}
                </label>
              ))}
              {method === "manual" && (
                <div>
                  <Label htmlFor="sl-password">Initial password</Label>
                  <Input
                    type="password"
                    autoComplete="new-password"
                    id="sl-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                  />
                </div>
              )}
            </fieldset>
          </div>
        )}
        <FieldError message={error} />
        <Button type="submit" variant="primary" disabled={busy}>
          Assign &amp; link
        </Button>
      </fieldset>
    </form>
  );
}
