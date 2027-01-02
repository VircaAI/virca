// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { MeResponse } from "../../api/types";
import { ToastProvider } from "../../components/ui/Toast";
import { parseHash } from "../../router/hashRouter";
import { ExecutionRulesPage, type Policy } from "./ExecutionRulesPage";
import { IncidentGuidePage, parseMustNotify } from "./IncidentGuidePage";

const me = (permissions: string[]): MeResponse => ({
  username: "ada", role: "admin", roles: ["admin"], permissions, level: "critical", csrf: "c", welcome_seen: true, vgent_port: 7800,
});

const pol = (stage: Policy["stage"], run_as = ""): Policy => ({
  run_as, stage, auto: { trusted_playbooks_only: true, agent_written_books: false, multi_host_flows: false },
  quiet_hours: "", max_actions: 5, plan_budget: 3, notify: { targets: [], level: "warning" },
});

function mount(canEdit = true) {
  const fetch = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input);
    if (init?.method === "PUT" || init?.method === "DELETE") return Response.json({ ok: true });
    if (url === "/api/incident-agent/policy") {
      return Response.json({
        rows: [
          { group: "*", policy: pol("shadow", "mcp:responder"), from: "*", version: 2, run_as_effective: "mcp:responder" },
          { group: "web", policy: pol("propose"), from: "web", version: 1, run_as_effective: "mcp:responder" },
        ],
        can_edit: canEdit,
      });
    }
    if (url === "/api/incident-agent/guide") {
      return Response.json({
        scopes: [{ scope: "group:web", guide: { plan_scope: "remediate" }, version: 3, updated_by: "kim", updated_ms: 1 }],
        defaults: { plan_scope: "verify_only", drop: { sources: [], names: [], labels: {}, severity_floor: "minor", flap_min: 2 } },
        effective: [{ group: "web", guide: { plan_scope: "remediate" } }],
        can_edit: canEdit,
      });
    }
    if (url === "/api/event-sources") return Response.json({ sources: [{ name: "hook" }] });
    if (url.startsWith("/api/ai/prompts/overlays/")) return Response.json({ versions: [] });
    return Response.json({}, { status: 404 });
  });
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  return { fetch, qc };
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("Execution rules page", () => {
  it("lists the default and each group and saves a group's stage with its version", async () => {
    const { fetch, qc } = mount();
    render(<QueryClientProvider client={qc}><ToastProvider><ExecutionRulesPage me={me(["incident.view", "incident.policy"])} route={parseHash("#incident-policy")} /></ToastProvider></QueryClientProvider>);
    expect(await screen.findByText("Default (every group without its own)")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Stage", { selector: "#stage-web" }), { target: { value: "autonomous" } });
    fireEvent.click(screen.getAllByRole("button", { name: "Save" })[1]);
    await waitFor(() => {
      const put = fetch.mock.calls.find((c) => (c[1] as RequestInit | undefined)?.method === "PUT");
      expect(String(put![0])).toBe("/api/incident-agent/policy/web");
      expect(JSON.parse(String((put![1] as RequestInit).body))).toMatchObject({ policy: { stage: "autonomous" }, version: 1 });
    });
    fireEvent.click(screen.getByRole("button", { name: "Use the default" }));
    await waitFor(() => expect(fetch.mock.calls.some((c) => (c[1] as RequestInit | undefined)?.method === "DELETE")).toBe(true));
  });

  it("offers automatic promotion of soft guides on the default row only, off by default", async () => {
    const { fetch, qc } = mount();
    render(<QueryClientProvider client={qc}><ToastProvider><ExecutionRulesPage me={me(["incident.view", "incident.policy"])} route={parseHash("#incident-policy")} /></ToastProvider></QueryClientProvider>);
    await screen.findByText("Default (every group without its own)");
    const sw = screen.getAllByRole("switch", { name: "Promote soft guides automatically" });
    expect(sw).toHaveLength(1);
    expect(sw[0]).toHaveAttribute("aria-checked", "false");
    fireEvent.click(sw[0]);
    fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
    await waitFor(() => {
      const put = fetch.mock.calls.find((c) => (c[1] as RequestInit | undefined)?.method === "PUT");
      expect(String(put![0])).toBe("/api/incident-agent/policy/*");
      expect(JSON.parse(String((put![1] as RequestInit).body))).toMatchObject({ policy: { auto_promote_guides: true } });
    });
  });

  it("is read-only without incident.policy", async () => {
    const { qc } = mount(false);
    render(<QueryClientProvider client={qc}><ToastProvider><ExecutionRulesPage me={me(["incident.view"])} route={parseHash("#incident-policy")} /></ToastProvider></QueryClientProvider>);
    await screen.findByText("Default (every group without its own)");
    expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
  });
});

describe("Incident guide page", () => {
  it("shows a scope's hard settings as set or inherited and saves them with the scope's version", async () => {
    const { fetch, qc } = mount();
    render(<QueryClientProvider client={qc}><ToastProvider><IncidentGuidePage me={me(["incident.view", "incident.policy", "settings.manage"])} route={parseHash("#incident-guide")} /></ToastProvider></QueryClientProvider>);
    expect(await screen.findByText("Hard settings: global")).toBeInTheDocument();
    expect(screen.getAllByText("inherited").length).toBe(8);
    fireEvent.change(screen.getByLabelText("Scope"), { target: { value: "group:web" } });
    expect(await screen.findByText("Hard settings: group:web")).toBeInTheDocument();
    expect(screen.getByText("set in this scope")).toBeInTheDocument();
    expect(screen.getByRole("option", { name: "source:hook" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("switch", { name: "Set Never act on here" }));
    fireEvent.click(screen.getByRole("button", { name: "Save hard settings" }));
    await waitFor(() => {
      const put = fetch.mock.calls.find((c) => (c[1] as RequestInit | undefined)?.method === "PUT");
      expect(String(put![0])).toBe("/api/incident-agent/guide/group%3Aweb");
      expect(JSON.parse(String((put![1] as RequestInit).body))).toMatchObject({ guide: { plan_scope: "remediate", no_action: {} }, version: 3 });
    });
    expect(screen.getByText("Soft guide: group:web")).toBeInTheDocument();
  });
});

describe("must-notify lines", () => {
  it("read a level, then kind:target destinations; a line without a level is warning", () => {
    expect(parseMustNotify("critical slack:#ops email:oncall@example.com\nwebhook:pager\n\n")).toEqual([
      { level: "critical", targets: ["slack:#ops", "email:oncall@example.com"] },
      { level: "warning", targets: ["webhook:pager"] },
    ]);
    expect(parseMustNotify("critical")).toEqual([]);
  });
});
