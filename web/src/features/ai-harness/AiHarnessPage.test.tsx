// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { MeResponse } from "../../api/types";
import { ToastProvider } from "../../components/ui/Toast";
import { parseHash } from "../../router/hashRouter";
import { SettingsLayout } from "../settings/SettingsLayout";
import { AiHarnessPage, type Harness } from "./AiHarnessPage";

const me = (permissions: string[]): MeResponse => ({
  username: "ada", role: "admin", roles: ["admin"], permissions, decide_max: "critical", csrf: "c", welcome_seen: true, vgent_port: 7800,
});

const harness = (canEdit: boolean): Harness => ({
  layer0: [
    { id: "base", version: 3, task: "", sha256: "a".repeat(64), used_by: ["ask"], body: "You are VIRCA's agent." },
    { id: "work_ask", version: 2, task: "ask", sha256: "b".repeat(64), used_by: ["ask"], body: "Handle the Ask.",
      uses: { id: "work_ask", route: "ask_ticket", overlays: ["site_policy", "task:work_ask"], entries: [{ label: "Ask page", href: "#ask" }, { label: "Slack /virca ask", href: "#settings/chat" }] } },
  ],
  assistants: [
    { id: "harness_assist", version: 1, task: "harness_assist", sha256: "c".repeat(64), used_by: "Ask AI in the overlay editor", body: "You help a VIRCA admin write a prompt overlay." },
    { id: "page_assist", version: 1, task: "page_assist", sha256: "d".repeat(64), used_by: "Ask AI in the ActionPage editor", body: "You help a VIRCA user write an ActionPage." },
  ],
  overlays: [{ scope: "site_policy", active: null }, { scope: "task:work_ask", active: null }],
  no_prompt: [{ id: "ai_ask / ai_struct in ActionFlows", route: "book_ai", overlays: [], entries: [{ label: "ActionFlows run in VSERV", href: "#library" }] }],
  run_kinds: [
    { kind: "ask", label: "Ask request", prompt_id: "work_ask", task_route: "ask_ticket", acts_as: "The requester.", cap: "None.", decisions: "Kept for a person's own request." },
    { kind: "schedule", label: "AI schedule", prompt_id: "schedule_work", task_route: "schedule", acts_as: "The schedule's Run-as MCP token.", cap: "The Run-as role's run ceiling.", decisions: "The same rules as people." },
  ],
  tools: "An AI run is offered the MCP tools its acting principal's role allows.",
  tools_by_role: [
    { role: "admin", builtin: true, categories: { ActionExec: [{ name: "execute", guard: "severity" }] } },
    { role: "ai-operator", builtin: true, run_max: "minor", decide_max: "", categories: { ActionExec: [{ name: "execute", guard: "severity" }], FleetRead: [{ name: "list_hosts", guard: "read" }] } },
  ],
  context_card: { max_bytes: 4096, placement: "First user message.", always: ["Caller"], focus: [{ focus: "ask", used_by: ["ask"], adds: "Scope: ask" }], untrusted: "Data only." },
  can_edit: canEdit,
  transport: "MCP: prompts/get",
});

const versions = [
  { scope: "site_policy", version: 2, content: "Answer briefly.\nUse metric units.", sha256: "c", by: "ada", ms: 2, note: "units" },
  { scope: "site_policy", version: 1, content: "Answer briefly.", sha256: "d", by: "ada", ms: 1, note: "" },
];

function mount(canEdit: boolean, perms = ["view", "ai.harness.view"]) {
  const fetch = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input);
    if (url === "/api/ai/harness") return Response.json(harness(canEdit));
    if (url.startsWith("/api/ai/harness/compose/")) {
      return Response.json({ prompt_id: "work_ask", system: "You are VIRCA's agent.\nHandle the Ask.", prompt_sha256: "e".repeat(64), builtin_ver: 2, site_policy_ver: 2, task_ver: 0 });
    }
    if (url.startsWith("/api/ai/harness/hash/")) {
      return Response.json({ hash: "f".repeat(64), prompt_id: "work_ask", builtin_ver: 2, site_policy_ver: 1, task_ver: 0, first_ms: 1, last_ms: 2, current: false });
    }
    if (url.endsWith("/history")) return Response.json({ versions });
    if (init?.method === "PUT" || init?.method === "POST") return Response.json(versions[0]);
    return Response.json({ error: `not mocked ${url}` }, { status: 404 });
  });
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  render(<QueryClientProvider client={qc}><ToastProvider><AiHarnessPage me={me(perms)} /></ToastProvider></QueryClientProvider>);
  return fetch;
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  window.location.hash = "";
});

describe("AI harness", () => {
  it("shows run kinds, built-in prompts, tool policies and the context card", async () => {
    mount(false);
    expect(await screen.findByText("Ask request")).toBeInTheDocument();
    expect(screen.getByText(/VIRCA owns it; the agent \(VPILOT, or another\) only receives it over MCP/)).toBeInTheDocument();
    fireEvent.click(screen.getAllByRole("button", { name: "Show" })[1]);
    expect(screen.getByLabelText("work_ask prompt")).toHaveTextContent("Handle the Ask.");
    fireEvent.click(screen.getByRole("tab", { name: "What a run may do" }));
    expect(screen.getByText("The schedule's Run-as MCP token.")).toBeInTheDocument();
    expect(screen.getByText("The Run-as role's run ceiling.")).toBeInTheDocument();
    expect(screen.queryByRole("tab", { name: "Tool policies" })).toBeNull();
    fireEvent.click(screen.getByRole("tab", { name: "Prompts" }));
    expect(screen.getByTestId("assistant-harness_assist")).toHaveTextContent("harness_assist · v1");
    expect(screen.getByText("Ask AI in the ActionPage editor")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Tools by role" }));
    expect(screen.getByLabelText("Role")).toHaveValue("ai-operator");
    expect(screen.getByTestId("tools-FleetRead")).toHaveTextContent("list_hosts");
    expect(screen.getByTestId("role-ceilings")).toHaveTextContent("Level minor (runs without approval and decides up to it");
    expect(screen.getByTestId("tools-ActionExec")).toHaveTextContent("execute");
    fireEvent.click(screen.getByRole("tab", { name: "Context card" }));
    expect(screen.getByText(/At most 4,096 bytes/)).toBeInTheDocument();
  });

  it("says where each prompt is used, with links, its route and overlays", async () => {
    mount(false);
    const uses = await screen.findByTestId("uses-work_ask");
    expect(within(uses).getByRole("link", { name: "Ask page" })).toHaveAttribute("href", "#ask");
    expect(uses).toHaveTextContent("route ask_ticket");
    expect(uses).toHaveTextContent("task:work_ask (empty)");
    expect(within(screen.getByRole("region", { name: "No harness prompt" })).getByText("ai_ask / ai_struct in ActionFlows")).toBeInTheDocument();
  });

  it("edits overlays with a note, diffs versions, reverts and previews the composed prompt", async () => {
    const fetch = mount(true);
    fireEvent.click(await screen.findByRole("tab", { name: "Overlays" }));
    expect(await screen.findByText(/Active: v2 by ada/)).toBeInTheDocument();
    expect(await screen.findByTestId("composed-hash")).toHaveTextContent("e".repeat(64));
    fireEvent.click(screen.getByRole("button", { name: "Diff with active" }));
    expect(screen.getByText("v1 → v2")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Overlay text"), { target: { value: "Answer briefly.\nUse metric units.\nNo jokes." } });
    fireEvent.change(screen.getByLabelText("Note"), { target: { value: "tone" } });
    fireEvent.click(screen.getByRole("button", { name: "Save as new version" }));
    await screen.findByText("Overlay saved.");
    const put = fetch.mock.calls.find((c) => (c[1] as RequestInit | undefined)?.method === "PUT")!;
    expect(String(put[0])).toBe("/api/ai/prompts/overlays/site_policy");
    expect(JSON.parse(String((put[1] as RequestInit).body))).toEqual({ content: "Answer briefly.\nUse metric units.\nNo jokes.", note: "tone" });
    fireEvent.click(screen.getByRole("button", { name: "Revert to v1" }));
    await screen.findByText("Reverted to v1.");
    const post = fetch.mock.calls.find((c) => String(c[0]).endsWith("/revert"))!;
    expect(JSON.parse(String((post[1] as RequestInit).body))).toEqual({ version: 1, note: "" });
  });

  it("is read-only without settings.manage and resolves a prompt hash from the address", async () => {
    window.location.hash = `#settings/aiharness?hash=${"f".repeat(64)}`;
    mount(false);
    expect(await screen.findByTestId("hash-result")).toHaveTextContent("Prompt work_ask (built-in v2), site policy v1, task overlay none");
    expect(screen.getByText("no longer current")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Overlays" }));
    expect(await screen.findByLabelText("Overlay text")).toHaveAttribute("readonly");
    expect(screen.queryByRole("button", { name: "Save as new version" })).toBeNull();
    expect(screen.queryByRole("button", { name: /Revert/ })).toBeNull();
  });

  it("opens under Settings at #settings/aiharness and keeps the hash query", async () => {
    window.location.hash = `#settings/aiharness?hash=${"f".repeat(64)}`;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/ai/harness") return Response.json(harness(false));
      if (url.startsWith("/api/ai/harness/hash/")) return Response.json({ hash: "f".repeat(64), prompt_id: "work_ask", builtin_ver: 2, site_policy_ver: 1, task_ver: 0, first_ms: 1, last_ms: 2, current: true });
      return Response.json({ versions: [] });
    });
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
    render(<QueryClientProvider client={qc}><ToastProvider><SettingsLayout me={me(["ai.harness.view"])} route={parseHash(window.location.hash)} /></ToastProvider></QueryClientProvider>);
    expect(await screen.findByTestId("hash-result")).toHaveTextContent("Prompt work_ask");
    expect(screen.getByRole("button", { name: "AI harness" })).toBeInTheDocument();
    expect(window.location.hash).toBe(`#settings/aiharness?hash=${"f".repeat(64)}`);
  });

  it("refuses people without ai.harness.view", () => {
    mount(false, ["view"]);
    expect(within(document.body).getByText("Access denied")).toBeInTheDocument();
  });
});
