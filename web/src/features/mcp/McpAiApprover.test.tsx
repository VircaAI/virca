// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { MeResponse } from "../../api/types";
import { ToastProvider } from "../../components/ui/Toast";
import { setSessionPermissions } from "../../lib/session";
import { parseHash } from "../../router/hashRouter";
import { McpPage } from "./McpPage";

const me: MeResponse = {
  username: "admin", role: "admin", roles: ["admin"], permissions: ["tokens.manage", "settings.manage", "view"], decide_max: "critical", csrf: "c", welcome_seen: true, vgent_port: 7800,
};

const tok = (id: number, name: string, role: string) => ({ id, name, role, created_by: "admin", created_ms: 1, last_used_ms: 0, revoked: false, expires_ms: 0, owner: "" });

function mount(perms: string[]) {
  setSessionPermissions(perms);
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    const url = String(input);
    if (url.endsWith("/api/mcp-tokens")) return Response.json({ tokens: [tok(1, "boss_ai", "ai-supervisor"), tok(2, "sup2", "ai-operator,ai-supervisor"), tok(3, "ops_ai", "ai-operator")] });
    if (url.endsWith("/api/ai-approver/who")) return Response.json({ tokens: [{ name: "boss_ai", enabled: true }, { name: "sup2", enabled: false }] });
    if (url.endsWith("/api/approvers")) return Response.json({ principals: [], gaps: 0, default_approvers: [] });
    if (url.endsWith("/api/roles")) return Response.json({ roles: [], permissions: [] });
    return Response.json({});
  });
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  render(<QueryClientProvider client={qc}><ToastProvider><McpPage me={me} route={parseHash("#mcp")} /></ToastProvider></QueryClientProvider>);
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  setSessionPermissions([]);
});

describe("MCP tokens and the AI approver", () => {
  it("shows each ai-supervisor token's AI approver switch state, linking to that token", async () => {
    mount(me.permissions);
    expect(await screen.findByRole("link", { name: "AI approver: on →" })).toHaveAttribute("href", "#ai-approver?token=boss_ai");
    expect(screen.getByRole("link", { name: "AI approver: off →" })).toHaveAttribute("href", "#ai-approver?token=sup2");
    const opsRow = screen.getByText("ops_ai").closest("tr")!;
    expect(within(opsRow).queryByText(/AI approver/)).toBeNull();
  });

  it("shows no link without settings.manage", async () => {
    mount(["tokens.manage", "view"]);
    expect(await screen.findByText("AI approver: on")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /AI approver/ })).toBeNull();
  });
});
