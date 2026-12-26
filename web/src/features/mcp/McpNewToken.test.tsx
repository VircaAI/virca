// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { MeResponse } from "../../api/types";
import { ToastProvider } from "../../components/ui/Toast";
import { setSessionPermissions } from "../../lib/session";
import { parseHash } from "../../router/hashRouter";
import { McpPage } from "./McpPage";

const me: MeResponse = {
  username: "admin", role: "admin", roles: ["admin"], permissions: ["tokens.manage", "settings.manage", "view"], decide_max: "critical", csrf: "c", welcome_seen: true, vgent_port: 7800,
};

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  setSessionPermissions([]);
});

describe("new MCP token", () => {
  it("starts with no role, keeps Create disabled until one is checked, and sends the checked roles", async () => {
    setSessionPermissions(me.permissions);
    const posts: unknown[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (init?.method === "POST" && url.endsWith("/api/mcp-tokens")) {
        posts.push(JSON.parse(String(init.body)));
        return Response.json({ name: "sup", token: "t", role: "ai-supervisor" });
      }
      if (url.endsWith("/api/mcp-tokens")) return Response.json({ tokens: [] });
      if (url.endsWith("/api/roles")) {
        return Response.json({ roles: [{ name: "operator", description: "op" }, { name: "ai-supervisor", description: "AI approver" }], permissions: [] });
      }
      if (url.endsWith("/api/approvers")) return Response.json({ principals: [], gaps: 0, default_approvers: [] });
      if (url.endsWith("/api/ai-approver/who")) return Response.json({ tokens: [] });
      return Response.json({});
    });
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
    render(<QueryClientProvider client={qc}><ToastProvider><McpPage me={me} route={parseHash("#mcp")} /></ToastProvider></QueryClientProvider>);
    fireEvent.click(await screen.findByRole("button", { name: /New token/ }));
    const dialog = within(await screen.findByRole("dialog"));
    await dialog.findByText("ai-supervisor");
    expect(dialog.getAllByRole("checkbox").every((c) => !(c as HTMLInputElement).checked)).toBe(true);
    expect(dialog.getByTestId("mcp-token-selected")).toHaveTextContent("Selected: none");
    expect(dialog.getByRole("button", { name: "Create" })).toBeDisabled();
    expect(dialog.getByTestId("mcp-token-no-role")).toHaveTextContent("Select at least one role");
    fireEvent.change(dialog.getByLabelText("Token name"), { target: { value: "sup" } });
    fireEvent.click(dialog.getByRole("checkbox", { name: /ai-supervisor/ }));
    expect(dialog.getByTestId("mcp-token-selected")).toHaveTextContent("Selected: ai-supervisor");
    expect(dialog.getByRole("button", { name: "Create" })).toBeEnabled();
    fireEvent.click(dialog.getByRole("button", { name: "Create" }));
    await waitFor(() => expect(posts[0]).toMatchObject({ name: "sup", role: "ai-supervisor" }));
  });
});
