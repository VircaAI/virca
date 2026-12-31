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
  username: "admin", role: "admin", roles: ["admin"], permissions: ["tokens.manage", "tokens.delete", "view"], level: "critical", csrf: "c", welcome_seen: true, vgent_port: 7800,
};
const tok = (id: number, name: string, revoked: boolean, refs?: string[]) => ({
  id, name, role: "operator", created_by: "admin", created_ms: 1, last_used_ms: 0, revoked, revoked_ms: revoked ? 2 : 0, expires_ms: 0, owner: "", refs,
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  setSessionPermissions([]);
});

function mount(deletes: string[]) {
  setSessionPermissions(me.permissions);
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input);
    if (init?.method === "DELETE") {
      deletes.push(url);
      return Response.json({ deleted: true });
    }
    if (url.endsWith("/api/mcp-tokens")) {
      return Response.json({ tokens: [tok(1, "live_op", false), tok(2, "old_free", true, []), tok(3, "old_chained", true, ["approver chain: upper approver of kim"])] });
    }
    if (url.endsWith("/api/roles")) return Response.json({ roles: [], permissions: [] });
    if (url.endsWith("/api/approvers")) return Response.json({ principals: [], gaps: 0, default_approvers: [] });
    if (url.endsWith("/api/ai-approver/who")) return Response.json({ tokens: [] });
    return Response.json({});
  });
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  render(<QueryClientProvider client={qc}><ToastProvider><McpPage me={me} route={parseHash("#mcp")} /></ToastProvider></QueryClientProvider>);
}

describe("revoked MCP tokens", () => {
  it("are hidden until asked for, and delete only when nothing refers to them", async () => {
    const deletes: string[] = [];
    mount(deletes);
    expect(await screen.findByText("live_op")).toBeInTheDocument();
    expect(screen.queryByText("old_free")).toBeNull();
    fireEvent.click(screen.getByLabelText("Show revoked (2)"));
    expect(screen.getByText("old_free")).toBeInTheDocument();
    // A referenced token: the dialog says what refers to it and cannot be confirmed.
    fireEvent.click(within(screen.getByText("old_chained").closest("tr")!).getByRole("button", { name: /Delete/ }));
    let dialog = within(await screen.findByRole("dialog"));
    expect(dialog.getByText(/upper approver of kim/)).toBeInTheDocument();
    expect(dialog.getByRole("button", { name: "Delete token" })).toBeDisabled();
    fireEvent.click(dialog.getByRole("button", { name: "Cancel" }));
    // A free one is deleted.
    fireEvent.click(within(screen.getByText("old_free").closest("tr")!).getByRole("button", { name: /Delete/ }));
    dialog = within(await screen.findByRole("dialog"));
    fireEvent.click(dialog.getByRole("button", { name: "Delete token" }));
    await waitFor(() => expect(deletes).toEqual(["/api/mcp-tokens/2"]));
    // Active tokens have no Delete.
    expect(within(screen.getByText("live_op").closest("tr")!).queryByRole("button", { name: /^Delete$/ })).toBeNull();
  });
});
