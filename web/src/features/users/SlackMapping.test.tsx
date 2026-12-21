// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { MeResponse } from "../../api/types";
import { ToastProvider } from "../../components/ui/Toast";
import { parseHash } from "../../router/hashRouter";
import { UsersPage } from "./UsersPage";
import { AccountPage } from "../account/AccountPage";

const me: MeResponse = {
  username: "admin",
  role: "admin",
  roles: ["admin"],
  permissions: ["users.manage", "view", "settings.manage"],
  decide_max: "critical",
  csrf: "test",
  welcome_seen: true, vgent_port: 7800,
};
const sample = { username: "kim", role: "operator", disabled: false, created_ms: 1, expires_ms: 0, locked_until_ms: 0 };
const request = {
  slack_user: "U1",
  team_id: "T1",
  display_name: "From request",
  slack_email: "requested@test.invalid",
  note: "Need access",
  requested_ms: 5,
};
const json = (data: unknown, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json" } });
function setup(handler: (url: string, init?: RequestInit) => Response | undefined, route = "#users/slack") {
  const calls = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input);
    const response = handler(url, init);
    if (response) return response;
    switch (url) {
      case "/api/users":
        return json([
          sample,
          { ...sample, username: "invited-user", invited: true },
          { ...sample, username: "disabled-user", disabled: true },
        ]);
      case "/api/approvers":
        return json({ principals: [], gaps: 0, default_approvers: [] });
      case "/api/roles":
        return json({
          roles: [
            { name: "operator", permissions: [] },
            { name: "supervisor", permissions: ["run.approve"] },
          ],
        });
      case "/api/chat/link-requests":
        return json({ requests: [request] });
      case "/api/chat/links":
        return json({ links: [] });
      case "/api/me/chat-link":
        return json({ configured: true, slack_user: null, linked_ms: null });
      case "/api/settings/chat/members":
        return json({
          members: [
            { id: "U1", name: "directory", email: "directory@test.invalid" },
            { id: "U2", real_name: "Member two", email: "two@test.invalid" },
            { id: "BOT", is_bot: true },
          ],
        });
    }
    return json({});
  });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  function page(hash: string) {
    return (
      <QueryClientProvider client={client}>
        <ToastProvider>
          {hash.startsWith("#account") ? (
            <AccountPage me={me} route={parseHash(hash)} />
          ) : (
            <UsersPage me={me} route={parseHash(hash)} />
          )}
        </ToastProvider>
      </QueryClientProvider>
    );
  }
  const view = render(page(route));
  return { calls, client, go: (hash: string) => view.rerender(page(hash)) };
}
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("Slack mapping", () => {
  it("keeps manual entry available and waits for Slack configuration before loading members", async () => {
    let configured = false;
    const { calls } = setup((url) => {
      if (url === "/api/me/chat-link") return json({ configured });
    });
    await screen.findByText(/Slack directory unavailable/);
    const id = screen.getByLabelText("Slack user ID");
    fireEvent.change(id, { target: { value: "U2" } });
    expect(calls.mock.calls.some(([url]) => String(url).includes("/chat/members"))).toBe(false);
    configured = true;
    fireEvent.click(screen.getByText("Refresh directory"));
    await screen.findByText("2 members");
    expect(id).toHaveValue("U2");
  });

  it("shows a failed Slack connection check instead of reading it as not configured, and recovers", async () => {
    let failing = true;
    const { calls } = setup((url) => {
      if (url === "/api/me/chat-link" && failing) return json({ error: "store is locked" }, 500);
    });
    await screen.findByText(/Could not check the Slack connection \(store is locked\)/);
    expect(screen.queryByText(/Slack directory unavailable/)).toBeNull();
    const id = screen.getByLabelText("Slack user ID");
    fireEvent.change(id, { target: { value: "U2" } });
    expect(id).toHaveValue("U2");
    expect(screen.getByText("Assign & link")).toBeEnabled();
    expect(calls.mock.calls.some(([url]) => String(url).includes("/chat/members"))).toBe(false);
    failing = false;
    fireEvent.click(screen.getByText("Refresh directory"));
    await screen.findByText("2 members");
    expect(screen.queryByText(/Could not check the Slack connection/)).toBeNull();
    expect(id).toHaveValue("U2");
  });

  it("keeps the account Slack tab with the error and a retry when the check fails", async () => {
    let failing = true;
    setup((url) => {
      if (url === "/api/me/chat-link" && failing) return json({ error: "store is locked" }, 500);
    }, "#account/slack");
    expect(await screen.findByRole("alert")).toHaveTextContent("Could not check the Slack connection: store is locked");
    expect(screen.queryByText(/Slack is not configured yet/)).toBeNull();
    expect(screen.queryByText("Get a link code")).toBeNull();
    failing = false;
    fireEvent.click(screen.getByText("Retry"));
    await screen.findByText("Get a link code");
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("prefills a chat_link_request without posting, links an active user and refreshes both tables", async () => {
    let body: unknown;
    const { calls } = setup((url, init) => {
      if (url === "/api/chat/links" && init?.method === "POST") {
        body = JSON.parse(String(init.body));
        return json({ username: "kim", slack_user: "U1", created: false });
      }
      if (body && url === "/api/chat/link-requests") return json({ requests: [] });
      if (body && url === "/api/chat/links")
        return json({ links: [{ ...request, username: "kim", linked_by: "admin", linked_ms: 12 }] });
    });
    await screen.findByText("2 members");
    expect(screen.getByText("Settings → Chat")).toHaveAttribute("href", "#settings/chat");
    fireEvent.change(screen.getByLabelText("Find member"), { target: { value: "TWO@" } });
    expect(screen.getByLabelText("Slack member").querySelectorAll("option")).toHaveLength(2);
    fireEvent.click(screen.getByText("Assign"));
    expect(screen.getByLabelText("VIRCA user")).toHaveFocus();
    expect(screen.getByLabelText("Find member")).toHaveValue("");
    expect(screen.getByLabelText("Slack user ID")).toHaveValue("U1");
    expect(screen.getByText(/Selected member: From request/)).toBeInTheDocument();
    expect(body).toBeUndefined();
    expect(screen.queryByRole("option", { name: /disabled-user/ })).toBeNull();
    fireEvent.change(screen.getByLabelText("VIRCA user"), { target: { value: "kim" } });
    fireEvent.click(screen.getByText("Assign & link"));
    await screen.findByText("No pending access requests.");
    expect(body).toEqual({
      slack_user: "U1",
      team_id: "T1",
      username: "kim",
      display_name: request.display_name,
      slack_email: request.slack_email,
      create_user: false,
    });
    expect(calls.mock.calls.filter(([url]) => url === "/api/users").length).toBeGreaterThan(1);
    expect(screen.queryByText("Copy link")).toBeNull();
    fireEvent.click(await screen.findByText("Unlink"));
    await waitFor(() =>
      expect(calls).toHaveBeenCalledWith("/api/chat/links/kim", expect.objectContaining({ method: "DELETE" })),
    );
  });
  it("dismisses access requests by Slack ID, preserves manual IDs and drops stale workspace metadata", async () => {
    let dismissed = false,
      body: unknown;
    setup((url, init) => {
      if (url === "/api/chat/link-requests/U1" && init?.method === "DELETE") {
        dismissed = true;
        return json({ deleted: true });
      }
      if (dismissed && url === "/api/chat/link-requests") return json({ requests: [] });
      if (url.endsWith("/members?refresh=1")) return json({ error: "scope missing" }, 502);
      if (url === "/api/chat/links" && init?.method === "POST") {
        body = JSON.parse(String(init.body));
        return json({ error: "account locked" }, 409);
      }
    });
    fireEvent.click(await screen.findByText("Assign"));
    fireEvent.change(screen.getByLabelText("Slack user ID"), { target: { value: " Uunknown " } });
    fireEvent.click(screen.getByText("Refresh directory"));
    await screen.findByText(/Directory unavailable/);
    expect(screen.getByLabelText("Slack member")).toHaveValue("Uunknown");
    fireEvent.change(screen.getByLabelText("VIRCA user"), { target: { value: "kim" } });
    fireEvent.click(screen.getByText("Assign & link"));
    await screen.findByText("account locked");
    expect(body).toEqual({ username: "kim", slack_user: "Uunknown", create_user: false });
    expect(screen.getByRole("button", { name: "Assign & link" })).toBeEnabled();
    fireEvent.click(screen.getByText("Dismiss"));
    await screen.findByText("No pending access requests.");
    expect(dismissed).toBe(true);
  });
  it("uses invite_dm_sent for creation and dm_sent for reissues without caching the links", async () => {
    let body: unknown;
    const { client, calls, go } = setup((url, init) => {
      if (url === "/api/chat/link-requests") return json({ requests: [] });
      if (url === "/api/chat/links" && init?.method === "POST") {
        body = JSON.parse(String(init.body));
        return json({
          username: "new",
          slack_user: "U2",
          created: true,
          invite_url: "https://ui.test/#invite/one-use",
          invite_dm_sent: true,
        });
      }
      if (url === "/api/users/invited-user/invite")
        return json({
          username: "invited-user",
          invite_path: "/#invite/again",
          invite_url: null,
          dm_sent: false,
          slack_user: "U3",
        });
    });
    await screen.findByText("2 members");
    expect(screen.getByText("invited")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Slack member"), { target: { value: "U2" } });
    fireEvent.change(screen.getByLabelText("Action"), { target: { value: "create" } });
    fireEvent.change(screen.getByLabelText("Username"), { target: { value: "new" } });
    fireEvent.change(screen.getByLabelText("Temporary"), { target: { value: "168" } });
    fireEvent.click(screen.getByText("Assign & link"));
    await screen.findByText("https://ui.test/#invite/one-use");
    expect(screen.getByText(/Queued for Slack DM/)).toBeInTheDocument();
    expect(body).toEqual({
      username: "new",
      slack_user: "U2",
      display_name: "Member two",
      slack_email: "two@test.invalid",
      create_user: true,
      role: "operator,supervisor",
      expires_hours: 168,
      send_invite: true,
    });
    expect(JSON.stringify(client.getQueriesData({}))).not.toContain("one-use");
    fireEvent.click(screen.getByText("Dismiss"));
    expect(screen.queryByText("Copy link")).toBeNull();
    fireEvent.click(screen.getByText("Resend invite"));
    await screen.findByText(location.origin + "/#invite/again");
    expect(screen.getByText(/Share the link manually/)).toBeInTheDocument();
    expect(calls).toHaveBeenCalledWith(
      "/api/users/invited-user/invite",
      expect.objectContaining({ method: "POST", body: "{}" }),
    );
    go("#users");
    await screen.findByText("2 members");
    expect(screen.queryByText("Copy link")).toBeNull();
  });
  it("clears the manual password when switching modes and displays a generated password once", async () => {
    let body: unknown;
    const { client } = setup((url, init) => {
      if (url === "/api/chat/links" && init?.method === "POST") {
        body = JSON.parse(String(init.body));
        return json({ username: "new", created: true, generated_password: "mock-generated", slack_user: "UU" });
      }
    });
    fireEvent.change(await screen.findByLabelText("Slack user ID"), { target: { value: "UU" } });
    fireEvent.change(screen.getByLabelText("Action"), { target: { value: "create" } });
    fireEvent.change(screen.getByLabelText("Username"), { target: { value: "new" } });
    fireEvent.click(screen.getByLabelText(/Set initial password manually/));
    fireEvent.change(screen.getByLabelText("Initial password"), { target: { value: "mock-manual" } });
    fireEvent.click(screen.getByLabelText(/Generate random/));
    fireEvent.click(screen.getByLabelText(/Set initial password manually/));
    expect(screen.getByLabelText("Initial password")).toHaveValue("");
    fireEvent.click(screen.getByText("Assign & link"));
    expect(screen.getByText("Password is required")).toBeInTheDocument();
    fireEvent.click(screen.getByLabelText(/Generate random/));
    fireEvent.click(screen.getByText("Assign & link"));
    const copy = await screen.findByRole("button", { name: "Copy password" });
    expect(body).toEqual({
      username: "new",
      slack_user: "UU",
      create_user: true,
      role: "operator,supervisor",
      expires_hours: 0,
      random_password: true,
    });
    expect(JSON.stringify(client.getQueriesData({}))).not.toContain("mock-generated");
    expect(client.getMutationCache().getAll()).toHaveLength(0);
    fireEvent.click(within(copy.parentElement!.parentElement!).getByText("Dismiss"));
    expect(screen.queryByText("mock-generated")).toBeNull();
  });
  it("requests the account link command without a body", async () => {
    const { calls } = setup((url, init) => {
      if (url === "/api/me/chat-link")
        return json(
          init?.method === "POST" ? { command: "/virca link sample" } : { configured: true, slack_user: null },
        );
    }, "#account/slack");
    fireEvent.click(await screen.findByText("Get a link code"));
    await screen.findByText("/virca link sample");
    expect(calls).toHaveBeenCalledWith(
      "/api/me/chat-link",
      expect.objectContaining({ method: "POST", body: undefined }),
    );
  });
});
