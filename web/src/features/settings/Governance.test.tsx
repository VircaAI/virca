// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { useState, type ReactElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { MeResponse } from "../../api/types";
import { ToastProvider } from "../../components/ui/Toast";
import { UI_CONTRACT } from "../../contracts";
import { parseHash } from "../../router/hashRouter";
import { AboutPage } from "../about/AboutPage";
import { AccountPage } from "../account/AccountPage";
import { OverviewPage } from "../overview/OverviewPage";
import { AuditPage, type AuditEntry } from "../audit/AuditPage";
import { buildGettingStartedCommand, HelpPage } from "../help/HelpPage";
import { McpPage } from "../mcp/McpPage";
import { ApproverDialog, type ApproversOverview } from "../users/ApproverDialog";
import { UsersPage } from "../users/UsersPage";
import { SettingsLayout } from "./SettingsLayout";
import { AiProfilesSection } from "./core/AiProfilesSection";

const ADMIN_ME: MeResponse = {
  username: "admin",
  role: "admin",
  roles: ["admin"],
  permissions: [...UI_CONTRACT.permissions],
  decide_max: "critical",
  csrf: "csrf-test",
  welcome_seen: true, vgent_port: 7800,
};

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function renderWithProviders(ui: ReactElement, qc?: QueryClient) {
  const client =
    qc ??
    new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
  return render(
    <QueryClientProvider client={client}>
      <ToastProvider>{ui}</ToastProvider>
    </QueryClientProvider>,
  );
}

const SAMPLE_ROLES = {
  roles: [
    {
      name: "admin",
      description: "Full control",
      permissions: [...UI_CONTRACT.permissions],
      decide_max: "critical",
      builtin: true,
      holders: ["admin"],
    },
    {
      name: "supervisor",
      description: "Decides runs and deploys",
      permissions: ["view", "run.approve", "deploy.decide"],
      decide_max: "major",
      builtin: true,
      holders: ["alice", "bob"],
    },
    {
      name: "operator",
      description: "Writes and runs",
      permissions: ["view", "book.write", "run.execute"],
      decide_max: "",
      builtin: true,
      holders: ["alice", "mcp:ai_op"],
    },
    {
      name: "ai-setup",
      description: "Setup assistant",
      permissions: ["view", "settings.propose", "lines.manage"],
      decide_max: "",
      builtin: true,
      holders: [],
    },
  ],
  permissions: [
    { key: "view", area: "General", description: "View", ceiling: false, web_only: false },
    { key: "run.approve", area: "Runs", description: "Approve runs", ceiling: true, web_only: false },
  ],
};

beforeEach(() => {
  window.location.hash = "";
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("Governance & Settings (PR7)", () => {
  it("SettingsLayout shows only permitted pages, hides empty groups, and redirects unauthorized routes", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (url.endsWith("/api/roles")) return jsonResponse(SAMPLE_ROLES);
      return jsonResponse({});
    });

    // 1) Admin sees all 5 groups and all 12 settings pages
    const adminRender = renderWithProviders(<SettingsLayout me={ADMIN_ME} route={parseHash("#settings/roles")} />);
    expect(screen.getByRole("button", { name: "AI" })).toBeInTheDocument();
    const nav = screen.getByRole("navigation", { name: "Settings navigation" });
    expect(screen.getByText("Connections")).toBeInTheDocument();
    expect(nav.querySelectorAll("[data-settings-group]")).toHaveLength(5);
    expect(screen.getByRole("button", { name: "Roles and permissions" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Notifications" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Action log limits" })).toBeInTheDocument();
    adminRender.unmount();

    // 2) User with only roles.manage sees only the Access group (empty groups hidden)
    // and unauthorized #settings/general auto-redirects to #settings/roles
    const limitedMe: MeResponse = {
      ...ADMIN_ME,
      username: "role-admin",
      role: "role-editor",
      roles: ["role-editor"],
      permissions: ["view", "roles.manage"],
    };
    window.location.hash = "#settings/general";
    renderWithProviders(<SettingsLayout me={limitedMe} route={parseHash("#settings/general")} />);

    const limitedNav = screen.getByRole("navigation", { name: "Settings navigation" });
    const visibleGroups = limitedNav.querySelectorAll("[data-settings-group]");
    expect(visibleGroups).toHaveLength(1);
    expect(visibleGroups[0].getAttribute("data-settings-group")).toBe("Access");
    expect(screen.getByRole("button", { name: "Roles and permissions" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Approver chain" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "General" })).not.toBeInTheDocument();
    expect(screen.queryByText("Connections")).not.toBeInTheDocument();

    await waitFor(() => {
      expect(window.location.hash).toBe("#settings/roles");
    });
  });

  it("remembers the last allowed settings page and replaces the old alert alias without a new entry", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      if (String(input) === "/api/incident-status") return jsonResponse({ processor: { enabled: false } });
      return jsonResponse({ sources: [], adapters: [], users: [] });
    });
    const client = new QueryClient();
    window.history.replaceState(null, "", "#settings/alert");
    const before = window.history.length;
    const view = renderWithProviders(<SettingsLayout me={ADMIN_ME} route={parseHash("#settings/alert")} />, client);
    await waitFor(() => expect(window.location.hash).toBe("#settings/event"));
    expect(window.history.length).toBe(before);
    view.unmount();
    window.history.replaceState(null, "", "#settings");
    renderWithProviders(<SettingsLayout me={ADMIN_ME} route={parseHash("#settings")} />, client);
    await waitFor(() => expect(window.location.hash).toBe("#settings/event"));
    expect(window.history.length).toBe(before);
  });

  it("SettingsLayout renders live Chat integration page without placeholder", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (url === "/api/settings/chat") {
        return jsonResponse({ enabled: false, channel: "", rules: [], has_bot_token: false, has_app_token: false });
      }
      if (url === "/api/chat/links") return jsonResponse({ links: [] });
      if (url === "/api/roles") return jsonResponse({ roles: [] });
      return jsonResponse({});
    });
    renderWithProviders(<SettingsLayout me={ADMIN_ME} route={parseHash("#settings/chat")} />);
    expect(await screen.findByText(/Slack/i)).toBeInTheDocument();
    expect(screen.queryByText("Scheduled for PR8")).not.toBeInTheDocument();
  });

  it("McpPage displays one-time vmcp_ token banner on creation and confirms revoke", async () => {
    let tokens = [
      {
        id: 1,
        name: "existing_op",
        role: "operator",
        created_by: "admin",
        created_ms: Date.now() - 60_000,
        last_used_ms: 0,
        revoked: false,
        expires_ms: 0,
        owner: "",
      },
    ];
    const revokedIds: number[] = [];

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const method = (init?.method || "GET").toUpperCase();
      if (url.endsWith("/api/mcp-tokens") && method === "GET") {
        return jsonResponse({ tokens });
      }
      if (url.endsWith("/api/mcp-tokens") && method === "POST") {
        const body = JSON.parse(String(init?.body || "{}")) as { name: string; role: string };
        tokens = [
          ...tokens,
          {
            id: 2,
            name: body.name,
            role: body.role,
            created_by: "admin",
            created_ms: Date.now(),
            last_used_ms: 0,
            revoked: false,
            expires_ms: 0,
            owner: "",
          },
        ];
        return jsonResponse({ name: body.name, token: "vmcp_secret_one_time_value_1234" });
      }
      if (url.endsWith("/api/mcp-tokens/1/revoke") && method === "POST") {
        revokedIds.push(1);
        tokens = tokens.map((t) => (t.id === 1 ? { ...t, revoked: true } : t));
        return jsonResponse({ revoked: true });
      }
      if (url.endsWith("/api/approvers")) {
        return jsonResponse({ principals: [], gaps: 0, default_approvers: ["role:admin"] });
      }
      if (url.endsWith("/api/roles")) {
        return jsonResponse(SAMPLE_ROLES);
      }
      return jsonResponse({});
    });

    renderWithProviders(<McpPage me={ADMIN_ME} route={parseHash("#mcp")} />);

    await waitFor(() => {
      expect(screen.getByText("existing_op")).toBeInTheDocument();
    });

    // Create a new token
    fireEvent.click(screen.getByRole("button", { name: /New token/i }));
    fireEvent.change(screen.getByLabelText("Token name"), { target: { value: "ci_runner" } });
    fireEvent.click(screen.getByRole("button", { name: "Create" }));

    await waitFor(() => {
      expect(screen.getByText("vmcp_secret_one_time_value_1234")).toBeInTheDocument();
    });
    expect(screen.getByRole("button", { name: "Copy" })).toBeInTheDocument();

    // Revoke existing token opens confirm dialog before calling API
    const revokeBtns = screen.getAllByRole("button", { name: /^Revoke$/i });
    fireEvent.click(revokeBtns[0]);

    await waitFor(() => {
      expect(screen.getByText("Revoke token existing_op?")).toBeInTheDocument();
    });
    expect(revokedIds).toHaveLength(0);

    fireEvent.click(screen.getByRole("button", { name: "Revoke token" }));
    await waitFor(() => {
      expect(revokedIds).toEqual([1]);
    });
  });

  it("saving an untouched upper approver keeps the stored one for principals the live overview omits", async () => {
    const now = Date.now();
    const user = (username: string, role: string, expires_ms = 0) => ({
      username, role, disabled: false, locked_until_ms: 0, created_ms: now - 86_400_000, expires_ms,
    });
    const users = [user("admin", "admin"), user("bob", "supervisor"), user("carol", "operator", now - 60_000)];
    const token = (name: string, expires_ms: number, owner: string) => ({
      id: name.length, name, role: "operator", created_by: "admin", created_ms: now - 86_400_000,
      last_used_ms: 0, revoked: false, expires_ms, owner,
    });
    const tokens = [token("old", now - 60_000, ""), token("carols", 0, "carol")];
    // What the server's live-only overview returns: the expired user, the expired token and the
    // token whose owner expired are all missing, so the pages pass no current upper approver.
    const overview: ApproversOverview = {
      principals: [
        { principal: "admin", kind: "user", roles: ["admin"], status: "unset", approvers: [], upper: null, chain: [] },
        { principal: "bob", kind: "user", roles: ["supervisor"], status: "unset", approvers: [], upper: null, chain: [] },
      ],
      gaps: 2,
      default_approvers: ["role:admin"],
    };
    const stored: Record<string, string[]> = { carol: ["bob"], "mcp:old": ["bob"], "mcp:carols": ["bob"] };
    const posts: Array<{ principal: string; body: unknown }> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const method = (init?.method || "GET").toUpperCase();
      const forPrincipal = url.match(/\/api\/approvers\/for\/([^/?]+)$/);
      if (forPrincipal) {
        const principal = decodeURIComponent(forPrincipal[1]);
        if (method === "POST") {
          const body = JSON.parse(String(init?.body));
          posts.push({ principal, body });
          return jsonResponse({ principal, approvers: body.approvers });
        }
        const approvers = stored[principal] ?? [];
        return jsonResponse({ principal, approvers, upper: approvers[0] ?? null });
      }
      if (url.endsWith("/api/users")) return jsonResponse(users);
      if (url.endsWith("/api/mcp-tokens")) return jsonResponse({ tokens });
      if (url.endsWith("/api/roles")) return jsonResponse(SAMPLE_ROLES);
      return jsonResponse({});
    });

    for (const principal of Object.keys(stored)) {
      expect(overview.principals.some((p) => p.principal === principal)).toBe(false);
      const view = renderWithProviders(
        <ApproverDialog
          open
          onOpenChange={() => {}}
          principal={principal}
          currentUpper={overview.principals.find((p) => p.principal === principal)?.upper}
        />,
      );
      const save = screen.getByRole("button", { name: "Save" });
      await waitFor(() => expect(save).toBeEnabled());
      fireEvent.click(save);
      await waitFor(() => expect(posts.some((p) => p.principal === principal)).toBe(true));
      view.unmount();
    }
    expect(posts).toEqual(Object.keys(stored).map((principal) => ({ principal, body: { approvers: ["bob"] } })));
  });

  it("keeps Save off and says why when the stored upper approver cannot be read", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (url.includes("/api/approvers/for/")) return jsonResponse({ error: "boom" }, 500);
      if (url.endsWith("/api/roles")) return jsonResponse(SAMPLE_ROLES);
      return jsonResponse([]);
    });
    renderWithProviders(<ApproverDialog open onOpenChange={() => {}} principal="carol" currentUpper={null} />);
    expect(await screen.findByText(/Could not load the current upper approver/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  });

  /** A response the test releases when it chooses. */
  function held() {
    let release!: (r: Response) => void;
    const response = new Promise<Response>((resolve) => (release = resolve));
    return { response, release };
  }

  /**
   * The stored upper approvers of alice and bob. A POST stores `stores(sent)` at once and answers
   * with it; `firstPost` holds the answer to the first POST, `aliceReread` every read of alice after
   * the first.
   */
  function approverServer({
    firstPost,
    secondPost,
    aliceReread,
    aliceThirdRead,
    stores = (sent) => sent,
  }: {
    firstPost?: Promise<Response>;
    secondPost?: Promise<Response>;
    aliceReread?: Promise<Response>;
    aliceThirdRead?: Promise<Response>;
    stores?: (sent: string[]) => string[];
  }) {
    const now = Date.now();
    const db: Record<string, string[]> = { alice: ["lead"], bob: ["lead"] };
    const users = ["lead", "kim"].map((username) => ({
      username, role: "supervisor", disabled: false, locked_until_ms: 0, created_ms: now - 86_400_000, expires_ms: 0,
    }));
    const reads: string[] = [];
    const posts: Array<{ principal: string; approvers: string[] }> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const forPrincipal = url.match(/\/api\/approvers\/for\/([^/?]+)$/);
      if (forPrincipal) {
        const principal = decodeURIComponent(forPrincipal[1]);
        if ((init?.method || "GET").toUpperCase() === "POST") {
          const { approvers } = JSON.parse(String(init?.body)) as { approvers: string[] };
          posts.push({ principal, approvers });
          if (posts.length === 2 && secondPost) {
            const response = await secondPost;
            db[principal] = stores(approvers);
            return response;
          }
          db[principal] = stores(approvers);
          return (posts.length === 1 && firstPost) || jsonResponse({ principal, approvers: db[principal] });
        }
        reads.push(principal);
        const aliceReads = reads.filter((r) => r === "alice").length;
        if (principal === "alice" && aliceThirdRead && aliceReads === 3) return aliceThirdRead;
        if (principal === "alice" && aliceReread && aliceReads > 1) return aliceReread;
        return jsonResponse({ principal, approvers: db[principal], upper: db[principal][0] ?? null });
      }
      if (url.endsWith("/api/users")) return jsonResponse(users);
      if (url.endsWith("/api/mcp-tokens")) return jsonResponse({ tokens: [] });
      if (url.endsWith("/api/roles")) return jsonResponse(SAMPLE_ROLES);
      return jsonResponse({});
    });
    return { reads, posts };
  }

  /** The pages' shape: one mounted dialog whose principal changes, closed by clearing it. */
  function ApproverPage({ onSaved }: { onSaved: () => void }) {
    const [principal, setPrincipal] = useState<string | null>(null);
    return (
      <>
        <button onClick={() => setPrincipal("alice")}>Edit alice</button>
        <button onClick={() => setPrincipal("bob")}>Edit bob</button>
        <ApproverDialog
          open={Boolean(principal)}
          onOpenChange={(open) => {
            if (!open) setPrincipal(null);
          }}
          principal={principal}
          currentUpper="lead"
          onSaved={onSaved}
        />
      </>
    );
  }

  const saveButton = () => screen.getByRole("button", { name: "Save" });

  async function openFor(principal: string) {
    fireEvent.click(screen.getByRole("button", { name: `Edit ${principal}` }));
    expect(await screen.findByText(`Upper approver for ${principal}`)).toBeInTheDocument();
  }

  async function pressEscape() {
    fireEvent.keyDown(document, { key: "Escape", code: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  }

  it("closes once the save succeeds and reopens with the upper approver the server kept", async () => {
    const reread = held();
    // The answer lists what the server kept, which need not be what it was sent.
    const server = approverServer({ aliceReread: reread.response, stores: () => ["mo"] });
    let saved = 0;
    renderWithProviders(<ApproverPage onSaved={() => saved++} />);

    await openFor("alice");
    await waitFor(() => expect(saveButton()).toBeEnabled());
    fireEvent.change(screen.getByRole("combobox"), { target: { value: "kim" } });
    fireEvent.click(saveButton());
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(saved).toBe(1);
    expect(server.posts).toEqual([{ principal: "alice", approvers: ["kim"] }]);
    expect(server.reads).toEqual(["alice"]);

    await openFor("bob");
    await waitFor(() => expect(saveButton()).toBeEnabled());
    await pressEscape();

    await openFor("alice");
    expect(screen.getByRole("combobox")).toHaveValue("mo");
    await waitFor(() => expect(server.reads).toEqual(["alice", "bob", "alice"]));
    expect(saveButton()).toBeDisabled();
    await act(async () => reread.release(jsonResponse({ principal: "alice", approvers: ["mo"], upper: "mo" })));
    await waitFor(() => expect(saveButton()).toBeEnabled());
    expect(screen.getByRole("combobox")).toHaveValue("mo");
  });

  it("a save that answers after its dialog closed neither blocks nor closes the next one", async () => {
    const post = held();
    const server = approverServer({ firstPost: post.response });
    let saved = 0;
    renderWithProviders(<ApproverPage onSaved={() => saved++} />);

    await openFor("alice");
    await waitFor(() => expect(saveButton()).toBeEnabled());
    fireEvent.change(screen.getByRole("combobox"), { target: { value: "" } });
    fireEvent.click(saveButton());
    expect(await screen.findByRole("button", { name: "Saving..." })).toBeDisabled();
    await pressEscape();

    await openFor("bob");
    await waitFor(() => expect(saveButton()).toBeEnabled());
    await act(async () => post.release(jsonResponse({ principal: "alice", approvers: [] })));
    expect(await screen.findByText("Upper approver updated for alice.")).toBeInTheDocument();
    expect(saved).toBe(1);
    expect(screen.getByText("Upper approver for bob")).toBeInTheDocument();
    expect(saveButton()).toBeEnabled();
    expect(server.posts).toEqual([{ principal: "alice", approvers: [] }]);
  });

  it("an earlier save that answers late never replaces a newer one for the same principal", async () => {
    const first = held();
    const server = approverServer({ firstPost: first.response });
    let saved = 0;
    renderWithProviders(<ApproverPage onSaved={() => saved++} />);
    const shows = async (value: string) => {
      await waitFor(() => expect(saveButton()).toBeEnabled());
      expect(screen.getByRole("combobox")).toHaveValue(value);
    };

    await openFor("alice");
    await shows("lead");
    fireEvent.change(screen.getByRole("combobox"), { target: { value: "" } });
    fireEvent.click(saveButton());
    expect(await screen.findByRole("button", { name: "Saving..." })).toBeDisabled();
    await pressEscape();

    await openFor("alice");
    await waitFor(() => expect(server.reads).toEqual(["alice", "alice"]));
    await shows("");
    fireEvent.change(screen.getByRole("combobox"), { target: { value: "kim" } });
    fireEvent.click(saveButton());
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    await openFor("alice");
    await waitFor(() => expect(server.reads).toHaveLength(3));
    await shows("kim");
    await act(async () => first.release(jsonResponse({ principal: "alice", approvers: [] })));
    await waitFor(() => expect(saved).toBe(2));
    await shows("kim");
    await waitFor(() => expect(server.reads).toHaveLength(4));
    await shows("kim");
    fireEvent.click(saveButton());
    await waitFor(() => expect(server.posts).toHaveLength(3));
    expect(server.posts.map((post) => post.approvers)).toEqual([[], ["kim"], ["kim"]]);
  });

  it("an in-flight read triggered before a newer save finishes never overwrites the saved approver", async () => {
    const first = held();
    const second = held();
    const staleRead = held();
    const server = approverServer({ firstPost: first.response, secondPost: second.response, aliceThirdRead: staleRead.response });
    renderWithProviders(<ApproverPage onSaved={() => {}} />);

    await openFor("alice");
    await waitFor(() => expect(saveButton()).toBeEnabled());
    fireEvent.change(screen.getByRole("combobox"), { target: { value: "" } });
    fireEvent.click(saveButton());
    expect(await screen.findByRole("button", { name: "Saving..." })).toBeDisabled();
    await pressEscape();

    await openFor("alice");
    await waitFor(() => expect(saveButton()).toBeEnabled());
    expect(screen.getByRole("combobox")).toHaveValue("");
    fireEvent.change(screen.getByRole("combobox"), { target: { value: "kim" } });
    fireEvent.click(saveButton());
    await waitFor(() => expect(server.posts).toHaveLength(2));

    // The earlier save settles while the second save is still in flight, starting a stale GET.
    await act(async () => first.release(jsonResponse({ principal: "alice", approvers: [] })));
    await waitFor(() => expect(server.reads).toHaveLength(3));

    // The second save completes and cancels the stale GET before caching ["kim"].
    await act(async () => second.release(jsonResponse({ principal: "alice", approvers: ["kim"] })));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    await openFor("alice");
    await waitFor(() => expect(server.reads).toHaveLength(4));
    await act(async () => staleRead.release(jsonResponse({ principal: "alice", approvers: [], upper: null })));
    await waitFor(() => expect(saveButton()).toBeEnabled());
    expect(screen.getByRole("combobox")).toHaveValue("kim");

    fireEvent.click(saveButton());
    await waitFor(() => expect(server.posts).toHaveLength(3));
    expect(server.posts.map((post) => post.approvers)).toEqual([[], ["kim"], ["kim"]]);
  });

  it("UsersPage shows approval-reassignment warning confirmation when disabling an approver", async () => {
    const calls: Array<{ method: string; url: string; body?: unknown }> = [];
    const users = [
      {
        username: "admin",
        role: "admin",
        disabled: false,
        locked_until_ms: 0,
        created_ms: Date.now() - 86_400_000,
        expires_ms: 0,
      },
      {
        username: "alice",
        role: "operator,supervisor",
        disabled: false,
        locked_until_ms: 0,
        created_ms: Date.now() - 43_200_000,
        expires_ms: 0,
      },
      {
        username: "bob",
        role: "supervisor",
        disabled: false,
        locked_until_ms: 0,
        created_ms: Date.now() - 43_200_000,
        expires_ms: 0,
      },
    ];

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const method = (init?.method || "GET").toUpperCase();
      const body = init?.body ? JSON.parse(String(init.body)) : undefined;
      calls.push({ method, url, body });

      if (url.endsWith("/api/users") && method === "GET") return jsonResponse(users);
      if (url.endsWith("/api/roles")) return jsonResponse(SAMPLE_ROLES);
      if (url.endsWith("/api/mcp-tokens")) return jsonResponse({ tokens: [] });
      if (url.endsWith("/api/approvers") && method === "GET") {
        return jsonResponse({
          principals: [
            {
              principal: "alice",
              kind: "user",
              roles: ["operator", "supervisor"],
              status: "ok",
              approvers: ["admin"],
              upper: "admin",
              chain: ["admin"],
            },
          ],
          gaps: 0,
          default_approvers: ["role:admin"],
        });
      }
      if (url.endsWith("/api/approvers/of/alice")) {
        return jsonResponse({
          principals: [{ principal: "mcp:ai_op", sole: true }],
        });
      }
      if (url.endsWith("/api/approvers/replace") && method === "POST") {
        return jsonResponse({ changed: ["mcp:ai_op"] });
      }
      if (url.endsWith("/api/users/alice") && method === "PUT") {
        return new Response(null, { status: 204 });
      }
      return jsonResponse({});
    });

    renderWithProviders(<UsersPage me={ADMIN_ME} route={parseHash("#users")} />);

    await waitFor(() => {
      expect(screen.getByText("alice")).toBeInTheDocument();
    });

    // Click Edit on alice (2nd row)
    const editButtons = screen.getAllByRole("button", { name: /Edit/i });
    fireEvent.click(editButtons[1]);

    await waitFor(() => {
      expect(screen.getByText("Edit alice")).toBeInTheDocument();
    });

    fireEvent.change(screen.getByLabelText("Status"), { target: { value: "disabled" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));

    // Reassignment warning dialog must appear before PUT /api/users/alice
    await waitFor(() => {
      expect(screen.getByText("Disable alice")).toBeInTheDocument();
    });
    expect(screen.getByText(/only available approver for 1 of them/i)).toBeInTheDocument();
    expect(screen.getByText(/mcp:ai_op \(only approver\)/)).toBeInTheDocument();
    expect(calls.some((c) => c.method === "PUT" && c.url.endsWith("/api/users/alice"))).toBe(false);

    // Choose replacement bob and confirm disable
    fireEvent.change(screen.getByLabelText("Replace alice with"), { target: { value: "bob" } });
    fireEvent.click(screen.getByRole("button", { name: "Disable user" }));

    await waitFor(() => {
      expect(
        calls.some(
          (c) =>
            c.method === "POST" &&
            c.url.endsWith("/api/approvers/replace") &&
            (c.body as { from: string; to: string }).from === "alice" &&
            (c.body as { from: string; to: string }).to === "bob",
        ),
      ).toBe(true);
      expect(calls.some((c) => c.method === "PUT" && c.url.endsWith("/api/users/alice"))).toBe(true);
    });
  });

  it("HelpPage #help/start creates a 24h ai-setup token and generates the exact claude mcp add command", async () => {
    let postedBody: Record<string, unknown> | null = null;

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const method = (init?.method || "GET").toUpperCase();
      if (url.endsWith("/api/setup-status")) {
        return jsonResponse({
          complete: false,
          next_step: "hosts",
          steps: [
            {
              key: "hosts",
              title: "Connect a host",
              required: true,
              state: "todo",
              facts: "0 hosts",
              next: "Start vgent on a server",
            },
            {
              key: "slack",
              title: "Connect Slack (optional)",
              required: false,
              state: "todo",
              facts: "not configured",
              next: "Add bot token",
            },
          ],
          later: [{ title: "Connect Slack", command: "/mcp__virca__setup_slack" }],
        });
      }
      if (url.endsWith("/api/mcp-tokens") && method === "GET") {
        return jsonResponse({ tokens: [] });
      }
      if (url.endsWith("/api/mcp-tokens") && method === "POST") {
        postedBody = JSON.parse(String(init?.body || "{}")) as Record<string, unknown>;
        return jsonResponse({ name: "ai_setup", token: "vmcp_setup_token_abc123" });
      }
      return jsonResponse({});
    });

    renderWithProviders(<HelpPage me={ADMIN_ME} route={parseHash("#help/start")} />);

    const cmdPre = await screen.findByTestId("getting-started-cmd");
    expect(screen.getByText(/bin\\virca.ps1 start -Vserv/)).toBeInTheDocument();
    expect(cmdPre.textContent).toBe(buildGettingStartedCommand("<token>"));

    const copyBtn = screen.getByRole("button", { name: /Copy/i });
    expect(copyBtn).toBeDisabled();

    fireEvent.click(screen.getByRole("button", { name: /Create setup token/i }));

    await waitFor(() => {
      expect(cmdPre.textContent).toBe(
        `claude mcp add --transport http -s local virca ${window.location.origin}/mcp --header "Authorization: Bearer vmcp_setup_token_abc123"`,
      );
    });
    expect(postedBody).toEqual({ name: "ai_setup", role: "ai-setup", expires_hours: 24 });
    expect(copyBtn).not.toBeDisabled();
  });

  it("AuditPage renders 200 rows", () => {
    const baseMs = Date.now();
    const entries: AuditEntry[] = Array.from({ length: 200 }, (_, i) => ({
      id: 1000 - i,
      at_ms: baseMs - i * 1000,
      actor: i % 3 === 0 ? "admin" : i % 3 === 1 ? "alice" : "mcp:ai_op",
      action: i % 2 === 0 ? "run.started" : "settings.update",
      target: `host-${i % 20}`,
      detail: `detail message for entry ${i}`,
    }));

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false, staleTime: Infinity } },
    });
    qc.setQueryData(["governance", "audit", "offset=0&limit=50"], { items: entries, total: 200, offset: 0, limit: 50 });

    renderWithProviders(<AuditPage me={ADMIN_ME} route={parseHash("#audit")} />, qc);

    const rows = screen.getAllByRole("row");
    // 1 header row + 200 body rows
    expect(rows).toHaveLength(201);
  });
});

describe("Approval lines, limits and live guides", () => {
  const familiar = { new_host_days: 30, window_days: 30, min_success: 10 };
  const levels = ["normal", "minor", "warning", "major", "critical"];
  const lines = { rules: [{ steps: ["next"] }], default_steps: ["role:admin"] };
  const config = {
    lines,
    familiar,
    defaults: { lines, familiar },
    roles: ["admin"],
    groups: ["dev", "prod"],
    levels,
    can_edit: true,
  };
  function mockLines(canEdit = true) {
    const writes: unknown[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (init?.body) writes.push(JSON.parse(String(init.body)));
      if (url === "/api/settings")
        return jsonResponse({ approval_free_max: "minor", approval_free_ceiling: "warning", levels, can_edit: true });
      if (url === "/api/approval-lines")
        return init?.method === "PUT"
          ? jsonResponse({ error: "Policy conflict" }, 409)
          : jsonResponse({ ...config, can_edit: canEdit });
      // lines.manage without view: the page must get group names from /api/approval-lines.
      if (url === "/api/action-groups") return jsonResponse({ error: "missing permission: view" }, 403);
      if (url === "/api/approval-lines/preview")
        return jsonResponse({
          severity: "major",
          version: 42,
          needs_approval: false,
          no_approval_rule: "Development policy",
          plan: {
            familiarity: "new_target",
            familiarity_why: "new host",
            reason: "default",
            stages: [{ step: "next", assignees: ["lead"], why: "chain" }],
          },
        });
      return jsonResponse({});
    });
    return writes;
  }
  it("limits free rules to policy groups up to major, excludes used groups and preserves a rejected draft", async () => {
    const writes = mockLines();
    renderWithProviders(<SettingsLayout me={ADMIN_ME} route={parseHash("#settings/lines")} />);
    fireEvent.click(await screen.findByText("Add group policy"));
    const add = screen.getByLabelText("Add an action group");
    fireEvent.change(add, { target: { value: "dev" } });
    expect(add.querySelectorAll("option")).toHaveLength(2);
    expect(screen.getByText("no approval")).toBeInTheDocument();
    const max = screen.getAllByLabelText("Maximum severity")[0] as HTMLSelectElement;
    expect(max).toHaveValue("major");
    expect([...max.options].map((o) => o.value)).not.toContain("critical");
    fireEvent.change(screen.getByLabelText("Result"), { target: { value: "approve" } });
    fireEvent.change(screen.getAllByLabelText("Minimum severity")[0], { target: { value: "minor" } });
    fireEvent.change(max, { target: { value: "critical" } });
    fireEvent.change(screen.getByLabelText("Result"), { target: { value: "free" } });
    fireEvent.change(screen.getAllByLabelText("Add a step")[0], { target: { value: "role:admin" } });
    fireEvent.click(screen.getByText("Save lines"));
    expect(await screen.findByText("Policy conflict")).toBeInTheDocument();
    expect(screen.getByText("dev")).toBeInTheDocument();
    expect(writes[0]).toEqual({
      lines: {
        group_policies: [{ name: "", groups: ["dev"], rules: [{ steps: ["none"], max_severity: "major" }] }],
        rules: [{ steps: ["next", "role:admin"] }],
        default_steps: ["role:admin"],
      },
    });
    fireEvent.click(screen.getByText("Reset to defaults"));
    expect(screen.queryByLabelText("Result")).toBeNull();
  });
  it("separates settings access from policy edits and shows the fallback stages for an exemption", async () => {
    const writes = mockLines(false);
    renderWithProviders(<SettingsLayout me={ADMIN_ME} route={parseHash("#settings/lines")} />);
    expect(await screen.findByLabelText("Familiarity")).toBeDisabled();
    expect(screen.queryByText("Save lines")).toBeNull();
    const threshold = screen.getByLabelText("Run without approval up to") as HTMLSelectElement;
    expect([...threshold.options].map((o) => o.value)).toEqual(["normal", "minor", "warning"]);
    fireEvent.change(threshold, { target: { value: "warning" } });
    fireEvent.click(screen.getByText("Save"));
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: " check " } });
    fireEvent.change(screen.getByLabelText(/Hosts \(comma/), { target: { value: " vid-1, , db " } });
    fireEvent.click(screen.getByText("Show line"));
    expect(await screen.findByText("starts right away")).toBeInTheDocument();
    expect(screen.getByText(/fallback line/)).toBeInTheDocument();
    expect(screen.getByText("lead")).toBeInTheDocument();
    expect(writes).toEqual([
      { approval_free_max: "warning" },
      { requester: "admin", kind: "book", name: "check", hosts: ["vid-1", "db"] },
    ]);
  });
  it("makes only the reads ui-contract.json lists for each permission that opens Approval lines", async () => {
    const page = UI_CONTRACT.settingsPages.flatMap((g) => g.items).find((i) => i.key === "lines");
    expect(page?.reads?.length).toBeGreaterThan(0);
    for (const perm of page?.permissions ?? []) {
      mockLines();
      const fetchSpy = vi.mocked(globalThis.fetch);
      const me = { ...ADMIN_ME, roles: ["custom"], permissions: [perm] };
      const view = renderWithProviders(<SettingsLayout me={me} route={parseHash("#settings/lines")} />);
      expect(await screen.findByLabelText("Familiarity")).toBeInTheDocument();
      await waitFor(() => expect(fetchSpy.mock.calls.length).toBeGreaterThanOrEqual(page!.reads!.length));
      const gets = fetchSpy.mock.calls.filter(([, init]) => !init?.method || init.method === "GET").map(([u]) => String(u));
      expect(new Set(gets), perm).toEqual(new Set(page!.reads));
      view.unmount();
      vi.restoreAllMocks();
    }
  });
  it("writes only five unsigned hourly keys and reloads the clamped limits", async () => {
    const limits = {
      max_line_bytes: 4096,
      lines_per_hour: 10000,
      bytes_per_hour: 5242880,
      reports_per_hour: 1000,
      report_bytes_per_hour: 1048576,
    };
    let body: unknown;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (_, init) => {
      if (init?.method === "PUT") {
        body = JSON.parse(String(init.body));
        return jsonResponse({ limits });
      }
      return jsonResponse({ limits: { ...limits, unrelated: 42 }, defaults: limits, can_edit: true });
    });
    renderWithProviders(<SettingsLayout me={ADMIN_ME} route={parseHash("#settings/limits")} />);
    const field = await screen.findByLabelText("log() lines per hour");
    expect(field).toHaveAttribute("max", "1000000");
    fireEvent.change(field, { target: { value: "321" } });
    fireEvent.click(screen.getByText("Save"));
    await waitFor(() => expect(body).toEqual({ ...limits, lines_per_hour: 321 }));
    expect(field).toHaveValue(10000);
  });
  it("renders the live approval diagram and chain even if copy text is unavailable", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const path = String(input);
      if (path === "/api/overview") return jsonResponse({ approval_free_max: "warning" });
      if (path === "/api/approval-lines") return jsonResponse(config);
      if (path === "/api/approvers")
        return jsonResponse({
          principals: [{ principal: "admin", chain: ["manager"] }],
          default_approvers: ["manager"],
        });
      return jsonResponse({}, 404);
    });
    renderWithProviders(<HelpPage me={ADMIN_ME} route={parseHash("#help/approval")} />);
    expect(screen.getByRole("img", { name: "How a run request is approved" })).toHaveAttribute(
      "viewBox",
      "0 0 830 710",
    );
    expect(await screen.findByText("Severity at or below warning?")).toBeInTheDocument();
    expect(await screen.findByRole("heading", { name: "Now set to" })).toBeInTheDocument();
    expect(screen.getByText("manager")).toBeInTheDocument();
    expect(screen.queryByText("Copy")).toBeNull();
  });
  it("keeps the local VGENT guide without a reference and places STEP options before language text", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) =>
      String(input).endsWith("vgent") ? jsonResponse({}, 404) : jsonResponse({ text: "Language reference" }),
    );
    const guide = renderWithProviders(<HelpPage me={ADMIN_ME} route={parseHash("#help/vgent")} />);
    expect(await screen.findByText("log.runs.max")).toBeInTheDocument();
    guide.unmount();
    renderWithProviders(<HelpPage me={ADMIN_ME} route={parseHash("#help/actionflow")} />);
    const reference = await screen.findByText("Language reference");
    expect(
      screen.getByRole("heading", { name: "STEP options" }).compareDocumentPosition(reference) & Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
  });
});

describe("Page layouts", () => {
  it.each([
    [SettingsLayout, "#settings/roles", "table"],
    [SettingsLayout, "#settings/limits", "form"],
    [AccountPage, "#account/tokens", "table"],
    [AccountPage, "#account/password", "form"],
  ] as const)("selects the density for %s %s", (Page, hash, density) => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => jsonResponse({}, 404));
    const { container } = renderWithProviders(<Page route={parseHash(hash)} me={ADMIN_ME} />);
    expect(container.querySelector("[data-settings-subnav]")?.parentElement)
      .toHaveAttribute("data-settings-density", density);
  });

  it.each(["start", "ask", "roles", "setup", "builtins"])("sizes the %s document", (topic) => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => jsonResponse({}, 404));
    const { container } = renderWithProviders(<HelpPage route={parseHash("#help/" + topic)} me={ADMIN_ME} />);
    const surface = container.querySelector("[data-docs-surface]");
    expect(surface?.querySelector(".virca-docs-header h2[data-toc-ignore]")).toBeInTheDocument();
    expect(surface?.querySelector('[class*="card-border"]')).toBeNull();
    const menu = container.querySelector("[data-docs-subnav]");
    expect(menu?.nextElementSibling).toBe(surface);
    expect(menu?.querySelectorAll("button")).toHaveLength(11);
    expect(menu?.querySelector('[data-docs-toc], [class*="card-border"]')).toBeNull();
    if (topic === "start" || topic === "ask") {
      expect(surface?.querySelector('[data-docs-pair] > [data-docs-content] + [data-docs-toc="rail"]')).toBeInTheDocument();
    }
    expect(container.querySelector("[data-docs-subnav]")?.parentElement)
      .toHaveAttribute("data-docs-width", ["start", "ask"].includes(topic) ? "default" : "wide");
  });

  it("creates the About outline after the product loads", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => jsonResponse({ product: "VIRCA", vserv: {} }));
    const { container } = renderWithProviders(<AboutPage route={parseHash("#about")} me={ADMIN_ME} />);
    expect(container.querySelector("[data-page-layout=docs]")).toHaveAttribute("data-has-subnav", "false");
    const nav = await screen.findByRole("navigation", { name: "On this page" });
    expect(nav).toHaveAttribute("data-docs-toc", "rail");
    expect(container.querySelector("[data-docs-surface] > [data-docs-pair] > [data-docs-content]")?.nextElementSibling).toBe(nav);
    expect(container.querySelectorAll("[data-docs-content] > section")).toHaveLength(3);
    expect(container.querySelector('[data-docs-surface] [class*="card-border"]')).toBeNull();
    expect(Array.from(nav.querySelectorAll("button"), b => b.textContent)).toEqual(["VIRCA", "Licensing", "Legal documents"]);
  });

  it("retains dashboard sizing without overview access", () => {
    const { container } = renderWithProviders(<OverviewPage route={parseHash("#overview")} me={{ ...ADMIN_ME, permissions: [] }} />);
    expect(container.querySelector("[data-page-layout=dashboard]")).toHaveTextContent("Limited overview access");
  });
});

describe("AI profiles and routing", () => {
  const shared = {
    provider: "openai" as const, key_hint: "1234", base_url: "https://ai.example",
    provider_defaults: {
      openai: { base_url: "https://ai.example", model: "gpt-5", models: ["gpt-5", "gpt-5-mini"] },
      anthropic: { base_url: "https://a.example", model: "opus", models: ["opus"] },
      gemini: { base_url: "https://g.example", model: "pro", models: ["pro"] },
    },
  };

  function mount(canEdit = true) {
    const profiles = new Map<string, Record<string, unknown>>();
    let pinned = "";
    const list = () => ({
      can_edit: canEdit,
      profiles: [...profiles.values()],
      routes: {
        book_ai: {
          configured: pinned, default_tier: "fast", effective_profile: pinned || "default",
          effective_provider: "openai", effective_model: profiles.get(pinned)?.model ?? "shared-model",
          effective_configured: true,
        },
      },
    });
    const requests: Record<string, unknown>[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (url, init) => {
      const path = String(url);
      const name = path.split("/").pop()!;
      const body = JSON.parse(String(init?.body ?? "{}"));
      requests.push({ path, body });
      if (path.endsWith("/test")) return jsonResponse({ ...body, latency_ms: 21 });
      if (path.endsWith("/models")) return jsonResponse({ models: ["live-test"] });
      if (path.endsWith("/routes")) pinned = body.book_ai;
      else if (init?.method === "PUT") {
        profiles.set(name, { ...body, name, key_hint: "", inherits_default_key: true, configured: true });
        return jsonResponse(profiles.get(name));
      } else if (init?.method === "DELETE") {
        profiles.delete(name);
        if (pinned === name) pinned = "";
        return jsonResponse({ deleted: true });
      }
      return jsonResponse(list());
    });
    renderWithProviders(<AiProfilesSection shared={shared} />);
    return requests;
  }

  it("keeps the list in the profile dialog and dismisses only the list on Escape", async () => {
    mount();
    fireEvent.click(await screen.findByRole("button", { name: "Add profile" }));
    const dialog = await screen.findByRole("dialog");
    const input = within(dialog).getByRole("combobox", { name: "Model" });
    fireEvent.click(within(dialog).getByRole("button", { name: "Show models" }));
    expect(within(dialog).getByRole("listbox").parentElement).toBe(dialog);
    fireEvent.keyDown(input, { key: "ArrowUp" });
    expect(input).toHaveAttribute("aria-activedescendant", within(dialog).getByRole("option", { name: "gpt-5-mini" }).id);
    expect(fireEvent.keyDown(input, { key: "Escape" })).toBe(false);
    expect(screen.queryByRole("listbox")).toBeNull();
    expect(input).toHaveFocus();
    expect(dialog).toHaveAttribute("open");
    fireEvent.keyDown(input, { key: "ArrowUp" });
    expect(fireEvent.keyDown(input, { key: "Enter" })).toBe(false);
    expect(input).toHaveValue("gpt-5-mini");
    expect(dialog).toHaveAttribute("open");
  });

  it.each(["default", "Default"])("reserves the shared profile name %s", async (name) => {
    const requests = mount();
    fireEvent.click(await screen.findByRole("button", { name: "Add profile" }));
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: name } });
    fireEvent.click(screen.getByRole("button", { name: "Save profile" }));
    expect(screen.getByText(/"default" is reserved for the shared provider/)).toBeInTheDocument();
    expect(requests.map((request) => request.path)).not.toContain(`/api/ai/profiles/${name}`);
  });

  it("creates both tiers, tests a saved profile, edits, pins and deletes it", async () => {
    const requests = mount();
    const click = async (name: string) => fireEvent.click(await screen.findByRole("button", { name }));
    for (const tier of ["fast", "strong"]) {
      await click(tier === "fast" ? "Add Fast profile" : "Add Strong profile");
      expect(screen.getByLabelText("Name")).toHaveValue(tier);
      expect(screen.getByLabelText("Tier")).toHaveValue(tier);
      expect(screen.getByLabelText("Model")).toHaveValue(tier === "fast" ? "gpt-5-mini" : "gpt-5");
      await click("Save profile");
      await screen.findByRole("button", { name: "Edit " + tier });
    }
    expect(screen.getAllByText("Inherits shared key")).toHaveLength(2);
    await click("Edit strong");
    expect(screen.getByLabelText("Name")).toHaveAttribute("readonly");
    await click("Fetch models");
    await screen.findByText("Loaded 1 models from provider");
    fireEvent.change(screen.getByLabelText("Model"), { target: { value: "new-strong" } });
    await click("Test connection");
    await screen.findByText(/21 ms/);
    for (const action of ["models", "test"]) {
      expect(requests.find((r) => r.path === "/api/settings/llm/" + action)?.body)
        .toMatchObject({ profile: "strong", provider: "openai", base_url: shared.base_url });
    }
    await click("Save profile");
    await screen.findByText("openai / new-strong");
    const route = screen.getByLabelText("ActionBook ai_ask / ai_struct");
    fireEvent.change(route, { target: { value: "strong" } });
    await click("Reset");
    expect(route).toHaveValue("");
    fireEvent.change(route, { target: { value: "strong" } });
    await click("Save routing");
    await screen.findByText("Routing saved.");
    expect(route.closest("div")?.nextElementSibling).toHaveTextContent("strong · openai / new-strong");
    await click("Delete strong");
    const dialog = within(screen.getByRole("dialog"));
    expect(dialog.getByText(/revert to Auto/)).toBeInTheDocument();
    expect(dialog.getByText("ActionBook ai_ask / ai_struct")).toBeInTheDocument();
    await click("Delete profile");
    await screen.findByText("Profile deleted.");
    expect(route).toHaveValue("");
  });

  it("keeps routing read-only when can_edit is false", async () => {
    mount(false);
    expect(await screen.findByLabelText("ActionBook ai_ask / ai_struct")).toBeDisabled();
    expect(screen.queryByRole("button", { name: /Add|Save/ })).toBeNull();
  });
});
